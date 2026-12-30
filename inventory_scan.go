package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	maxInventoryRows   = 1024
	maxConfigBytes     = 512 << 10
	maxExecutableBytes = 32 << 20
)

type fileEvidence struct {
	target, sha, linkPath, linkText string
	mode                            *os.FileMode
	linkDirs                        []string
}

type inventoryScan struct {
	rows                          map[string]string
	files                         map[string]fileEvidence
	transient, prefixes, problems []string
	withheld                      map[string]bool
	uncertain                     bool
}

func newScan() inventoryScan {
	return inventoryScan{rows: map[string]string{}, files: map[string]fileEvidence{}, withheld: map[string]bool{},
		transient: []string{}, problems: []string{}}
}

func (s inventoryScan) omits(id string) bool {
	if s.uncertain || s.withheld[id] {
		return true
	}
	for _, prefix := range s.prefixes {
		if strings.HasPrefix(id, prefix) {
			return true
		}
	}
	return false
}

func (s inventoryScan) merge(other inventoryScan) {
	for key, value := range other.rows {
		s.rows[key] = value
	}
	for key, value := range other.files {
		s.files[key] = value
	}
}

func readRegular(path string, limit int64) ([]byte, error) {
	f, info, err := openRegular(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit || !fileUnchanged(f, info) {
		return nil, errors.New("file exceeded read limit or changed during scan")
	}
	return data, nil
}

func entries(path string, optional bool) ([]os.FileInfo, error) {
	items, err := fileEntries(path, maxInventoryRows)
	if optional && errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	slices.SortFunc(items, func(a, b os.FileInfo) int { return strings.Compare(a.Name(), b.Name()) })
	return items, err
}

func modeBits(mode os.FileMode) os.FileMode {
	bits := mode.Perm()
	if mode&os.ModeSetuid != 0 {
		bits |= 04000
	}
	if mode&os.ModeSetgid != 0 {
		bits |= 02000
	}
	if mode&os.ModeSticky != 0 {
		bits |= 01000
	}
	return bits
}

func fingerprint(path string, executable bool) (string, fileEvidence, error) {
	f, info, err := openRegular(path)
	if err != nil {
		return "", fileEvidence{}, err
	}
	defer f.Close()
	h := sha256.New()
	mode := modeBits(info.Mode())
	full := fileEvidence{target: path, mode: &mode}
	method := "sha256"
	switch {
	case !executable && info.Size() > maxConfigBytes:
		return "", full, errors.New("configuration file exceeds scan limit")
	case executable && info.Size() > maxExecutableBytes:
		method = "sampled sha256"
		for i := int64(0); i < 16; i++ {
			section := io.NewSectionReader(f, (info.Size()-65536)*i/15, 65536)
			if _, err := io.CopyN(h, section, 65536); err != nil {
				return "", full, err
			}
		}
		full = fileEvidence{}
	default:
		if _, err := io.CopyN(h, f, info.Size()); err != nil {
			return "", full, err
		}
	}
	if !fileUnchanged(f, info) {
		return "", full, errors.New("file changed while hashing")
	}
	sum := hex.EncodeToString(h.Sum(nil))
	if full.target != "" {
		full.sha = sum
	}
	return fmt.Sprintf("%04o · %d B · %s %s", mode, info.Size(), method, sum), full, nil
}

func configuredFile(path string, allowed []string) (string, string, error) {
	raw, trusted, err := trustedLink(path)
	if err != nil {
		return "", "", err
	}
	if raw == "" {
		return path, "", nil
	}
	label := "link to " + display(raw, 100)
	target := raw
	if !filepath.IsAbs(target) {
		target = filepath.Join(filepath.Dir(path), target)
	}
	target = filepath.Clean(target)
	if strings.HasPrefix(target, "/lib/systemd/system/") {
		target = "/usr" + target
	}
	if !trusted || !slices.Contains(allowed, filepath.Dir(target)) {
		return "", label, nil
	}
	f, _, err := openRegular(target)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			label += " (missing)"
		}
		return "", label, nil
	}
	f.Close()
	return target, label, nil
}

func (s inventoryScan) addConfig(id, path, prefix string, allowed []string) (string, error) {
	target, link, err := configuredFile(path, allowed)
	if err != nil {
		return "", err
	}
	if target == "" {
		s.rows[id] = prefix + link
		return "", nil
	}
	text, detail, err := fingerprint(target, false)
	if err != nil {
		return "", err
	}
	if link != "" {
		detail.linkPath, detail.linkText, detail.linkDirs = path, link, allowed
		text = link + " · " + text
	}
	s.rows[id], s.files[id] = prefix+text, detail
	return target, nil
}

var inventoryUnit = regexp.MustCompile(`^[a-zA-Z0-9_.@:\\-]+\.(?:service|timer|socket|path|target|mount|automount|slice|swap|scope|device)$`)

// accessTimer is the timer that an access helper may create to end access again.
// It comes and goes by design, so it is not drift.
func accessTimer(c configuration) string {
	if c.ClaudeAccess == "" {
		return ""
	}
	return filepath.Base(c.ClaudeAccess) + "-off.timer"
}

func scanSystemd(c configuration) (inventoryScan, error) {
	result := newScan()
	names := map[string]string{}
	raw, err := runCommand(15*time.Second, nil, "systemctl", "list-unit-files", "--state=enabled,linked", "--no-legend", "--no-pager")
	if err != nil {
		return result, err
	}
	for line := range strings.SplitSeq(raw, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		if len(fields) < 2 || !inventoryUnit.MatchString(fields[0]) || fields[1] != "enabled" && fields[1] != "linked" {
			return result, errors.New("invalid systemctl unit file output")
		}
		names[fields[0]] = fields[1]
	}
	raw, err = runCommand(8*time.Second, nil, "systemctl", "list-units", "--type=timer", "--all", "--plain", "--no-legend", "--no-pager")
	if err != nil {
		return result, err
	}
	for line := range strings.SplitSeq(raw, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		if len(fields) < 2 || !inventoryUnit.MatchString(fields[0]) || !strings.HasSuffix(fields[0], ".timer") {
			return result, errors.New("invalid systemctl timer output")
		}
		if fields[1] == "loaded" && fields[0] != accessTimer(c) && names[fields[0]] == "" {
			names[fields[0]] = "timer"
		}
	}
	roots := []string{"/etc/systemd/system", "/run/systemd/system", "/usr/lib/systemd/system"}
	listings := make([]map[string]os.FileInfo, len(roots))
	for i, root := range roots {
		items, err := entries(root, i == 1)
		if err != nil {
			return result, err
		}
		listings[i] = map[string]os.FileInfo{}
		for _, info := range items {
			listings[i][info.Name()] = info
			if i == 0 && names[info.Name()] == "" && inventoryUnit.MatchString(info.Name()) {
				names[info.Name()] = "local"
			}
		}
	}
	for name, state := range names {
		found := false
		for i, root := range roots {
			if listings[i][name] == nil {
				continue
			}
			path := filepath.Join(root, name)
			if _, err := result.addConfig(name, path, state+" · "+path+" · ", roots); err != nil {
				return result, err
			}
			found = true
			break
		}
		if !found && state != "timer" && state != "local" {
			result.rows[name] = state + " · fragment outside watched directories"
		}
	}
	for i, listing := range listings {
		for name, info := range listing {
			if !info.IsDir() || !strings.HasSuffix(name, ".d") {
				continue
			}
			path := filepath.Join(roots[i], name)
			files, err := entries(path, false)
			if err != nil {
				return result, err
			}
			for _, file := range files {
				if strings.HasSuffix(file.Name(), ".conf") {
					path := filepath.Join(path, file.Name())
					if _, err := result.addConfig(path, path, "", nil); err != nil {
						return result, err
					}
				}
			}
		}
	}
	transient, err := entries("/run/systemd/transient", true)
	if err != nil {
		return result, err
	}
	for _, info := range transient {
		if info.Name() == accessTimer(c) {
			result.transient = append(result.transient, info.Name())
		}
	}
	return result, nil
}

var (
	cronEnvironment = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_]*\s*=`)
	cronFilename    = regexp.MustCompile(`^[a-zA-Z0-9_-]+$`)
)

func splitCron(input string, count int) ([]string, string, bool) {
	parts := make([]string, 0, count)
	for range count {
		input = strings.TrimLeft(input, " \t")
		i := strings.IndexAny(input, " \t")
		if i < 0 {
			return nil, "", false
		}
		parts = append(parts, input[:i])
		input = input[i+1:]
	}
	input = strings.TrimSpace(input)
	return parts, input, input != ""
}

func parseCron(path, owner string, content []byte) (inventoryScan, error) {
	result := newScan()
	counts := map[string]int{}
	sha := fmt.Sprintf("%x", sha256.Sum256(content))
	for raw := range strings.SplitSeq(string(content), "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		var identity, text, payload string
		if cronEnvironment.MatchString(line) {
			identity, payload, _ = strings.Cut(line, "=")
			identity = strings.TrimSpace(identity)
			text = "environment setting"
		} else {
			schedule := 5
			if strings.HasPrefix(line, "@") {
				schedule = 1
			}
			fields := schedule
			if owner == "" {
				fields++
			}
			head, body, ok := splitCron(line, fields)
			if !ok {
				return result, errors.New("invalid active cron entry")
			}
			identity = owner
			if owner == "" {
				identity = head[schedule]
			}
			text = strings.Join(head[:schedule], " ") + " · " + identity
			payload = body
		}
		counts[identity]++
		key := fmt.Sprintf("%s · %s #%d", path, identity, counts[identity])
		if len(key) > 4096 || len(text) > 8000 || len(result.rows) >= maxInventoryRows {
			return result, errors.New("cron entry limit exceeded")
		}
		result.rows[key] = text + " · sha256 " + digest(strings.TrimSpace(payload))
		result.files[key] = fileEvidence{target: path, sha: sha}
	}
	return result, nil
}

func systemCron() (inventoryScan, error) {
	result := newScan()
	// Hosts without cron lack both.
	var paths []string
	if _, err := os.Lstat("/etc/crontab"); !errors.Is(err, os.ErrNotExist) {
		paths = append(paths, "/etc/crontab")
	}
	files, err := entries("/etc/cron.d", true)
	if err != nil {
		return result, err
	}
	for _, info := range files {
		if !cronFilename.MatchString(info.Name()) {
			continue
		}
		path := filepath.Join("/etc/cron.d", info.Name())
		switch {
		case info.Mode().IsRegular():
			paths = append(paths, path)
		case info.Mode()&os.ModeSymlink != 0:
			if _, err := result.addConfig(path, path, "", nil); err != nil {
				return result, err
			}
		}
	}
	for _, path := range paths {
		raw, err := readRegular(path, maxConfigBytes)
		if err != nil {
			return result, err
		}
		parsed, err := parseCron(path, "", raw)
		if err != nil {
			return result, err
		}
		result.merge(parsed)
	}
	for _, interval := range []string{"hourly", "daily", "weekly", "monthly", "yearly"} {
		root := "/etc/cron." + interval
		files, err := entries(root, true)
		if err != nil {
			return result, err
		}
		for _, info := range files {
			if !cronFilename.MatchString(info.Name()) {
				continue
			}
			if info.Mode()&os.ModeSymlink != 0 || info.Mode().IsRegular() && info.Mode()&0111 != 0 {
				path := filepath.Join(root, info.Name())
				if _, err := result.addConfig(path, path, "", nil); err != nil {
					return result, err
				}
			}
		}
	}
	return result, nil
}

func readUserCron(path, owner string, deadline time.Time) (inventoryScan, string, bool, error) {
	f, info, err := openRegular(path)
	if err != nil {
		return inventoryScan{}, "", false, err
	}
	defer f.Close()
	h := sha256.New()
	var content bytes.Buffer
	buffer := make([]byte, 64<<10)
	size, lines := 0, 0
	var last byte
	for size < 8<<20 && time.Now().Before(deadline) {
		n, err := f.Read(buffer[:min(len(buffer), (8<<20)-size)])
		if n > 0 {
			chunk := buffer[:n]
			h.Write(chunk)
			size += n
			lines += bytes.Count(chunk, []byte{'\n'})
			last = chunk[n-1]
			if size <= maxConfigBytes && lines <= 256 {
				content.Write(chunk)
			}
		}
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return inventoryScan{}, "", false, err
		}
	}
	if !fileUnchanged(f, info) {
		return inventoryScan{}, "", false, errors.New("crontab changed")
	}
	complete := int64(size) == info.Size()
	if complete && size > 0 && last != '\n' {
		lines++
	}
	if !complete || size > maxConfigBytes || lines > 256 {
		label := fmt.Sprintf("%d lines · sha256", lines)
		if !complete {
			label = fmt.Sprintf("at least %d lines · sha256 prefix (%d bytes)", lines, size)
		}
		return inventoryScan{}, fmt.Sprintf("Oversized crontab · %s %x", label, h.Sum(nil)), complete, nil
	}
	config, err := parseCron(path, owner, content.Bytes())
	return config, "", true, err
}

func scanCron(c configuration) (inventoryScan, error) {
	result := newScan()
	system, err := systemCron()
	if err != nil {
		result.prefixes = append(result.prefixes, "/etc/cron")
		result.problems = append(result.problems, "System cron scan is incomplete")
	} else {
		result.merge(system)
	}
	users, err := entries(c.Crontabs, true)
	if err != nil {
		result.prefixes = append(result.prefixes, c.Crontabs+"/")
		result.problems = append(result.problems, "User crontab list is incomplete")
	}
	deadline := time.Now().Add(3 * time.Second)
	for _, info := range users {
		name := info.Name()
		if !cronFilename.MatchString(name) {
			continue
		}
		remaining := maxInventoryRows - len(result.rows)
		if remaining <= 0 || time.Now().After(deadline) {
			result.prefixes = append(result.prefixes, c.Crontabs+"/")
			result.problems = append(result.problems, "User crontab scan reached its work limit")
			break
		}
		path := filepath.Join(c.Crontabs, name)
		var summary string
		if info.Mode()&os.ModeSymlink != 0 {
			if _, err := result.addConfig(path, path, "", nil); err == nil {
				continue
			}
			summary = "User crontab is unreadable or has invalid entries"
			result.problems = append(result.problems, "A user crontab could not be fully scanned")
		} else {
			parsed, text, complete, err := readUserCron(path, name, deadline)
			summary = text
			switch {
			case err != nil:
				summary = "User crontab is unreadable or has invalid entries"
				result.problems = append(result.problems, "A user crontab could not be fully scanned")
			case !complete:
				result.problems = append(result.problems, "A user crontab scan reached its work limit")
			case parsed.rows != nil && len(parsed.rows) <= remaining:
				result.merge(parsed)
				continue
			case summary == "":
				summary = "User crontab exceeds the remaining inventory row budget"
			}
		}
		result.prefixes = append(result.prefixes, path+" · ")
		result.rows[path+" · summary"] = summary
	}
	return result, nil
}

var containerID = regexp.MustCompile(`^[a-f0-9]{64}$`)

func scanContainers() (inventoryScan, error) {
	result := newScan()
	_, toolErr := trustedCommand("docker")
	_, sockErr := os.Stat("/run/docker.sock")
	if toolErr != nil && errors.Is(sockErr, os.ErrNotExist) {
		if _, err := os.Stat("/var/lib/docker"); err == nil {
			result.rows["/var/lib/docker"] = "Docker data directory ? CLI and daemon socket absent"
		}
		return result, nil
	}
	raw, err := runCommand(5*time.Second, nil, "docker", "ps", "-aq", "--no-trunc")
	ids := strings.Fields(raw)
	if err != nil || len(ids) == 0 {
		return result, err
	}
	if len(ids) > 256 {
		return result, errors.New("container count exceeds limit")
	}
	for _, id := range ids {
		if !containerID.MatchString(id) {
			return result, errors.New("invalid container ID")
		}
	}
	raw, err = runCommand(5*time.Second, nil, append([]string{
		"docker", "inspect", "--type=container", "--format={{.Name}}\t{{.Image}}\t{{.Config.Image}}",
	}, ids...)...)
	if err != nil {
		return result, err
	}
	for line := range strings.SplitSeq(raw, "\n") {
		f := strings.Split(line, "\t")
		if len(f) != 3 || !strings.HasPrefix(f[0], "/") || !strings.HasPrefix(f[1], "sha256:") || !containerID.MatchString(strings.TrimPrefix(f[1], "sha256:")) {
			return result, errors.New("invalid Docker image identity")
		}
		result.rows[strings.TrimPrefix(f[0], "/")] = f[1] + " · " + f[2]
	}
	if len(result.rows) != len(ids) {
		return result, errors.New("container list changed during scan")
	}
	return result, nil
}

var nginxPath = regexp.MustCompile(`(?m)^\s*(?:root|alias)\s+(?:"(/[^"\n]+)"|'(/[^'\n]+)'|(/[^\s;]+))\s*;`)

func scanWeb(c configuration) (inventoryScan, error) {
	result := newScan()
	// Only the default root may be absent. A configured one, such as a mount, must exist.
	files, err := entries(c.WebRoot, c.WebRoot == defaultWebRoot)
	if err != nil {
		return result, err
	}
	for _, info := range files {
		path := filepath.Join(c.WebRoot, info.Name())
		switch {
		case info.IsDir():
			uid, _ := fileOwner(info)
			result.rows[path] = fmt.Sprintf("directory · uid %d · mode %04o", uid, modeBits(info.Mode()))
		case info.Mode()&os.ModeSymlink != 0:
			if _, err := result.addConfig(path, path, "", nil); err != nil {
				return result, err
			}
		}
	}
	const root = "/etc/nginx/sites-enabled"
	sites, err := entries(root, true)
	if err != nil {
		return result, err
	}
	for _, info := range sites {
		path := filepath.Join(root, info.Name())
		target, err := result.addConfig(path, path, "", []string{"/etc/nginx/sites-available", root})
		if err != nil {
			return result, err
		}
		if target == "" {
			continue
		}
		data, err := readRegular(target, maxConfigBytes)
		if err != nil {
			return result, err
		}
		for _, match := range nginxPath.FindAllStringSubmatch(string(data), -1) {
			for _, app := range match[1:] {
				if app == "" || strings.Contains(app, "$") {
					continue
				}
				app = strings.TrimRight(app, "/")
				if app == "" {
					app = "/"
				}
				if _, exists := result.rows[app]; !exists {
					result.rows[app] = "configured nginx path"
				}
			}
		}
	}
	return result, nil
}

func scanExecutables() (inventoryScan, error) {
	result := newScan()
	remaining := int64(256 << 20)
	for _, root := range []string{"/usr/local/bin", "/usr/local/sbin"} {
		files, err := entries(root, false)
		if err != nil {
			return result, err
		}
		for _, info := range files {
			path := filepath.Join(root, info.Name())
			switch {
			case info.Mode()&os.ModeSymlink != 0:
				if _, err := result.addConfig(path, path, "", nil); err != nil {
					return result, err
				}
			case info.Mode().IsRegular() && info.Mode()&0111 != 0:
				size := info.Size()
				if size > maxExecutableBytes {
					size = 1 << 20
				}
				remaining -= size
				if remaining < 0 {
					return result, errors.New("executable scan byte budget exceeded")
				}
				text, evidence, err := fingerprint(path, true)
				if err != nil {
					return result, err
				}
				result.rows[path] = text
				if evidence.target != "" {
					result.files[path] = evidence
				}
			}
		}
	}
	return result, nil
}

var privilegedGroups = []string{"root", "sudo", "wheel", "adm", "systemd-journal", "docker", "lxd", "incus", "libvirt", "disk", "shadow", "staff", "sudoers"}

func scanAccounts() (inventoryScan, error) {
	result := newScan()
	primary := map[string]map[string]bool{}
	passwd, err := readRegular("/etc/passwd", maxConfigBytes)
	if err != nil {
		return result, err
	}
	for line := range strings.SplitSeq(strings.TrimRight(string(passwd), "\n"), "\n") {
		f := strings.Split(line, ":")
		if len(f) != 7 {
			return result, errors.New("invalid local account")
		}
		if _, err := strconv.ParseUint(f[2], 10, 32); err != nil {
			return result, err
		}
		if _, err := strconv.ParseUint(f[3], 10, 32); err != nil {
			return result, err
		}
		shell := f[6]
		if shell == "" {
			shell = "(default)"
		}
		result.rows["user "+f[0]] = fmt.Sprintf("uid %s · gid %s · shell %s · home %s", f[2], f[3], shell, f[5])
		if primary[f[3]] == nil {
			primary[f[3]] = map[string]bool{}
		}
		primary[f[3]][f[0]] = true
	}
	groups, err := readRegular("/etc/group", maxConfigBytes)
	if err != nil {
		return result, err
	}
	for line := range strings.SplitSeq(strings.TrimRight(string(groups), "\n"), "\n") {
		f := strings.Split(line, ":")
		if len(f) != 4 {
			return result, errors.New("invalid local group")
		}
		if f[2] != "0" && !slices.Contains(privilegedGroups, f[0]) {
			continue
		}
		members := map[string]bool{}
		for user := range primary[f[2]] {
			members[user] = true
		}
		for user := range strings.SplitSeq(f[3], ",") {
			if user != "" {
				members[user] = true
			}
		}
		list := strings.Join(keys(members), ", ")
		if list == "" {
			list = "none"
		}
		result.rows["group "+f[0]] = "gid " + f[2] + " · members " + list
	}
	return result, nil
}

func scanManualPackages() (inventoryScan, error) {
	result := newScan()
	// APT walks its local cache. On slower hosts this can overlap with the
	// other APT probes while the systemd collector is running at lower priority.
	raw, err := runCommand(30*time.Second, nil, "apt-mark", "showmanual")
	if err != nil {
		return result, err
	}
	for _, pkg := range strings.Fields(raw) {
		if !packagePattern.MatchString(pkg) {
			return result, errors.New("invalid manual package name")
		}
		result.rows[pkg] = "APT manual mark"
	}
	return result, nil
}

func scanOpt() (inventoryScan, error) {
	scan := newScan()
	files, err := entries("/opt", false)
	if err != nil {
		return scan, err
	}
	kinds := map[os.FileMode]string{
		os.ModeDir: "directory", 0: "file", os.ModeSymlink: "symbolic link", os.ModeSocket: "socket",
		os.ModeNamedPipe: "FIFO", os.ModeDevice: "block device", os.ModeDevice | os.ModeCharDevice: "character device",
	}
	for _, info := range files {
		kind := kinds[info.Mode().Type()]
		if kind == "" {
			return scan, errors.New("unknown /opt entry type")
		}
		uid, gid := fileOwner(info)
		scan.rows["/opt/"+info.Name()] = fmt.Sprintf("%s · uid %d · gid %d · mode %04o", kind, uid, gid, modeBits(info.Mode()))
	}
	return scan, nil
}

var sources = []string{"accounts", "containers", "cron", "executables", "listeners", "manual_packages", "opt", "systemd", "web"}
var independentBaselines = []string{"manual_packages", "opt"}

func scanInventory(c configuration, requested []string, listeners []listener, problems []string) map[string]*inventoryScan {
	probes := map[string]func() (inventoryScan, error){
		"accounts": scanAccounts, "containers": scanContainers, "cron": func() (inventoryScan, error) { return scanCron(c) },
		"executables": scanExecutables, "listeners": func() (inventoryScan, error) { return scanListeners(c, listeners, problems), nil },
		"manual_packages": scanManualPackages, "opt": scanOpt, "systemd": func() (inventoryScan, error) { return scanSystemd(c) },
		"web": func() (inventoryScan, error) { return scanWeb(c) },
	}
	results := map[string]*inventoryScan{}
	var mutex sync.Mutex
	var group sync.WaitGroup
	for _, name := range requested {
		group.Go(func() {
			probe := probes[name]
			result, err := probe()
			if len(result.rows) > maxInventoryRows {
				err = errors.New("inventory row limit exceeded")
			}
			for key, value := range result.rows {
				if len(key) > 4096 || len(value) > 8192 {
					err = errors.New("inventory evidence size limit exceeded")
					break
				}
			}
			mutex.Lock()
			defer mutex.Unlock()
			if err != nil {
				fmt.Fprintf(os.Stderr, "Inventory %s: %v\n", name, err)
				results[name] = nil
				return
			}
			slices.Sort(result.problems)
			result.problems = slices.Compact(result.problems)
			results[name] = &result
		})
	}
	group.Wait()
	return results
}
