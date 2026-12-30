package main

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

type serviceRow struct {
	Name      string  `json:"name"`
	State     string  `json:"state"`
	Unit      *string `json:"unit"`
	Version   *string `json:"version"`
	Candidate *string `json:"candidate"`
	Update    string  `json:"update"`
}

type collectionMetrics struct {
	Seconds float64 `json:"duration_seconds"`
	RSS     float64 `json:"collector_peak_rss_mib"`
}

type statusSnapshot struct {
	Generated   int64                `json:"generated"`
	Services    []serviceRow         `json:"services"`
	Errors      []string             `json:"source_errors"`
	APTLocal    *int                 `json:"apt_local_count"`
	APTUpdates  map[string][2]string `json:"apt_updates"`
	APTHeld     map[string][2]string `json:"apt_held,omitempty"`
	APTSecurity int                  `json:"apt_security_updates,omitempty"`
	Stats       map[string]any       `json:"stats"`
	Fail2ban    banSnapshot          `json:"fail2ban"`
	Inventory   *inventorySnapshot   `json:"inventory"`
	Collection  collectionMetrics    `json:"collection"`
}

type boundedOutput struct {
	bytes.Buffer
}

// Limit child processes across all collector sources, including nested probes.
var commandSlots = make(chan struct{}, 4)

func (b *boundedOutput) Write(p []byte) (int, error) {
	if len(p)+b.Len() > 1<<20 {
		return 0, errors.New("command output limit exceeded")
	}
	return b.Buffer.Write(p)
}

func runCommand(timeout time.Duration, codes []int, args ...string) (string, error) {
	commandSlots <- struct{}{}
	defer func() { <-commandSlots }()
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	command, err := trustedCommand(args[0])
	if err != nil {
		return "", err
	}
	cmd := exec.CommandContext(ctx, command, args[1:]...)
	setCommandGroup(cmd)
	cmd.WaitDelay = time.Second
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C", "TZ=UTC"}
	var output boundedOutput
	cmd.Stdout = &output
	err = cmd.Run()
	var exit *exec.ExitError
	if err != nil && (!errors.As(err, &exit) || !slices.Contains(codes, exit.ExitCode())) {
		return "", fmt.Errorf("%s: %w", args[0], err)
	}
	return strings.TrimSpace(output.String()), nil
}

func trustedCommand(name string) (string, error) {
	if filepath.IsAbs(name) {
		return name, nil
	}
	for _, root := range []string{"/usr/sbin", "/usr/bin", "/sbin", "/bin"} {
		path := filepath.Join(root, name)
		if info, err := os.Stat(path); err == nil && info.Mode().IsRegular() && info.Mode()&0111 != 0 {
			return path, nil
		}
	}
	return "", fmt.Errorf("%s unavailable", name)
}

func run(args ...string) string {
	out, _ := runCommand(8*time.Second, nil, args...)
	return out
}

func inParallel(jobs ...func()) {
	var group sync.WaitGroup
	for _, job := range jobs {
		group.Go(job)
	}
	group.Wait()
}

func keys[V any](values map[string]V) []string {
	out := make([]string, 0, len(values))
	for key := range values {
		out = append(out, key)
	}
	sort.Strings(out)
	return out
}

func strptr(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

func capture(pattern *regexp.Regexp, input string) string {
	match := pattern.FindStringSubmatch(input)
	if len(match) > 1 {
		return match[1]
	}
	return ""
}

var versionPattern = regexp.MustCompile(`^[0-9][0-9A-Za-z.+:~_-]{0,79}$`)

func version(input string) string {
	v := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(input)), "v")
	if versionPattern.MatchString(v) {
		return v
	}
	return ""
}

type aptData struct {
	installed  map[string]string
	candidates map[string]string
	local      map[string]bool
	localCount *int
	updates    map[string][2]string
	held       map[string][2]string
	security   int
	ok         bool
}

// splitHeld moves packages that the administrator put on hold out of the upgrades.
func splitHeld(updates map[string][2]string, showhold string) map[string][2]string {
	held := map[string][2]string{}
	for line := range strings.SplitSeq(showhold, "\n") {
		pkg, _, _ := strings.Cut(strings.TrimSpace(line), ":")
		if versions, ok := updates[pkg]; ok {
			held[pkg] = versions
			delete(updates, pkg)
		}
	}
	return held
}

// aptListsRefreshed is the time of the last known package list refresh. The lists
// directory changes when a refresh brings news. The stamps are written by APT's periodic
// jobs, also when apt-get update succeeds despite download errors. The time is a hint:
// a host that cannot reach its mirrors may look current.
func aptListsRefreshed(root string) (map[string]any, error) {
	var latest int64
	for _, name := range []string{"lists", "periodic/update-stamp", "periodic/update-success-stamp"} {
		if info, err := os.Stat(filepath.Join(root, name)); err == nil {
			latest = max(latest, info.ModTime().Unix())
		}
	}
	if latest == 0 {
		return map[string]any{"apt_lists_refreshed": nil}, nil
	}
	return map[string]any{"apt_lists_refreshed": latest}, nil
}

var upgradePattern = regexp.MustCompile(`^([a-z0-9][a-z0-9+.-]*)/(\S+)\s+(\S+)\s+\S+\s+\[upgradable from: ([^]]+)\]`)

func parseAPTUpdates(text string) (map[string][2]string, int) {
	updates := make(map[string][2]string)
	security := make(map[string]bool)
	for line := range strings.SplitSeq(text, "\n") {
		match := upgradePattern.FindStringSubmatch(line)
		if len(match) > 0 {
			from, to := version(match[4]), version(match[3])
			if from != "" && to != "" {
				updates[match[1]] = [2]string{from, to}
				for suite := range strings.SplitSeq(match[2], ",") {
					if strings.HasSuffix(suite, "-security") {
						security[match[1]] = true
					}
				}
			}
		}
	}
	return updates, len(security)
}

func readAPT(c configuration) aptData {
	data := aptData{installed: map[string]string{}, candidates: map[string]string{}, local: map[string]bool{}}
	packages := map[string]bool{}
	for _, component := range c.Components {
		if component.Package != "" {
			packages[component.Package] = true
		}
	}
	p := keys(packages)
	var installedOK, availableOK, updatesOK, heldOK bool
	var showhold string
	inParallel(
		func() {
			out, err := runCommand(35*time.Second, nil, "apt", "list", "--installed")
			if err != nil {
				return
			}
			count := 0
			for line := range strings.SplitSeq(out, "\n") {
				pkg, _, found := strings.Cut(line, "/")
				if !found || !packagePattern.MatchString(pkg) {
					continue
				}
				local := strings.Contains(line, "[installed,local]") ||
					strings.Contains(strings.ReplaceAll(line, " ", ""), "[installed,local]")
				if packages[pkg] {
					previous, known := data.local[pkg]
					data.local[pkg] = (!known || previous) && local
				}
				if local {
					count++
				}
			}
			data.localCount = &count
		},
		func() {
			out, err := runCommand(35*time.Second, nil, "apt", "list", "--upgradable")
			if err == nil {
				data.updates, data.security = parseAPTUpdates(out)
				updatesOK = true
			}
		},
		func() {
			out, err := runCommand(30*time.Second, nil, "apt-mark", "showhold")
			showhold, heldOK = out, err == nil
		},
		func() {
			availableOK = len(p) == 0
			if availableOK {
				return
			}
			out, err := runCommand(30*time.Second, nil, append([]string{"apt-cache", "policy"}, p...)...)
			availableOK = err == nil
			var pkg string
			for line := range strings.SplitSeq(out, "\n") {
				if line != "" && line[0] != ' ' && strings.HasSuffix(line, ":") {
					pkg = strings.TrimSuffix(line, ":")
				} else if v, ok := strings.CutPrefix(line, "  Candidate: "); ok {
					data.candidates[pkg] = version(v)
				}
			}
		},
		func() {
			installedOK = len(p) == 0
			if installedOK {
				return
			}
			out, err := runCommand(8*time.Second, []int{1}, append([]string{
				"dpkg-query", "-W", "-f=${Package}\\t${db:Status-Status}\\t${Version}\\n",
			}, p...)...)
			installedOK = err == nil
			for line := range strings.SplitSeq(out, "\n") {
				f := strings.Split(line, "\t")
				if len(f) == 3 && f[1] == "installed" {
					data.installed[f[0]] = version(f[2])
				}
			}
		},
	)
	data.held = splitHeld(data.updates, showhold)
	data.ok = installedOK && availableOK && updatesOK && heldOK && data.localCount != nil
	return data
}

type upstreamEntry struct {
	Version *string `json:"version"`
	Checked int64   `json:"checked"`
	// Succeeded is the last successful lookup. Entries from older releases lack it.
	Succeeded int64 `json:"succeeded,omitempty"`
}

const (
	upstreamInterval = 86400
	upstreamRetry    = 900
	upstreamMaxAge   = 7 * 86400
)

// nextUpstream records a lookup. A failed one, for example from a rate limit or an
// outage, keeps the last known version for up to a week and retries in 15 minutes.
func nextUpstream(previous upstreamEntry, fetched string, now int64) upstreamEntry {
	if fetched != "" {
		return upstreamEntry{Version: strptr(fetched), Checked: now, Succeeded: now}
	}
	last := previous.Succeeded
	if last == 0 {
		last = previous.Checked
	}
	if previous.Version == nil || now-last > upstreamMaxAge {
		return upstreamEntry{Checked: now}
	}
	return upstreamEntry{Version: previous.Version, Checked: now - upstreamInterval + upstreamRetry, Succeeded: last}
}

func readUpstream(c configuration, state string, now time.Time) (map[string]upstreamEntry, error) {
	raw := make(map[string]json.RawMessage)
	path := filepath.Join(state, "upstream.json")
	data, _ := readRegular(path, 256<<10)
	_ = json.Unmarshal(data, &raw)
	entries := make(map[string]upstreamEntry)
	client := &http.Client{Timeout: 7 * time.Second, CheckRedirect: func(req *http.Request, _ []*http.Request) error {
		if req.URL.Scheme != "https" || req.URL.Host != "api.github.com" {
			return http.ErrUseLastResponse
		}
		return nil
	}}
	fetchSlots := make(chan struct{}, 4)
	var group sync.WaitGroup
	var mutex sync.Mutex
	changed := false
	for label, component := range c.Components {
		if component.Repository == "" {
			continue
		}
		var entry upstreamEntry
		if json.Unmarshal(raw[label], &entry) != nil {
			var legacy string
			if json.Unmarshal(raw[label], &legacy) == nil {
				if info, err := os.Stat(path); err == nil {
					entry = upstreamEntry{Version: strptr(version(legacy)), Checked: info.ModTime().Unix()}
				}
			}
		}
		interval := int64(upstreamRetry)
		if entry.Version != nil {
			entry.Version = strptr(version(*entry.Version))
			if entry.Version != nil {
				interval = upstreamInterval
			}
		}
		if age := now.Unix() - entry.Checked; age >= 0 && age < interval {
			mutex.Lock()
			entries[label] = entry
			mutex.Unlock()
			continue
		}
		changed = true
		group.Go(func() {
			fetchSlots <- struct{}{}
			v := remoteVersion(client, component)
			<-fetchSlots
			mutex.Lock()
			entries[label] = nextUpstream(entry, v, now.Unix())
			mutex.Unlock()
		})
	}
	group.Wait()
	if changed {
		return entries, writeJSON(path, 0600, entries)
	}
	return entries, nil
}

// releaseVersion reads a release tag. Some projects, Manticore among them, tag releases "release-1.2.3".
func releaseVersion(tag string) string {
	return version(strings.TrimPrefix(tag, "release-"))
}

func remoteVersion(client *http.Client, c component) string {
	endpoint := "https://api.github.com/repos/" + c.Repository + "/releases/latest"
	if c.CommitBranch != "" {
		endpoint = "https://api.github.com/repos/" + c.Repository + "/commits/" + url.PathEscape(c.CommitBranch)
	}
	request, err := http.NewRequest(http.MethodGet, endpoint, nil)
	if err != nil {
		return ""
	}
	request.Header.Set("User-Agent", program)
	response, err := client.Do(request)
	if err != nil {
		return ""
	}
	defer response.Body.Close()
	if response.StatusCode != 200 {
		return ""
	}
	var release struct {
		Tag    string `json:"tag_name"`
		SHA    string
		Commit struct {
			Committer struct{ Date string }
		}
	}
	if json.NewDecoder(io.LimitReader(response.Body, 256<<10)).Decode(&release) != nil {
		return ""
	}
	if c.CommitBranch != "" {
		if len(release.SHA) < 9 || len(release.Commit.Committer.Date) < 10 {
			return ""
		}
		return version(strings.ReplaceAll(release.Commit.Committer.Date[:10], "-", ".") + "+" + release.SHA[:9])
	}
	return releaseVersion(release.Tag)
}

func unitName(s string) string {
	if s == "" || slices.Contains([]string{".service", ".timer", ".socket", ".mount", ".automount", ".path", ".target", ".swap", ".slice", ".scope"}, filepath.Ext(s)) {
		return s
	}
	return s + ".service"
}

func unitStates(c configuration) map[string]map[string]string {
	units := map[string]bool{}
	for _, probe := range c.Components {
		if probe.Unit != "" {
			units[unitName(probe.Unit)] = true
		}
	}
	return showUnits(keys(units))
}

func showUnits(units []string) map[string]map[string]string {
	if len(units) == 0 {
		return map[string]map[string]string{}
	}
	raw, _ := runCommand(8*time.Second, []int{1, 4}, append(
		[]string{"systemctl", "show", "--property=Id,LoadState,ActiveState,UnitFileState", "--"}, units...)...)
	states := parseUnitStates(units, raw)
	resolveInitScripts("/etc", states)
	return states
}

// resolveInitScripts replaces the unit file state "generated" of init scripts, which
// says nothing about whether they start at boot, by "enabled" or "disabled" according
// to their start links.
func resolveInitScripts(etc string, states map[string]map[string]string) {
	for unit, props := range states {
		name, isService := strings.CutSuffix(unit, ".service")
		if props["UnitFileState"] != "generated" || !isService || !unitPattern.MatchString(name) {
			continue
		}
		if _, err := os.Stat(filepath.Join(etc, "init.d", name)); err != nil {
			continue
		}
		props["UnitFileState"] = "disabled"
		if links, _ := filepath.Glob(filepath.Join(etc, "rc[2-5].d", "S[0-9][0-9]"+name)); len(links) > 0 {
			props["UnitFileState"] = "enabled"
		}
	}
}

// parseUnitStates maps each requested unit to its systemctl properties. systemctl
// prints one block per argument, in argument order. An alias such as sshd.service
// reports its target's Id, so blocks are matched by position. If a block is
// missing, positions are unreliable and only exact Ids count.
func parseUnitStates(units []string, raw string) map[string]map[string]string {
	states := map[string]map[string]string{}
	blocks := strings.Split(raw, "\n\n")
	for i, block := range blocks {
		props := map[string]string{}
		for line := range strings.SplitSeq(block, "\n") {
			if key, val, ok := strings.Cut(line, "="); ok {
				props[key] = val
			}
		}
		name := props["Id"]
		if len(blocks) == len(units) {
			name = units[i]
		}
		if name != "" {
			states[name] = props
		}
	}
	return states
}

// unitState is the state shown for a component's unit. A unit that was switched off
// on purpose, by disabling or masking it, only passes if the config allows it.
func unitState(props map[string]string, allowDisabled bool) string {
	state := props["ActiveState"]
	switch {
	case !slices.Contains([]string{"active", "inactive", "failed", "activating", "deactivating", "reloading"}, state):
		return "unknown"
	case state == "inactive" && props["LoadState"] == "not-found":
		return "not found"
	case state == "inactive" && allowDisabled && slices.Contains([]string{"disabled", "masked", "masked-runtime"}, props["UnitFileState"]):
		return "disabled"
	}
	return state
}

// siblingName matches a link target in the same directory as the link.
var siblingName = regexp.MustCompile(`^[0-9A-Za-z][0-9A-Za-z._-]*$`)

func manualVersion(c component) string {
	var input string
	switch {
	case c.File != "":
		path := c.File
		if c.FollowLink {
			target, err := os.Readlink(path)
			if err == nil && siblingName.MatchString(target) {
				path = filepath.Join(filepath.Dir(path), target)
			}
		}
		if file, info, err := openRegular(path); err == nil {
			data, err := io.ReadAll(io.LimitReader(file, 256<<10))
			if err == nil && fileUnchanged(file, info) {
				input = string(data)
			}
			file.Close()
		}
	case c.VersionGlob != "":
		matches, _ := filepath.Glob(c.VersionGlob)
		if len(matches) == 1 {
			input = filepath.Base(matches[0])
		}
	case len(c.Command) > 0:
		input = run(append([]string{"runuser", "-u", c.User, "--"}, c.Command...)...)
	case c.Container != "":
		input = run("docker", "inspect", "--format={{.Config.Image}}", c.Container)
	}
	if c.Pattern != "" {
		input = capture(regexp.MustCompile(c.Pattern), input)
	}
	return version(input)
}

func compareVersions(current, candidate string, c component) string {
	if current == "" || candidate == "" {
		return "unknown"
	}
	if current == candidate {
		return "up-to-date"
	}
	if c.CommitBranch != "" {
		if strings.SplitN(current, "+", 2)[0] < strings.SplitN(candidate, "+", 2)[0] {
			return "outdated"
		}
		return "unknown"
	}
	if c.StableSuffix != "" && (!strings.HasSuffix(current, c.StableSuffix) || !strings.HasSuffix(candidate, c.StableSuffix)) {
		return "unknown"
	}
	if _, err := runCommand(3*time.Second, nil, "dpkg", "--compare-versions", current, "lt", candidate); err == nil {
		return "outdated"
	}
	if _, err := runCommand(3*time.Second, nil, "dpkg", "--compare-versions", current, "gt", candidate); err == nil {
		return "up-to-date"
	}
	return "unknown"
}

func readServices(c configuration, apt aptData, upstream map[string]upstreamEntry, states map[string]map[string]string) []serviceRow {
	ordered := keys(c.Components)
	rows := make([]serviceRow, len(ordered))
	slots := make(chan struct{}, 6)
	var group sync.WaitGroup
	for i, label := range ordered {
		group.Go(func() {
			slots <- struct{}{}
			defer func() { <-slots }()
			probe := c.Components[label]
			row := serviceRow{Name: label, Unit: strptr(unitName(probe.Unit)), State: "n/a", Update: "n/a"}
			if row.Unit != nil {
				row.State = unitState(states[*row.Unit], probe.AllowDisabled)
			}
			if probe.Container != "" {
				row.State = run("docker", "inspect", "--format={{.State.Status}}", probe.Container)
				if !slices.Contains([]string{"running", "exited", "restarting", "paused", "dead", "created"}, row.State) {
					row.State = "unknown"
				}
			}
			switch {
			case probe.Package != "":
				current := apt.installed[probe.Package]
				row.Version = strptr(current)
				if current != "" && apt.local[probe.Package] {
					row.Candidate = strptr("n/a")
				} else {
					candidate := apt.candidates[probe.Package]
					row.Candidate = strptr(candidate)
					row.Update = compareVersions(current, candidate, probe)
					if _, held := apt.held[probe.Package]; held && row.Update == "outdated" {
						row.Update = "held"
					}
				}
			case probe.Repository != "":
				current := manualVersion(probe)
				row.Version = strptr(current)
				row.Candidate = upstream[label].Version
				candidate := ""
				if row.Candidate != nil {
					candidate = *row.Candidate
				}
				row.Update = compareVersions(current, candidate, probe)
			case probe.File != "" || probe.VersionGlob != "" || len(probe.Command) > 0:
				// A local version without an upstream source: show it, without an update check.
				row.Version, row.Candidate = strptr(manualVersion(probe)), strptr("n/a")
			default:
				row.Version, row.Candidate = strptr("n/a"), strptr("n/a")
			}
			rows[i] = row
		})
	}
	group.Wait()
	return rows
}

type jailDetail struct {
	Current []string `json:"current"`
	Bans    int      `json:"bans"`
	Matches int      `json:"matches"`
}

type banSnapshot struct {
	// Absent marks a host without Fail2ban, which is not a collection error.
	Absent    bool                   `json:"absent,omitempty"`
	Available bool                   `json:"available"`
	History   bool                   `json:"history"`
	Partial   bool                   `json:"partial"`
	Jails     map[string]*jailDetail `json:"jails"`
	Events    [][4]string            `json:"events"`
}

var (
	jailNames = regexp.MustCompile(`Jail list:[ \t]*([^\n]+)`)
	jailName  = regexp.MustCompile(`^[A-Za-z0-9_-]{1,60}$`)
	bannedIPs = regexp.MustCompile(`Banned IP list:[ \t]*([^\n]*)`)
	banLine   = regexp.MustCompile(`^(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d).*?\[([a-zA-Z0-9_-]+)\] (Found|Ban|Restore Ban|Unban) (\S+)`)
)

func normalizeIP(value string) string {
	address, err := netip.ParseAddr(value)
	if err != nil || address.Zone() != "" {
		return ""
	}
	return address.String()
}

func scanLog(path string, limit int64, visit func(string)) (bool, error) {
	f, _, err := openRegular(path)
	if err != nil {
		return false, err
	}
	defer f.Close()
	var reader io.Reader = f
	partial := false
	if strings.HasSuffix(path, ".gz") {
		compressed, err := gzip.NewReader(f)
		if err != nil {
			return false, err
		}
		defer compressed.Close()
		reader = compressed
	} else if info, err := f.Stat(); err == nil && info.Size() > limit {
		_, err := f.Seek(info.Size()-limit, io.SeekStart)
		if err != nil {
			return false, err
		}
		partial = true
	}
	limited := &io.LimitedReader{R: reader, N: limit}
	scanner := bufio.NewScanner(limited)
	scanner.Buffer(nil, int(limit)+1)
	for scanner.Scan() {
		visit(scanner.Text())
	}
	if err := scanner.Err(); err != nil {
		return false, err
	}
	if limited.N == 0 {
		var extra [1]byte
		n, err := io.ReadFull(reader, extra[:])
		if err != nil && err != io.EOF {
			return false, err
		}
		partial = partial || n != 0
	}
	return partial, nil
}

func readBans(c configuration, now time.Time) (banSnapshot, bool) {
	command := []string{"fail2ban-client"}
	logPath := "/var/log/fail2ban.log"
	if c.IsolatedFail2ban {
		command = append(command, "-s", c.deployment().Runtime+"/fail2ban.sock")
		logPath = "/var/log/" + c.deployment().UnitPrefix + "-fail2ban.log"
	}
	result := banSnapshot{Jails: map[string]*jailDetail{}, Events: [][4]string{}}
	if _, err := trustedCommand(command[0]); err != nil {
		result.Absent = true
		return result, true
	}
	status, err := runCommand(8*time.Second, nil, append(slices.Clone(command), "status")...)
	result.Available = err == nil
	if err != nil && !c.IsolatedFail2ban && unitState(showUnits([]string{"fail2ban.service"})["fail2ban.service"], true) == "disabled" {
		// Installed, but switched off on purpose.
		result.Absent = true
		return result, true
	}
	var group sync.WaitGroup
	slots := make(chan struct{}, 4)
	for name := range strings.SplitSeq(capture(jailNames, status), ",") {
		name = strings.TrimSpace(name)
		if !jailName.MatchString(name) || result.Jails[name] != nil || len(result.Jails) >= 128 {
			continue
		}
		detail := &jailDetail{}
		result.Jails[name] = detail
		group.Go(func() {
			slots <- struct{}{}
			defer func() { <-slots }()
			raw, err := runCommand(8*time.Second, nil, append(slices.Clone(command), "status", name)...)
			if err == nil {
				detail.Current = []string{}
				for _, item := range strings.Fields(capture(bannedIPs, raw)) {
					if ip := normalizeIP(item); ip != "" {
						detail.Current = append(detail.Current, ip)
					}
				}
			}
		})
	}
	group.Wait()
	ok := result.Available
	for _, detail := range result.Jails {
		ok = ok && detail.Current != nil
	}
	for _, suffix := range []string{"", ".1", ".1.gz", ".2", ".2.gz"} {
		counts := make(map[string]*jailDetail)
		var events [][4]string
		partial, err := scanLog(logPath+suffix, 1_000_000, func(line string) {
			m := banLine.FindStringSubmatch(line)
			if len(m) == 0 {
				return
			}
			when, err := time.ParseInLocation(time.DateTime, m[1], time.Local)
			ip := normalizeIP(m[4])
			if err != nil || when.Before(now.Add(-24*time.Hour)) || !jailName.MatchString(m[2]) || ip == "" {
				return
			}
			detail := counts[m[2]]
			if detail == nil {
				detail = &jailDetail{}
				counts[m[2]] = detail
			}
			if m[3] == "Found" {
				detail.Matches++
			} else {
				if m[3] == "Ban" {
					detail.Bans++
				}
				events = append(events, [4]string{m[1], m[2], m[3], ip})
			}
		})
		if err != nil {
			continue
		}
		result.History, result.Partial = true, result.Partial || partial
		for name, count := range counts {
			detail := result.Jails[name]
			if detail == nil {
				result.Jails[name] = count
				continue
			}
			detail.Matches += count.Matches
			detail.Bans += count.Bans
		}
		result.Events = append(result.Events, events...)
	}
	slices.SortFunc(result.Events, func(a, b [4]string) int { return -slices.Compare(a[:], b[:]) })
	result.Events = result.Events[:min(30, len(result.Events))]
	return result, ok
}

var (
	claudeState     = regexp.MustCompile(`(?m)^Claude access: (ON|OFF)$`)
	claudeDeadline  = regexp.MustCompile(`turns off automatically at \w+ (\d{4}-\d\d-\d\d \d\d:\d\d:\d\d) UTC`)
	upgradeFinished = regexp.MustCompile(`(?m)^(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d),\d+\s+INFO\s+All upgrades installed\b`)
)

func claudeStats(c configuration) (map[string]any, error) {
	if c.ClaudeAccess == "" {
		return nil, nil
	}
	raw := run(c.ClaudeAccess, "status")
	state := capture(claudeState, raw)
	if state == "" {
		return nil, errors.New("access status unavailable")
	}
	result := map[string]any{"claude_access": state, "claude_expiry": nil, "claude_saved_expiry": nil}
	if state == "ON" {
		if t, err := time.Parse(time.DateTime, capture(claudeDeadline, raw)); err == nil {
			result["claude_expiry"] = t.Unix()
		}
		if c.ClaudeExpiry != "" {
			saved, _ := readRegular(c.ClaudeExpiry, 32)
			if value, err := strconv.ParseInt(strings.TrimSpace(string(saved)), 10, 64); err == nil && value > 0 {
				result["claude_saved_expiry"] = value
			}
		}
	}
	return result, nil
}

func lastUpgrade() *string {
	files, _ := filepath.Glob("/var/log/unattended-upgrades/unattended-upgrades.log*")
	var last string
	for _, path := range files[:min(8, len(files))] {
		var latest string
		_, err := scanLog(path, 524288, func(line string) {
			latest = max(latest, capture(upgradeFinished, line))
		})
		if err == nil {
			last = max(last, latest)
		}
	}
	return strptr(last)
}

func tlsStats(path string, now time.Time) (map[string]any, error) {
	if path == "" {
		return nil, nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, errors.New("certificate unavailable")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, err
	}
	return map[string]any{
		"tls_expiry_utc": cert.NotAfter.UTC().Format("2006-01-02 15:04:05Z"),
		"tls_days":       int(math.Floor(cert.NotAfter.Sub(now).Hours() / 24)),
	}, nil
}

func readSystem() (map[string]any, error) {
	stats, err := hostSystemStats()
	if err != nil {
		return nil, err
	}
	mem, err := os.Open("/proc/meminfo")
	if err != nil {
		return nil, err
	}
	defer mem.Close()
	var total, avail int64
	scan := bufio.NewScanner(mem)
	for scan.Scan() {
		f := strings.Fields(scan.Text())
		if len(f) < 2 {
			continue
		}
		switch f[0] {
		case "MemTotal:":
			total, _ = strconv.ParseInt(f[1], 10, 64)
		case "MemAvailable:":
			avail, _ = strconv.ParseInt(f[1], 10, 64)
		}
	}
	if total <= 0 || avail <= 0 {
		return nil, errors.New("memory readings unavailable")
	}
	loadRaw, err := os.ReadFile("/proc/loadavg")
	f := strings.Fields(string(loadRaw))
	if err != nil || len(f) < 3 {
		return nil, errors.New("load average unavailable")
	}
	load := [3]float64{}
	for i := range load {
		load[i], err = strconv.ParseFloat(f[i], 64)
		if err != nil {
			return nil, err
		}
	}
	_, rebootErr := os.Stat("/run/reboot-required")
	stats["reboot_required"] = rebootErr == nil
	stats["load"] = load
	stats["memory_used_mib"] = (total - avail) / 1024
	stats["memory_total_mib"] = total / 1024
	return stats, nil
}

func collect(c configuration, state string, observeOnly bool) error {
	started := time.Now()
	if os.Geteuid() != 0 {
		return errors.New("collector requires root")
	}
	unlock, err := lockState(state)
	if err != nil {
		return err
	}
	defer unlock()
	snapshot := statusSnapshot{Generated: started.Unix(), Stats: map[string]any{}, Errors: []string{}}
	if c.Components, err = effectiveComponents(c); err != nil {
		snapshot.Errors = append(snapshot.Errors, detectionSource)
		fmt.Fprintln(os.Stderr, detectionSource+":", err)
	}
	var apt aptData
	var latest map[string]upstreamEntry
	var states map[string]map[string]string
	var mutex sync.Mutex
	report := func(source string, err error) {
		mutex.Lock()
		defer mutex.Unlock()
		snapshot.Errors = append(snapshot.Errors, source)
		fmt.Fprintln(os.Stderr, source+":", err)
	}
	mergeStats := func(source string, read func() (map[string]any, error)) {
		result, err := read()
		if err != nil {
			report(source, err)
		}
		mutex.Lock()
		defer mutex.Unlock()
		for key, value := range result {
			snapshot.Stats[key] = value
		}
	}
	listeners, socketProblems := kernelListeners("/proc/net")
	jobs := []func(){
		func() { apt = readAPT(c) },
		func() {
			var err error
			latest, err = readUpstream(c, state, started)
			if err != nil {
				report("upstream versions", err)
			}
		},
		func() { states = unitStates(c) },
		func() { mergeStats("system readings", readSystem) },
		func() {
			mergeStats("APT list age", func() (map[string]any, error) { return aptListsRefreshed("/var/lib/apt") })
		},
		func() {
			mergeStats("TLS certificate", func() (map[string]any, error) { return tlsStats(c.TLSCert, started) })
		},
		func() {
			mergeStats("Claude SSH status", func() (map[string]any, error) { return claudeStats(c) })
		},
		func() {
			mergeStats("failed system units", func() (map[string]any, error) {
				raw, err := runCommand(8*time.Second, nil, "systemctl", "list-units", "--failed", "--no-legend", "--plain", "--no-pager")
				if err != nil {
					return map[string]any{"failed_units": nil}, err
				}
				failed := []string{}
				for line := range strings.SplitSeq(raw, "\n") {
					fields := strings.Fields(line)
					if len(fields) > 0 && unitPattern.MatchString(fields[0]) {
						failed = append(failed, fields[0])
					}
				}
				return map[string]any{"failed_units": failed}, nil
			})
		},
		func() {
			mergeStats("unattended upgrade history", func() (map[string]any, error) {
				return map[string]any{"last_unattended_upgrade": lastUpgrade()}, nil
			})
		},
		func() {
			var ok bool
			snapshot.Fail2ban, ok = readBans(c, started)
			if !ok {
				report("fail2ban", errors.New("jail status unavailable"))
			}
		},
		func() {
			var err error
			snapshot.Inventory, err = collectInventory(c, state, started, listeners, socketProblems, observeOnly)
			if err != nil {
				report("inventory", err)
			}
		},
	}
	if c.WatchPath != "" && c.WatchUser != "" {
		jobs = append(jobs, func() {
			mergeStats("watched directory", func() (map[string]any, error) {
				raw, err := runCommand(10*time.Second, nil, "runuser", "-u", c.WatchUser, "--", "du", "-sx", "-B1", "--", c.WatchPath)
				if err == nil {
					before, _, _ := strings.Cut(raw, "\t")
					var size int64
					size, err = strconv.ParseInt(before, 10, 64)
					if err == nil {
						return map[string]any{"watched_directory_gib": math.Round(float64(size)*100/(1<<30)) / 100}, nil
					}
				}
				return map[string]any{"watched_directory_gib": nil}, err
			})
		})
	}
	inParallel(jobs...)
	snapshot.Stats["public_listeners"] = publicListeners(c, listeners)
	if len(socketProblems) != 0 {
		report("public listeners", errors.New("socket census incomplete"))
	}
	if !apt.ok {
		report("APT", errors.New("APT data incomplete"))
	}
	snapshot.APTLocal, snapshot.APTUpdates, snapshot.APTHeld = apt.localCount, apt.updates, apt.held
	snapshot.APTSecurity = apt.security
	snapshot.Services = readServices(c, apt, latest, states)
	sort.Strings(snapshot.Errors)
	snapshot.Collection = collectionMetrics{
		Seconds: math.Round(time.Since(started).Seconds()*100) / 100,
		RSS:     math.Round(peakRSS()*10) / 10,
	}
	return writeJSON(filepath.Join(state, "status.json"), 0640, snapshot)
}
