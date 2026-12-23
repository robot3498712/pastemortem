package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
)

type installedDashboard struct {
	Settings deploymentConfig
	Files    []string
	Jail     bool
	Firewall bool
	Port     int
}

func (d deploymentConfig) recordPath() string {
	return layoutFor(d.Config).records + "/" + d.UnitPrefix + ".json"
}
func (d deploymentConfig) enabledUnits() []string {
	return []string{d.UnitPrefix + ".socket", d.UnitPrefix + "-action.path", d.UnitPrefix + "-collect.timer"}
}

func deploymentCommand(action string, args []string) error {
	f := flag.NewFlagSet(action, flag.ContinueOnError)
	config := f.String("config", defaultConfig(), "host configuration")
	root := f.String("root", "", "existing staging directory (no host commands)")
	dry := f.Bool("dry-run", false, "show file changes and commands")
	legacy := f.Bool("legacy", false, "use the existing Go dashboard wiring for upgrade or rollback")
	if err := f.Parse(args); err != nil {
		return err
	}
	if f.NArg() != 0 || (*legacy && action != "upgrade" && action != "rollback") {
		return errors.New("unexpected deployment arguments")
	}
	p := installPlan{dry: *dry}
	if *root != "" {
		abs, err := filepath.Abs(*root)
		if err != nil {
			return err
		}
		resolved, err := filepath.EvalSymlinks(abs)
		if err != nil {
			return err
		}
		p.root = resolved
		info, err := os.Stat(resolved)
		if err != nil || !info.IsDir() || filepath.Dir(resolved) == resolved {
			return errors.New("--root must be an existing staging directory other than the filesystem root")
		}
		if action != "install" {
			*config = p.at(*config)
		}
	} else if !*dry && (runtime.GOOS != "linux" || os.Geteuid() != 0) {
		return errors.New("host deployment requires root on Linux")
	}
	cfg, err := loadConfig(*config, action != "install")
	if err != nil {
		return err
	}
	cfg.Hostname = strings.ToLower(cfg.Hostname)
	d := cfg.Deployment
	d.defaults()
	if err := d.validate(); err != nil {
		return err
	}
	if p.root == "" && !*dry {
		unlock, err := lockState("/run")
		if err != nil {
			return err
		}
		defer unlock()
	}
	recordFile, err := readInstallFile(p.at(d.recordPath()))
	if err != nil {
		return err
	}
	var record installedDashboard
	if recordFile.data != nil {
		if err := json.Unmarshal(recordFile.data, &record); err != nil {
			return fmt.Errorf("invalid install record: %w", err)
		}
		if err := record.Settings.validate(); err != nil || record.Settings.recordPath() != d.recordPath() ||
			record.Settings.Config != d.Config || record.Settings.Binary != d.Binary ||
			record.Settings.UnitPrefix != d.UnitPrefix || record.Port != cfg.Port {
			return errors.New("deployed layout differs from the configuration")
		}
	}
	var binary []byte
	if action == "install" || action == "upgrade" {
		exe, err := os.Executable()
		if err != nil {
			return err
		}
		binary, err = os.ReadFile(exe)
		if err != nil {
			return err
		}
	}
	switch action {
	case "install":
		if recordFile.data != nil {
			return errors.New("this dashboard is already managed; use upgrade")
		}
		err = p.fresh(cfg, d, *config, binary)
	case "uninstall":
		if recordFile.data == nil {
			return errors.New("uninstall requires a managed install record")
		}
		err = p.uninstall(record)
	case "upgrade", "rollback":
		if recordFile.data == nil {
			if !*legacy {
				return errors.New("no managed install record; use --legacy for an existing Go deployment")
			}
			err = p.legacy(d, *config, cfg)
		} else {
			d = record.Settings
		}
		if err == nil {
			err = p.replaceRelease(action, cfg, d, binary, recordFile.data != nil)
		}
		if err == nil && action == "upgrade" && recordFile.data != nil {
			err = p.ensureShortcut(record, recordFile)
		}
	}
	if err != nil {
		return err
	}
	if err := p.run(os.Stdout); err != nil {
		return err
	}
	if action == "install" {
		fmt.Printf("Dashboard URL: https://%s%s/\n", cfg.authority(), cfg.Path)
		fmt.Println("Set the password interactively:", quoteCommand([]string{"sudo", d.Binary, "password", "-state", d.State}))
		fmt.Println("Review the initial inventory after the first collection:", quoteCommand([]string{"sudo", d.Binary, "inventory", "-config", d.Config, "-state", d.State}))
	}
	return nil
}

func webCommands(server string) (test, reload []string) {
	if server == "apache" {
		return []string{"apache2ctl", "configtest"}, []string{"systemctl", "reload", "apache2"}
	}
	return []string{"nginx", "-t"}, []string{"systemctl", "reload", "nginx"}
}

func systemActive(name string) bool {
	return execute([]string{"systemctl", "is-active", "--quiet", name}) == nil
}

func (p *installPlan) detectWeb(choice string) (string, error) {
	if p.root != "" && choice == "auto" {
		return "nginx", nil
	}
	var found []string
	for _, server := range []struct{ name, service, dir, tool string }{
		{"nginx", "nginx", "/etc/nginx/conf.d", "nginx"}, {"apache", "apache2", "/etc/apache2/sites-enabled", "apache2ctl"},
	} {
		if choice != "auto" && choice != server.name {
			continue
		}
		if p.root != "" {
			return server.name, nil
		}
		_, toolErr := exec.LookPath(server.tool)
		info, dirErr := os.Stat(server.dir)
		if toolErr == nil && dirErr == nil && info.IsDir() && systemActive(server.service) {
			found = append(found, server.name)
		}
	}
	if len(found) != 1 {
		return "", errors.New("web setup requires one active Debian nginx or Apache service; select deployment.web_server when both are active")
	}
	return found[0], nil
}

func isAccount(name string, uid uint32) bool {
	account, err := user.Lookup(name)
	return err == nil && account.Uid == strconv.FormatUint(uint64(uid), 10)
}

// logRotation keeps the auth log from growing without limit. copytruncate needs no
// signal to the web server, and both servers open the log for appending. logrotate
// demands the su line where /var/log is group-writable, as on Ubuntu.
func logRotation(log string) string {
	return "# Managed by pastemortem install\n" + log + " {\n    weekly\n    rotate 8\n    maxsize 10M\n    missingok\n    notifempty\n    compress\n    copytruncate\n    su root adm\n}\n"
}

func ufwRule(d deploymentConfig, port int, remove bool) []string {
	args := []string{"ufw"}
	if remove {
		args = append(args, "--force", "delete")
	}
	return append(args, "allow", fmt.Sprintf("%d/tcp", port), "comment", d.label())
}

func (p *installPlan) capabilities(d deploymentConfig, port int, proxied bool) (jail, firewall bool, err error) {
	switch {
	case proxied:
		fmt.Println("Fail2ban skipped: firewall bans cannot reach the client behind a proxy; auth logging stays enabled.")
	case d.SkipJail:
		fmt.Println("Fail2ban skipped by configuration; auth logging stays enabled.")
	case p.root != "":
		fmt.Println("Staging renders Fail2ban files and previews the UFW rule without invoking host services.")
		jail = true
	case systemActive("fail2ban"):
		_, lookup := exec.LookPath("fail2ban-client")
		jail = lookup == nil
		if !jail {
			fmt.Println("Fail2ban skipped: fail2ban-client is unavailable.")
		}
	default:
		fmt.Println("Fail2ban skipped: service unavailable or inactive.")
	}

	if d.SkipUFW {
		fmt.Println("UFW skipped by configuration.")
		return jail, false, nil
	}
	if p.root != "" {
		return jail, true, nil
	}
	if _, err := exec.LookPath("ufw"); err != nil {
		fmt.Println("UFW skipped: command unavailable.")
		return jail, false, nil
	}
	if p.dry && os.Geteuid() != 0 {
		fmt.Println("UFW rule is conditional on a root check of active status and pre-existing rules.")
		return jail, true, nil
	}
	status, err := output("ufw", "status")
	if err != nil {
		return jail, false, err
	}
	if !strings.HasPrefix(string(status), "Status: active") {
		fmt.Println("UFW skipped: firewall inactive.")
		return jail, false, nil
	}
	for _, line := range strings.Split(string(status), "\n") {
		// Preserve existing policies for this port, including source-specific and deny rules.
		fields := strings.Fields(line)
		if len(fields) > 0 && (fields[0] == fmt.Sprintf("%d/tcp", port) || fields[0] == fmt.Sprint(port)) {
			fmt.Println("UFW skipped: existing policy for this port will be preserved.")
			return jail, false, nil
		}
	}
	return jail, true, nil
}

func (p *installPlan) account(d deploymentConfig) error {
	if p.root != "" {
		p.command([]string{"useradd", "--system", "--user-group", "--home-dir", d.State, "--shell", "/usr/sbin/nologin", d.User}, nil)
		return nil
	}
	if _, err := output("getent", "passwd", d.WebUser); err != nil {
		return fmt.Errorf("web worker user %s is unavailable", d.WebUser)
	}
	if _, err := output("getent", "group", d.WebUser); err != nil {
		return fmt.Errorf("web worker group %s is unavailable", d.WebUser)
	}
	if data, err := output("getent", "passwd", d.User); err == nil {
		fields := strings.Split(strings.TrimSpace(string(data)), ":")
		group, groupErr := output("getent", "group", d.User)
		groupFields := strings.Split(strings.TrimSpace(string(group)), ":")
		if len(fields) != 7 || groupErr != nil || len(groupFields) != 4 ||
			fields[3] != groupFields[2] || fields[5] != d.State || fields[6] != "/usr/sbin/nologin" {
			return errors.New("existing dashboard identity differs from the requested service account")
		}
		fmt.Println("Reusing the dashboard service account.")
		return nil
	}
	if _, err := output("getent", "group", d.User); err == nil {
		return errors.New("dashboard group exists without the matching dashboard account")
	}
	p.command([]string{"useradd", "--system", "--user-group", "--home-dir", d.State, "--shell", "/usr/sbin/nologin", d.User}, []string{"userdel", d.User})
	return nil
}

func (p *installPlan) fresh(c configuration, d deploymentConfig, configPath string, binary []byte) error {
	server, err := p.detectWeb(d.WebServer)
	if err != nil {
		return err
	}
	d.WebServer = server
	fmt.Println("Web server:", server)
	if p.root == "" {
		listeners, err := output("ss", "-H", "-ltn", fmt.Sprintf("sport = :%d", c.Port))
		if err != nil {
			return err
		}
		if len(bytes.TrimSpace(listeners)) != 0 {
			return fmt.Errorf("TCP port %d already has a listener; fresh install needs a dedicated port", c.Port)
		}
	}
	cidrs, err := d.Proxy.trustedCIDRs(configPath)
	if err != nil {
		return err
	}
	nginxRealIP := server == "nginx"
	if nginxRealIP && p.root == "" {
		version, err := exec.Command("nginx", "-V").CombinedOutput()
		if err != nil {
			return fmt.Errorf("detect nginx real-IP support: %w", err)
		}
		nginxRealIP = bytes.Contains(version, []byte("--with-http_realip_module"))
		if len(cidrs) > 0 && !nginxRealIP {
			return errors.New("trusted proxy setup requires nginx's HTTP real-IP module")
		}
	}
	jail, firewall, err := p.capabilities(d, c.Port, len(cidrs) > 0)
	if err != nil {
		return err
	}
	if jail {
		fmt.Println("Fail2ban: plan an auth-failure jail for direct traffic.")
	}
	if firewall {
		fmt.Printf("UFW: plan an allow rule for %d/tcp.\n", c.Port)
	}
	if len(cidrs) > 0 {
		fmt.Printf("Trusted proxy: use %s from %d CIDRs for rate limits and auth logging.\n", d.Proxy.Header, len(cidrs))
	}
	if d.Proxy.Only {
		fmt.Println("Trusted proxy only: the vhost closes connections whose TCP peer is neither a trusted proxy nor loopback.")
	}
	if err := p.account(d); err != nil {
		return err
	}
	if err := p.dir(d.State, 0750|os.ModeSetgid, d.User); err != nil {
		return err
	}
	if err := p.dir(d.State+"/inventory", 0700, ""); err != nil {
		return err
	}
	if err := p.dir(d.Runtime, 0755, ""); err != nil {
		return err
	}
	if entries, err := os.ReadDir(p.at(d.Runtime + "/spool")); err == nil && len(entries) != 0 {
		return errors.New("dashboard action spool is not empty")
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := p.dir(d.Runtime+"/spool", 0730|os.ModeSticky, d.User); err != nil {
		return err
	}
	if d.SelfSigned {
		if c.TLSCert != "" || c.TLSKey != "" {
			return errors.New("self_signed and supplied TLS paths are mutually exclusive")
		}
		c.TLSCert, c.TLSKey = d.State+"/tls.crt", d.State+"/tls.key"
		if err := p.selfSigned(c); err != nil {
			return err
		}
	}
	if !safeDeploymentPath(c.TLSCert) || !safeDeploymentPath(c.TLSKey) || c.TLSCert == c.TLSKey {
		return errors.New("set distinct tls_cert and tls_key paths or choose self_signed TLS")
	}
	if !d.SelfSigned && p.root == "" && (!p.dry || os.Geteuid() == 0) {
		for _, name := range []string{c.TLSCert, c.TLSKey} {
			info, err := os.Stat(name)
			if err != nil || !info.Mode().IsRegular() {
				return fmt.Errorf("TLS file unavailable: %s", name)
			}
		}
	}
	webTest, webReload := webCommands(server)
	// Register recovery before writing files. Reload the old configuration after files are restored.
	var webChanged, jailChanged, systemdChanged bool
	p.afterAttempt(&webChanged, webTest, webReload)
	if jail {
		p.afterAttempt(&jailChanged, []string{"fail2ban-client", "-t"}, []string{"fail2ban-client", "reload"})
	}
	p.afterAttempt(&systemdChanged, []string{"systemctl", "daemon-reload"})

	record := installedDashboard{Settings: d, Jail: jail, Firewall: firewall, Port: c.Port}
	name := d.label()
	assets := path.Dir(d.Binary) + "/web"
	view := webRender{
		Host: c.Hostname, Authority: c.authority(), Route: c.Path + "/", Port: c.Port,
		Name: name, Socket: d.Runtime + "/http.sock", Assets: assets, AuthLog: d.AuthLog,
		TLSCert: c.TLSCert, TLSKey: c.TLSKey, ClientHeader: d.Proxy.Header, CIDRs: cidrs, NginxRealIP: nginxRealIP,
		ProxyOnly: d.Proxy.Only,
	}
	rendered, err := renderWeb(server, view)
	if err != nil {
		return err
	}
	site := "/etc/nginx/conf.d/" + name + ".conf"
	if server == "apache" {
		site = "/etc/apache2/sites-enabled/" + name + ".conf"
	}
	if err := p.dir(path.Dir(d.AuthLog), 0755, ""); err != nil {
		return err
	}
	if log, err := os.Lstat(p.at(d.AuthLog)); errors.Is(err, os.ErrNotExist) {
		p.file(d.AuthLog, diskFile{}, diskFile{data: []byte{}, mode: 0600}, false)
	} else if err != nil || !log.Mode().IsRegular() || (p.root == "" && log.Mode().Perm()&0022 != 0) {
		return errors.New("expected a regular, protected dashboard auth log")
	} else if uid, _ := fileOwner(log); p.root == "" && uid != 0 && !isAccount(d.WebUser, uid) {
		// nginx hands its logs to the worker user when it reopens them after a rotation.
		return errors.New("the dashboard auth log must be owned by root or the web worker user")
	}

	add := func(name string, data []byte, mode os.FileMode, secret bool) error {
		for _, target := range record.Files {
			if name == target {
				return fmt.Errorf("duplicate install target %s", name)
			}
		}
		if name == d.recordPath() || name == d.AuthLog || name == c.TLSCert || name == c.TLSKey || name == d.Binary+".previous" {
			return fmt.Errorf("conflicting install target %s", name)
		}
		if err := p.dir(path.Dir(name), 0755, ""); err != nil {
			return err
		}
		prior, err := readInstallFile(p.at(name))
		if err != nil {
			return err
		}
		if prior.data != nil {
			return fmt.Errorf("fresh install would overwrite %s", name)
		}
		p.file(name, prior, diskFile{data: data, mode: mode}, secret)
		record.Files = append(record.Files, name)
		return nil
	}

	input, err := os.ReadFile(configPath)
	if err != nil {
		return err
	}
	var configDoc map[string]json.RawMessage
	if err := json.Unmarshal(input, &configDoc); err != nil {
		return errors.New("invalid or trailing JSON in host config")
	}
	// The CIDR file is deployment input. Persist its resolved list for a self-contained host config.
	d.Proxy.CIDRs, d.Proxy.File = cidrs, ""
	configDoc["deployment"], err = json.Marshal(d)
	if err != nil {
		return err
	}
	configDoc["tls_cert"], _ = json.Marshal(c.TLSCert)
	configDoc["tls_key"], _ = json.Marshal(c.TLSKey)
	configDoc["hostname"], _ = json.Marshal(c.Hostname)
	// Fresh installs list common installed services unless the host JSON opts out.
	if _, set := configDoc["auto_components"]; !set {
		configDoc["auto_components"] = json.RawMessage("true")
	} else if len(c.Components) == 0 && !c.AutoComponents {
		return errors.New("list components or remove \"auto_components\": false")
	}
	installedConfig, err := json.MarshalIndent(configDoc, "", "  ")
	if err != nil {
		return err
	}
	for _, file := range []struct {
		name   string
		data   []byte
		mode   os.FileMode
		secret bool
	}{
		{d.Binary, binary, 0755, false}, {d.Config, append(installedConfig, '\n'), 0640, true},
		{assets + "/dashboard.css", stylesheet, 0644, false}, {assets + "/dashboard.js", javascript, 0644, false},
		{site, []byte(rendered), 0644, false},
		{"/etc/tmpfiles.d/" + name + ".conf", []byte("d " + d.Runtime + " 0755 root root -\nd " + d.Runtime + "/spool 1730 root " + d.User + " -\n"), 0644, false},
	} {
		if err := add(file.name, file.data, file.mode, file.secret); err != nil {
			return err
		}
	}
	// Logs in a subdirectory, such as /var/log/nginx, already have a rotation rule there.
	if path.Dir(d.AuthLog) == "/var/log" {
		if err := add("/etc/logrotate.d/"+name, []byte(logRotation(d.AuthLog)), 0644, false); err != nil {
			return err
		}
	}
	// The unprivileged web service needs the host config. Keep it restricted to its own group.
	p.command([]string{"chgrp", d.User, d.Config}, nil)
	unitFiles := d.unitFiles()
	for _, suffix := range []string{".socket", "-web.service", "-action.service", "-collect.service", "-collect.timer", "-action.path"} {
		unit := d.UnitPrefix + suffix
		if err := add("/etc/systemd/system/"+unit, []byte(unitFiles[unit]), 0644, false); err != nil {
			return err
		}
	}
	if shortcut, ok := p.shortcutTarget(d); ok {
		if err := add(shortcut, inventoryScript(d), 0755, false); err != nil {
			return err
		}
	}
	if jail {
		if err := add("/etc/fail2ban/filter.d/"+name+".conf", []byte(jailFilter), 0644, false); err != nil {
			return err
		}
		if err := add("/etc/fail2ban/jail.d/"+name+".local", []byte(renderJail(name, d.AuthLog, c.Port)), 0644, false); err != nil {
			return err
		}
	}
	if err := p.dir(path.Dir(d.recordPath()), 0755, ""); err != nil {
		return err
	}
	recordJSON, err := json.MarshalIndent(record, "", "  ")
	if err != nil {
		return err
	}
	p.file(d.recordPath(), diskFile{}, diskFile{data: append(recordJSON, '\n'), mode: 0600}, true)

	p.command(webTest, nil)
	if jail {
		p.command([]string{"fail2ban-client", "-t"}, nil)
	}
	p.command([]string{"systemd-tmpfiles", "--create", "/etc/tmpfiles.d/" + name + ".conf"}, nil)
	p.mark(&systemdChanged)
	p.command([]string{"systemctl", "daemon-reload"}, nil)
	p.enable(d, d.UnitPrefix+".socket")
	p.probe(c, d, false)
	p.mark(&webChanged)
	p.command(webReload, nil)
	p.probe(c, d, true)
	if jail {
		p.mark(&jailChanged)
		p.command([]string{"fail2ban-client", "reload"}, nil)
		p.command([]string{"fail2ban-client", "status", name}, nil)
	}
	if firewall {
		p.command(ufwRule(d, c.Port, false), ufwRule(d, c.Port, true))
	}
	p.enable(d, d.UnitPrefix+"-action.path")
	p.enable(d, d.UnitPrefix+"-collect.timer")
	return nil
}

func (d deploymentConfig) collectUnit() string { return d.UnitPrefix + "-collect.service" }

// inventoryShortcut is the root command for inventory review, pastemortem-inventory by default.
func (d deploymentConfig) inventoryShortcut() string {
	return "/usr/local/sbin/" + d.UnitPrefix + "-inventory"
}

func inventoryScript(d deploymentConfig) []byte {
	return []byte("#!/bin/sh\n# Managed by pastemortem install. Review the dashboard inventory as root.\nexec " +
		quoteCommand([]string{d.Binary, "inventory", "-config", d.Config, "-state", d.State}) + " \"$@\"\n")
}

// shortcutTarget reports whether the installer can own the inventory shortcut.
// An existing entry, such as a hand-made symlink, is left alone.
func (p *installPlan) shortcutTarget(d deploymentConfig) (string, bool) {
	name := d.inventoryShortcut()
	if _, err := os.Lstat(p.at(name)); err == nil || !errors.Is(err, os.ErrNotExist) {
		fmt.Println("Inventory shortcut skipped:", name, "already exists and stays unmanaged.")
		return name, false
	}
	if err := p.dir(path.Dir(name), 0755, ""); err != nil {
		fmt.Println("Inventory shortcut skipped:", err)
		return name, false
	}
	return name, true
}

// ensureShortcut adds the inventory shortcut to a managed install that predates it
// and records it, so uninstall removes it.
func (p *installPlan) ensureShortcut(record installedDashboard, recordFile diskFile) error {
	d := record.Settings
	name := d.inventoryShortcut()
	if slices.Contains(record.Files, name) {
		return nil
	}
	name, ok := p.shortcutTarget(d)
	if !ok {
		return nil
	}
	p.file(name, diskFile{}, diskFile{data: inventoryScript(d), mode: 0755}, false)
	record.Files = append(slices.Clone(record.Files), name)
	recordJSON, err := json.MarshalIndent(record, "", "  ")
	if err != nil {
		return err
	}
	p.file(d.recordPath(), recordFile, diskFile{data: append(recordJSON, '\n'), mode: 0600, group: recordFile.group}, true)
	return nil
}

func (p *installPlan) enable(d deploymentConfig, unit string) {
	stop := []string{"systemctl", "disable", "--now", "--no-reload", unit}
	if unit == d.UnitPrefix+".socket" && p.root == "" {
		p.steps = append(p.steps, installStep{undo: func() error {
			return execute([]string{"systemctl", "stop", d.UnitPrefix + "-web.service", d.UnitPrefix + ".socket"})
		}})
	}
	p.command([]string{"systemctl", "enable", "--now", "--no-reload", unit}, stop)
}
