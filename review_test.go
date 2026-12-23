package main

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func currentSnapshot() *statusSnapshot {
	now := time.Now().Unix()
	return &statusSnapshot{Generated: now, APTUpdates: map[string][2]string{},
		Stats: map[string]any{"failed_units": []any{}, "apt_lists_refreshed": float64(now - 3600)}}
}

func exportOf(c configuration, s *statusSnapshot, stale bool) string {
	return promptExport(c, s, activeWarnings(s, stale), readings(s.Stats))
}

func writeTemp(t *testing.T, name, content string) string {
	t.Helper()
	file := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(file, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	return file
}

func TestReportListsServicesUnknownToTheWebConfig(t *testing.T) {
	s := currentSnapshot()
	s.Services = []serviceRow{{Name: "Added later", Unit: strptr("later.service"), State: "failed", Update: "n/a"}}
	c := configuration{Components: map[string]component{"Old": {}}}
	if export := exportOf(c, s, false); !hasLine(export, "Service problem: Added later (later.service) is failed") || strings.Contains(export, "nothing below needs") {
		t.Errorf("flagged service missing:\n%s", export)
	}
}

func TestWebServiceRereadsConfig(t *testing.T) {
	const base = `{"hostname":"status.example.org","ssh_alias":"example","components":{"A":{}}`
	file := writeTemp(t, "host.json", base+"}")
	c, err := readConfig(file)
	if err != nil {
		t.Fatal(err)
	}
	web := newWeb(c, "", "")
	web.configPath = file
	if got := web.currentConfig(); len(got.MaintenanceNotes) != 0 || got.reloadWarning != "" {
		t.Fatalf("initial config: %+v", got)
	}
	write := func(content string) {
		t.Helper()
		if err := os.WriteFile(file, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write(base + `,"maintenance_notes":["Back up first."]}`)
	if got := web.currentConfig(); !reflect.DeepEqual(got.MaintenanceNotes, []string{"Back up first."}) {
		t.Fatalf("edited config not used: %+v", got)
	}
	write("{broken")
	got := web.currentConfig()
	if len(got.MaintenanceNotes) != 1 || got.reloadWarning == "" {
		t.Fatalf("broken config: %+v", got)
	}
	page := buildPage(got, currentSnapshot(), "", "", false, false, time.Now())
	if !strings.Contains(page.Export, "Warning: "+got.reloadWarning) || page.Quiet {
		t.Error("broken config is not reported")
	}
	write(strings.Replace(base, "status.", "other.", 1) + "}")
	if got := web.currentConfig(); got.Hostname != "status.example.org" || !strings.Contains(got.reloadWarning, "Restart") {
		t.Fatalf("address changed without a restart: %+v", got)
	}
	write(base + "}")
	if got := web.currentConfig(); got.reloadWarning != "" {
		t.Fatalf("warning stays after the file is repaired: %q", got.reloadWarning)
	}
}

func TestReportNeverDropsUpgradesSilently(t *testing.T) {
	s := currentSnapshot()
	for i := range maxNamedUpdates + 15 {
		s.APTUpdates[fmt.Sprintf("pkg%04d", i)] = [2]string{"1", "2"}
	}
	export := exportOf(configuration{}, s, false)
	if got := strings.Count(export, "\nAPT upgrade: "); got != maxNamedUpdates {
		t.Errorf("%d packages named", got)
	}
	if !hasLine(export, "APT upgrades not named here: 15. The APT step covers them too.") {
		t.Error("omitted packages are not mentioned")
	}
}

func TestOldDataIsNeverAnAllClear(t *testing.T) {
	const allClear = "nothing below needs an update"
	if export := exportOf(configuration{}, currentSnapshot(), false); !strings.Contains(export, allClear) || strings.Contains(export, "- Refresh first:") {
		t.Fatalf("current healthy host:\n%s", export)
	}
	for name, change := range map[string]func(*statusSnapshot) bool{
		"stale snapshot": func(*statusSnapshot) bool { return true },
		"old package lists": func(s *statusSnapshot) bool {
			s.Stats["apt_lists_refreshed"] = float64(s.Generated - 5*86400)
			return false
		},
		"no upgrade list":      func(s *statusSnapshot) bool { s.APTUpdates = nil; return false },
		"failed units unknown": func(s *statusSnapshot) bool { s.Stats["failed_units"] = nil; return false },
		"detection failed":     func(s *statusSnapshot) bool { s.Errors = []string{detectionSource}; return false },
		"incomplete APT data":  func(s *statusSnapshot) bool { s.Errors = []string{"APT"}; return false },
	} {
		s := currentSnapshot()
		stale := change(s)
		export := exportOf(configuration{}, s, stale)
		if strings.Contains(export, allClear) || !strings.Contains(export, "- Refresh first: run sudo apt-get update") || !strings.Contains(export, "\n- APT: ") {
			t.Errorf("%s gives an all-clear:\n%s", name, export)
		}
	}
}

func TestAPTListAge(t *testing.T) {
	root := t.TempDir()
	if got, _ := aptListsRefreshed(root); got["apt_lists_refreshed"] != nil {
		t.Errorf("missing lists: %v", got)
	}
	old, recent := time.Now().Add(-240*time.Hour), time.Now().Add(-time.Hour).Truncate(time.Second)
	for name, when := range map[string]time.Time{"lists": old, "periodic/update-success-stamp": recent} {
		if err := os.MkdirAll(filepath.Join(root, name), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(filepath.Join(root, name), when, when); err != nil {
			t.Fatal(err)
		}
	}
	if got, _ := aptListsRefreshed(root); got["apt_lists_refreshed"] != recent.Unix() {
		t.Errorf("newest refresh not used: %v", got)
	}
}

func TestHeldPackages(t *testing.T) {
	updates := map[string][2]string{"curl": {"8.1", "8.2"}, "tzdata": {"1", "2"}}
	held := splitHeld(updates, "tzdata:armhf\nnot-upgradable")
	if len(updates) != 1 || len(held) != 1 || held["tzdata"] != [2]string{"1", "2"} {
		t.Fatalf("updates %v, held %v", updates, held)
	}
	s := currentSnapshot()
	s.APTHeld = held
	s.Services = []serviceRow{{Name: "Time zones", State: "n/a", Update: "held"}}
	export := exportOf(configuration{}, s, false)
	if !hasLine(export, "Held package, do not upgrade: tzdata 1 (2 available)") || strings.Contains(export, "APT upgrade:") || !strings.Contains(export, "nothing below needs an update") {
		t.Errorf("held package treated as work:\n%s", export)
	}
}

func TestNamesAcceptedInConfig(t *testing.T) {
	config := func(fields string) string {
		return writeTemp(t, "host.json", `{"hostname":"status.example.org","ssh_alias":"my_host","components":{"App":{`+fields+`}}}`)
	}
	for _, fields := range []string{`"container":"my_app_1"`, `"repository":"a/b","commit_branch":"release/1.x"`, `"repository":"a/b","commit_branch":"my_branch"`} {
		if _, err := readConfig(config(fields)); err != nil {
			t.Errorf("%s: %v", fields, err)
		}
	}
	for _, fields := range []string{`"container":"-rm"`, `"container":"a b"`, `"commit_branch":"a/../../b"`, `"commit_branch":"/x"`} {
		if _, err := readConfig(config(fields)); err == nil {
			t.Errorf("accepted %s", fields)
		}
	}
}

func TestMinimalInstallConfig(t *testing.T) {
	file := writeTemp(t, "host.json", `{"hostname":"status.example.org","ssh_alias":"example","port":8443,"deployment":{"self_signed":true,"web_server":"nginx"}}`)
	if _, err := readConfig(file); err == nil {
		t.Error("an installed config without components was accepted")
	}
	c, err := loadConfig(file, false)
	if err != nil {
		t.Fatal(err)
	}
	d := c.deployment()
	plan := installPlan{root: t.TempDir()}
	if err := plan.fresh(c, d, file, []byte("binary")); err != nil {
		t.Fatal(err)
	}
	if err := plan.run(io.Discard); err != nil {
		t.Fatal(err)
	}
	if installed, err := readConfig(plan.at(d.Config)); err != nil || !installed.AutoComponents {
		t.Errorf("installed config: %v", err)
	}
	rotation, err := os.ReadFile(plan.at("/etc/logrotate.d/pastemortem"))
	if err != nil || !bytes.Contains(rotation, []byte("/var/log/pastemortem-auth.log {")) {
		t.Errorf("log rotation: %v %s", err, rotation)
	}
}

func TestActionsFollowDeployment(t *testing.T) {
	c := configuration{}
	if got := collectionCommand(c, true); !reflect.DeepEqual(got, []string{"systemctl", "start", "pastemortem-collect.service"}) || requestOwner(c) != "pastemortem" {
		t.Errorf("defaults: %v, %s", got, requestOwner(c))
	}
	c.Deployment.UnitPrefix, c.Deployment.User = "status", "statusweb"
	if got := collectionCommand(c, false); !reflect.DeepEqual(got, []string{"systemctl", "start", "--no-block", "status-collect.service"}) || requestOwner(c) != "statusweb" {
		t.Errorf("custom: %v, %s", got, requestOwner(c))
	}
}

func TestUnitNames(t *testing.T) {
	for in, want := range map[string]string{"nginx": "nginx.service", "data.mount": "data.mount", "x.path": "x.path", "php8.6-fpm": "php8.6-fpm.service", "wg-quick@wg0": "wg-quick@wg0.service", "a.target": "a.target", "": ""} {
		if got := unitName(in); got != want {
			t.Errorf("%q: got %q, want %q", in, got, want)
		}
	}
}

func TestMissingWebRoot(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "gone")
	if _, err := scanWeb(configuration{WebRoot: missing}); err == nil {
		t.Error("a configured web root that is missing passes unnoticed")
	}
	if _, err := os.Stat(defaultWebRoot); err == nil {
		t.Skip("this host has the default web root")
	}
	if _, err := scanWeb(configuration{WebRoot: defaultWebRoot}); err != nil {
		t.Errorf("missing default web root: %v", err)
	}
}

func TestAPTStepCanFinish(t *testing.T) {
	s := currentSnapshot()
	s.APTUpdates["linux-image-amd64"] = [2]string{"6.12.1", "6.12.2"}
	s.Services = []serviceRow{{Name: "Linux kernel metapackage", State: "n/a", Version: strptr("6.12.1"), Candidate: strptr("6.12.2"), Update: "outdated"}}
	export := exportOf(configuration{}, s, false)
	for _, want := range []string{"apt-get -s upgrade --with-new-pkgs", aptUpgradeCommand, "Failed to fetch", "The APT step covers components installed by APT."} {
		if !strings.Contains(export, want) {
			t.Errorf("missing %q", want)
		}
	}
}

func TestInitScriptStates(t *testing.T) {
	etc := t.TempDir()
	for _, name := range []string{"init.d/on", "init.d/off", "rc3.d/S02on", "rc3.d/K02off"} {
		file := filepath.Join(etc, name)
		if err := os.MkdirAll(filepath.Dir(file), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, nil, 0600); err != nil {
			t.Fatal(err)
		}
	}
	states := map[string]map[string]string{}
	for _, unit := range []string{"on.service", "off.service", "fstab.service"} {
		states[unit] = map[string]string{"ActiveState": "inactive", "UnitFileState": "generated"}
	}
	resolveInitScripts(etc, states)
	for unit, want := range map[string]string{"on.service": "enabled", "off.service": "disabled", "fstab.service": "generated"} {
		if got := states[unit]["UnitFileState"]; got != want {
			t.Errorf("%s: got %q, want %q", unit, got, want)
		}
	}
	merged := mergeDetected(nil, []knownComponent{{"On", "on", "on"}, {"Off", "off", "off"}}, states)
	if _, ok := merged["On"]; !ok || len(merged) != 1 {
		t.Errorf("a stopped init script must stay listed, a disabled one not: %v", merged)
	}
}

func TestInstallerConfigChecks(t *testing.T) {
	stage := func(fields string) (installPlan, error) {
		file := writeTemp(t, "host.json", `{"hostname":"status.example.org","ssh_alias":"example","port":8443,`+fields+`}`)
		c, err := loadConfig(file, false)
		if err != nil {
			t.Fatal(err)
		}
		plan := installPlan{root: t.TempDir()}
		if err := plan.fresh(c, c.deployment(), file, []byte("binary")); err != nil {
			return plan, err
		}
		return plan, plan.run(io.Discard)
	}
	if _, err := stage(`"auto_components":false,"deployment":{"self_signed":true,"web_server":"nginx"}`); err == nil {
		t.Error("installed a config that the service would refuse")
	}
	plan, err := stage(`"deployment":{"self_signed":true,"web_server":"nginx","auth_log":"/var/log/nginx/dashboard-auth.log"}`)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(plan.at("/etc/logrotate.d/pastemortem")); err == nil {
		t.Error("second rotation rule for a log that nginx already rotates")
	}
}

func TestReportAlwaysProtectsSecrets(t *testing.T) {
	broken := currentSnapshot()
	broken.Stats["failed_units"] = []any{"x.service"}
	for _, s := range []*statusSnapshot{currentSnapshot(), broken} {
		if !strings.Contains(exportOf(configuration{}, s, false), "\n- Never print passwords, keys or tokens") {
			t.Error("report lacks the rule about secrets")
		}
	}
}

func TestAccessTimer(t *testing.T) {
	if got := accessTimer(configuration{ClaudeAccess: "/usr/local/sbin/ai-access"}); got != "ai-access-off.timer" {
		t.Errorf("got %q", got)
	}
	if got := accessTimer(configuration{}); got != "" {
		t.Errorf("no helper configured: %q", got)
	}
}
