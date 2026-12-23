package main

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"slices"
	"strings"
	"testing"
)

func TestInstallsKeepTheirNames(t *testing.T) {
	const content = `{"hostname":"status.example.org","ssh_alias":"example","auto_components":true}`
	for file, want := range map[string]deploymentConfig{
		"pastemortem.json": {User: "pastemortem", Binary: "/opt/pastemortem/pastemortem", Config: "/etc/pastemortem.json",
			State: "/var/lib/pastemortem", Runtime: "/run/pastemortem", UnitPrefix: "pastemortem", AuthLog: "/var/log/pastemortem-auth.log"},
		"dashboard-go.json": {User: "dashboard", Binary: "/opt/dashboard/dashboard", Config: "/etc/dashboard-go.json",
			State: "/var/lib/dashboard", Runtime: "/run/dashboard", UnitPrefix: "dashboard", AuthLog: "/var/log/dashboard-auth.log"},
	} {
		c, err := readConfig(writeTemp(t, file, content))
		if err != nil {
			t.Fatal(err)
		}
		d := c.deployment()
		if d.User != want.User || d.Binary != want.Binary || d.Config != want.Config || d.State != want.State ||
			d.Runtime != want.Runtime || d.UnitPrefix != want.UnitPrefix || d.AuthLog != want.AuthLog {
			t.Errorf("%s: %+v", file, d)
		}
	}
	for _, test := range [][4]string{
		{"/etc/pastemortem.json", "pastemortem", "pastemortem", "/etc/pastemortem-installs/pastemortem.json"},
		{"/etc/pastemortem.json", "status", "pastemortem-status", "/etc/pastemortem-installs/status.json"},
		{"/etc/dashboard-go.json", "dashboard", "dashboard-go-dashboard", "/etc/dashboard-deploy/dashboard.json"},
	} {
		d := deploymentConfig{Config: test[0], UnitPrefix: test[1]}
		if d.label() != test[2] || d.recordPath() != test[3] {
			t.Errorf("%s %s: %s, %s", test[0], test[1], d.label(), d.recordPath())
		}
	}
}

func TestDefaultConfig(t *testing.T) {
	const current, original = "/etc/pastemortem.json", "/etc/dashboard-go.json"
	for _, test := range []struct {
		executable string
		files      []string
		want       string
	}{
		{"/root/pastemortem", nil, current},
		{"/root/pastemortem", []string{original}, original},
		{"/root/pastemortem", []string{current, original}, current},
		{"/opt/dashboard/dashboard", []string{current, original}, original},
	} {
		if got := chooseConfig(test.executable, func(name string) bool { return slices.Contains(test.files, name) }); got != test.want {
			t.Errorf("%s with %v: %s", test.executable, test.files, got)
		}
	}
}

// An install that still uses the original names must upgrade, roll back and uninstall
// with exactly those names.
func TestOriginalInstallLifecycle(t *testing.T) {
	c, err := readConfig("examples/cloudflare.json")
	if err != nil {
		t.Fatal(err)
	}
	d := c.Deployment
	d.Config = originalLayout.config
	d.defaults()
	root := t.TempDir()
	plan := installPlan{root: root}
	if err := plan.fresh(c, d, "examples/cloudflare.json", []byte("old binary")); err != nil {
		t.Fatal(err)
	}
	if err := plan.run(io.Discard); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(plan.at("/etc/dashboard-deploy/dashboard.json"))
	if err != nil {
		t.Fatal(err)
	}
	var record installedDashboard
	if err := json.Unmarshal(raw, &record); err != nil {
		t.Fatal(err)
	}
	for _, name := range append(slices.Clone(record.Files), record.Settings.User, record.Settings.State) {
		if strings.Contains(name, "pastemortem") {
			t.Errorf("original install uses the new name: %s", name)
		}
	}
	for _, action := range []string{"upgrade", "rollback"} {
		if err := deploymentCommand(action, []string{"-root", root, "-config", d.Config}); err != nil {
			t.Fatalf("%s: %v", action, err)
		}
	}
	assertStage(t, plan.at("/opt/dashboard/dashboard"), "old binary")
	remove := installPlan{root: root, dry: true}
	if err := remove.uninstall(record); err != nil {
		t.Fatal(err)
	}
	var preview bytes.Buffer
	if err := remove.run(&preview); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(preview.String(), "'comment' 'dashboard-go-dashboard'") || strings.Contains(preview.String(), "/pastemortem") || strings.Contains(preview.String(), "'pastemortem") {
		t.Errorf("uninstall uses the wrong names:\n%s", preview.String())
	}
}

func TestExamples(t *testing.T) {
	if _, err := loadConfig("examples/minimal.json", false); err != nil {
		t.Error(err)
	}
	for _, name := range []string{"examples/full.json", "examples/cloudflare.json"} {
		if _, err := readConfig(name); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}
