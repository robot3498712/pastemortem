package main

import (
	"bytes"
	"slices"
	"strings"
	"testing"
	"time"
)

func outdatedRow() serviceRow {
	return serviceRow{Name: "ntfy", Unit: strptr("ntfy.service"), State: "active", Version: strptr("1.0"), Candidate: strptr("1.1"), Update: "outdated"}
}

func hasLine(text, line string) bool { return slices.Contains(strings.Split(text, "\n"), line) }

func TestReportCoversEverythingFlagged(t *testing.T) {
	c := configuration{
		Name: "Example", SSHAlias: "example", Hostname: "status.example.org", AutoComponents: true,
		Components: map[string]component{"Proxy": {Container: "example-app"}},
	}
	s := &statusSnapshot{
		Stats:      map[string]any{"failed_units": []any{"backup.service"}},
		APTUpdates: map[string][2]string{"curl": {"8.1", "8.2"}},
		Services: []serviceRow{
			outdatedRow(),
			{Name: "Time", Unit: strptr("ntp.service"), State: "inactive", Update: "up-to-date"},
			{Name: "Proxy", State: "exited", Update: "n/a"},
			{Name: "Typo", Unit: strptr("ngnix.service"), State: "not found", Update: "n/a"},
			{Name: "Broken", Unit: strptr("broken.service"), State: "failed", Update: "up-to-date"},
			{Name: "Offline", State: "n/a", Update: "unknown"},
			{Name: "Healthy", Unit: strptr("ok.service"), State: "active", Update: "up-to-date"},
		},
	}
	export := promptExport(c, s, activeWarnings(s, false), nil)
	for _, line := range []string{
		"Instructions: the user pastes this to have the updates and problems listed below handled.",
		"Outdated component: ntfy (installed 1.0, latest 1.1)",
		"APT upgrade: curl 8.1 -> 8.2",
		"Service problem: Time (ntp.service) is inactive",
		"Service problem: Proxy (container example-app) is exited",
		"Service problem: Typo (ngnix.service) is not found",
		"Service problem: Broken (broken.service) is failed",
		"Version check unavailable: Offline",
		"Failed unit: backup.service",
		"Failed system units total: 1",
	} {
		if !hasLine(export, line) {
			t.Errorf("missing %q in:\n%s", line, export)
		}
	}
	for _, unwanted := range []string{"Healthy", "Warning: 1 system unit(s) failed."} {
		if strings.Contains(export, unwanted) {
			t.Errorf("unexpected %q", unwanted)
		}
	}
	for _, instruction := range []string{"\n- Outdated components: ", "\n- APT: ", "\n- Problems: ", "\n- If a service looks switched off on purpose", "\n- Warnings and unavailable"} {
		if !strings.Contains(export, instruction) {
			t.Errorf("missing instruction %q", instruction)
		}
	}
	// Whatever the page flags has to be in the report too.
	for _, row := range serviceGroups(s.Services, false)[0].Rows {
		if !strings.Contains(export, ": "+row.Name) {
			t.Errorf("%s needs attention on the page but is missing from the report", row.Name)
		}
	}
}

func TestReportInstructionsMatchFindings(t *testing.T) {
	c := configuration{Name: "Example", SSHAlias: "example", AutoComponents: true, MaintenanceNotes: []string{"Back up first."}, SiteChecks: []string{"https://{host}/"}}
	healthy := &statusSnapshot{Stats: map[string]any{"failed_units": []any{}}, APTUpdates: map[string][2]string{}}
	export := promptExport(c, healthy, activeWarnings(healthy, false), nil)
	if !strings.HasPrefix(export, "Instructions: nothing below needs an update or a repair. Report that and change nothing.\n") {
		t.Errorf("healthy host asks for work:\n%s", export)
	}
	for _, unwanted := range []string{"- Outdated components:", "- APT", "- Problems:", "- Refresh first:", "- Last step:", "Back up first.", "Site check"} {
		if strings.Contains(export, unwanted) {
			t.Errorf("healthy host report contains %q", unwanted)
		}
	}
	export = promptExport(c, healthy, []string{"A reboot is required."}, nil)
	if !strings.Contains(export, "Look into the warnings") || !hasLine(export, "Warning: A reboot is required.") {
		t.Errorf("warning-only report:\n%s", export)
	}
	healthy.Services = []serviceRow{{Name: "Time", Unit: strptr("ntp.service"), State: "inactive", Update: "n/a"}}
	export = promptExport(c, healthy, nil, nil)
	if strings.Contains(export, "- APT:") || !strings.Contains(export, "- Problems:") || !hasLine(export, "- Back up first.") {
		t.Errorf("problem-only report:\n%s", export)
	}
}

func TestReportUsesHostSettings(t *testing.T) {
	c := configuration{Name: "Example", SSHAlias: "example", Hostname: "status.example.org", AutoComponents: true,
		SiteChecks: []string{"https://{host}/", "http://{host}:8080/health"}}
	s := &statusSnapshot{Services: []serviceRow{outdatedRow()}}
	export := promptExport(c, s, nil, nil)
	for _, personal := range []string{"ai-access"} {
		if strings.Contains(export, personal) {
			t.Errorf("generic report mentions %q", personal)
		}
	}
	for _, line := range []string{"Site check: https://status.example.org/", "Site check: http://status.example.org:8080/health"} {
		if !hasLine(export, line) {
			t.Errorf("missing %q", line)
		}
	}
	if !strings.Contains(export, "sudo pastemortem-inventory)") || !strings.Contains(export, "systemctl start pastemortem-collect.service") {
		t.Error("default command names missing")
	}
	c.Deployment.UnitPrefix, c.ClaudeAccess = "status", "/usr/local/sbin/ai-access"
	export = promptExport(c, s, nil, nil)
	for _, want := range []string{"sudo status-inventory)", "systemctl start status-collect.service", "Do not touch ai-access, firewall"} {
		if !strings.Contains(export, want) {
			t.Errorf("missing %q", want)
		}
	}
	var page bytes.Buffer
	if err := pageTemplate.Execute(&page, buildPage(c, &statusSnapshot{Inventory: &inventorySnapshot{}}, "", "", true, false, time.Now())); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(page.String(), `value="sudo status-inventory"`) {
		t.Error("page shows the wrong inventory command")
	}
}

func TestExampleReport(t *testing.T) {
	c, err := readConfig("examples/full.json")
	if err != nil {
		t.Fatal(err)
	}
	export := promptExport(c, &statusSnapshot{Services: []serviceRow{outdatedRow()}}, nil, nil)
	if !hasLine(export, "- Work directly over ssh myserver.") || !strings.Contains(export, "Do not touch ai-access, ") {
		t.Error("access instructions missing")
	}
	for _, note := range c.MaintenanceNotes {
		if !hasLine(export, "- "+note) {
			t.Errorf("missing configured note %q", note)
		}
	}
	if got := strings.Count(export, "\nSite check: "); got != len(c.SiteChecks) || strings.Contains(export, "{host}") {
		t.Errorf("%d of %d site checks", got, len(c.SiteChecks))
	}
}

func TestUnitStates(t *testing.T) {
	raw := "Id=ssh.service\nLoadState=loaded\nActiveState=active\nUnitFileState=enabled\n\n" +
		"Id=ngnix.service\nLoadState=not-found\nActiveState=inactive\nUnitFileState=\n\n" +
		"Id=ntp.service\nLoadState=masked\nActiveState=inactive\nUnitFileState=masked"
	states := parseUnitStates([]string{"sshd.service", "ngnix.service", "ntp.service"}, raw)
	for _, test := range []struct {
		unit  string
		allow bool
		want  string
	}{
		{"sshd.service", false, "active"},
		{"ngnix.service", false, "not found"},
		{"ngnix.service", true, "not found"},
		{"ntp.service", false, "inactive"},
		{"ntp.service", true, "disabled"},
		{"absent.service", true, "unknown"},
	} {
		if got := unitState(states[test.unit], test.allow); got != test.want {
			t.Errorf("%s (allow_disabled %v): got %q, want %q", test.unit, test.allow, got, test.want)
		}
	}
	for file, want := range map[string]string{"disabled": "disabled", "enabled": "inactive", "static": "inactive"} {
		if got := unitState(map[string]string{"ActiveState": "inactive", "LoadState": "loaded", "UnitFileState": file}, true); got != want {
			t.Errorf("%s unit: got %q, want %q", file, got, want)
		}
	}
	if got := unitState(map[string]string{"ActiveState": "failed", "UnitFileState": "disabled"}, true); got != "failed" {
		t.Errorf("failed unit hidden as %q", got)
	}
	// With a block missing, a unit must never get its neighbour's state.
	partial := parseUnitStates([]string{"bad@.service", "sshd.service", "ntp.service"}, "Id=ssh.service\nActiveState=active\n\nId=ntp.service\nActiveState=inactive")
	if partial["bad@.service"] != nil || partial["sshd.service"] != nil || partial["ntp.service"]["ActiveState"] != "inactive" {
		t.Errorf("misaligned states: %v", partial)
	}
	if got := parseUnitStates([]string{"a.service"}, ""); unitState(got["a.service"], false) != "unknown" {
		t.Errorf("failed systemctl call: %v", got)
	}
}

func TestFailedLookupKeepsVersion(t *testing.T) {
	const now = 10_000_000
	good := nextUpstream(upstreamEntry{}, "1.2", now)
	if good.Version == nil || *good.Version != "1.2" || good.Checked != now || good.Succeeded != now {
		t.Fatalf("successful lookup: %+v", good)
	}
	failed := nextUpstream(good, "", now+upstreamInterval)
	if failed.Version == nil || *failed.Version != "1.2" || failed.Succeeded != now {
		t.Fatalf("failed lookup dropped the version: %+v", failed)
	}
	if wait := failed.Checked + upstreamInterval - (now + upstreamInterval); wait != upstreamRetry {
		t.Errorf("next attempt in %d s, want %d", wait, upstreamRetry)
	}
	if expired := nextUpstream(failed, "", now+upstreamMaxAge+1); expired.Version != nil {
		t.Error("a version unconfirmed for over a week still counts as current")
	}
	legacy := upstreamEntry{Version: strptr("1.2"), Checked: now}
	if kept := nextUpstream(legacy, "", now+upstreamInterval); kept.Version == nil || kept.Succeeded != now {
		t.Errorf("entry from an older release: %+v", kept)
	}
}

func TestReleaseTagForms(t *testing.T) {
	for tag, want := range map[string]string{"1.2.3": "1.2.3", "v1.2.3": "1.2.3", "release-32.1.3": "32.1.3", "nightly": "", "release-": ""} {
		if got := releaseVersion(tag); got != want {
			t.Errorf("releaseVersion(%q) = %q, want %q", tag, got, want)
		}
	}
}

func TestHostWithoutFail2ban(t *testing.T) {
	if _, err := trustedCommand("fail2ban-client"); err == nil {
		t.Skip("Fail2ban is installed here")
	}
	bans, ok := readBans(configuration{}, time.Now())
	if !ok || !bans.Absent {
		t.Fatalf("missing Fail2ban reported as an error: %+v", bans)
	}
	for _, absent := range []bool{true, false} {
		var page bytes.Buffer
		s := &statusSnapshot{Fail2ban: banSnapshot{Absent: absent}}
		if err := pageTemplate.Execute(&page, buildPage(configuration{}, s, "", "", true, false, time.Now())); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(page.String(), "<h2>Fail2ban</h2>") == absent {
			t.Errorf("Fail2ban section with absent=%v", absent)
		}
	}
}
