package main

import (
	"fmt"
	"math"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"
)

type reading struct{ Label, Value string }
type serviceGroup struct {
	Name string
	Rows []serviceRow
}
type pageData struct {
	URL, Host, CSRF, Message, Timestamp, Export, PostURL   string
	Login, Setup, All, Refreshing, Access, Quiet           bool
	Warnings                                               []string
	Readings                                               []reading
	Groups                                                 []serviceGroup
	Inventory                                              *inventorySnapshot
	InventoryTotal                                         int
	Metrics                                                collectionMetrics
	APTUpdates, APTHeld                                    map[string][2]string
	APTLocal                                               *int
	Fail2ban                                               banSnapshot
	ClaudeState, ClaudeExpiry, ClaudeSaved, Public, Failed string
	InventoryCommand                                       string
}

func optionalText(value any) string {
	switch v := value.(type) {
	case nil:
		return "unknown"
	case *string:
		if v != nil {
			return *v
		}
	case *int:
		if v != nil {
			return strconv.Itoa(*v)
		}
	case string:
		return v
	default:
		return fmt.Sprint(v)
	}
	return "unknown"
}

func formatIPs(ips []string) string {
	if ips == nil {
		return "unknown"
	}
	if len(ips) == 0 {
		return "none"
	}
	return strings.Join(ips, ", ")
}

func formatEvent(event [4]string) string { return strings.Join(event[:], " · ") }
func sourceLabel(source string) string {
	switch source {
	case "opt":
		return "/opt entries"
	case "manual_packages":
		return "Manually installed APT packages"
	default:
		return source
	}
}

func utc(epoch int64) string {
	if epoch == 0 {
		return "unknown"
	}
	return time.Unix(epoch, 0).UTC().Format(time.DateTime) + " UTC"
}

func numeric(value any) (float64, bool) {
	switch n := value.(type) {
	case float64:
		return n, true
	case int:
		return float64(n), true
	case int64:
		return float64(n), true
	default:
		return 0, false
	}
}

func readings(s map[string]any) []reading {
	value := func(key string) string { return optionalText(s[key]) }
	fallback := func(key, unit string) string {
		if s[key] == nil {
			return "unknown"
		}
		return value(key) + unit
	}
	disk, memory, uptime, load, reboot := "unknown", "unknown", "unknown", "unknown", "unknown"
	if s["root_used_pct"] != nil && s["root_free_gib"] != nil {
		disk = value("root_used_pct") + "% used · " + value("root_free_gib") + " GiB free"
	}
	if s["memory_used_mib"] != nil && s["memory_total_mib"] != nil {
		memory = value("memory_used_mib") + " / " + value("memory_total_mib") + " MiB in use"
	}
	if n, ok := numeric(s["uptime_seconds"]); ok {
		uptime = fmt.Sprintf("%dd %dh", int64(n)/86400, int64(n)%86400/3600)
	}
	if raw, ok := s["load"].([]any); ok && len(raw) == 3 {
		a, _ := numeric(raw[0])
		b, _ := numeric(raw[1])
		c, _ := numeric(raw[2])
		load = fmt.Sprintf("%.2f / %.2f / %.2f", a, b, c)
	}
	if flag, ok := s["reboot_required"].(bool); ok {
		reboot = "absent"
		if flag {
			reboot = "present"
		}
	}
	out := []reading{{"Root filesystem", disk}, {"Memory", memory}, {"Load (1 / 5 / 15 min)", load}, {"Uptime", uptime}}
	if _, ok := s["watched_directory_gib"]; ok {
		out = append(out, reading{"Watched directory", fallback("watched_directory_gib", " GiB")})
	}
	lists := "unknown"
	if n, ok := numeric(s["apt_lists_refreshed"]); ok {
		lists = utc(int64(n))
	}
	return append(out,
		reading{"APT package lists refreshed", lists},
		reading{"TLS certificate expiry", value("tls_expiry_utc")},
		reading{"Reboot required flag", reboot},
		reading{"Running kernel", value("running_kernel")},
		reading{"Last unattended upgrade recorded", value("last_unattended_upgrade")},
	)
}

func serviceStopped(row serviceRow) bool {
	return !slices.Contains([]string{"active", "running", "disabled", "n/a"}, row.State)
}

func serviceAttention(row serviceRow) bool {
	return row.Update == "outdated" || row.Update == "unknown" || serviceStopped(row)
}

func serviceGroups(rows []serviceRow, all bool) []serviceGroup {
	groups := []serviceGroup{{Name: "Needs attention"}, {Name: "Checks passed"}, {Name: "No version check"}}
	rows = slices.Clone(rows)
	slices.SortStableFunc(rows, func(a, b serviceRow) int { return strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)) })
	for _, row := range rows {
		switch {
		case serviceAttention(row):
			groups[0].Rows = append(groups[0].Rows, row)
		case all && row.Update != "n/a":
			groups[1].Rows = append(groups[1].Rows, row)
		case all:
			groups[2].Rows = append(groups[2].Rows, row)
		}
	}
	return slices.DeleteFunc(groups, func(g serviceGroup) bool { return len(g.Rows) == 0 })
}

const (
	staleWarning = "The status snapshot is missing or stale."
	// Debian refreshes the lists daily when APT's periodic jobs are enabled.
	maxAPTListDays  = 3
	maxNamedUpdates = 200
	// Without a terminal, apt-get would stop at its prompts. --with-new-pkgs lets kernel
	// updates install their new image package and still removes nothing.
	aptUpgradeCommand = "sudo env DEBIAN_FRONTEND=noninteractive apt-get -y -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold upgrade --with-new-pkgs"
)

// aptListAge is the age in days of the package lists the snapshot compared against,
// or 0 if the collector could not tell.
func aptListAge(s *statusSnapshot) int64 {
	refreshed, ok := numeric(s.Stats["apt_lists_refreshed"])
	if !ok || refreshed <= 0 {
		return 0
	}
	return (s.Generated - int64(refreshed)) / 86400
}

func snapshotStale(s *statusSnapshot, now time.Time) bool {
	return s.Generated <= 0 || s.Generated > now.Unix() || now.Unix()-s.Generated > 1200
}

type statusWarning struct {
	statusIssue
	detail string
}

func statusWarnings(snapshot *statusSnapshot, stale bool) []statusWarning {
	s := snapshot.Stats
	var warnings []statusWarning
	add := func(kind, severity, message string) {
		warnings = append(warnings, statusWarning{statusIssue: statusIssue{Severity: severity, Kind: kind, Message: message}})
	}
	detail := func(message string) { warnings[len(warnings)-1].detail = message }
	if stale {
		add("snapshot_stale", pressingSeverity, staleWarning)
	}
	for _, source := range snapshot.Errors {
		add("collection_incomplete", pressingSeverity, "One or more collection checks failed.")
		detail("Collection incomplete for " + source + ".")
	}
	if inventory := snapshot.Inventory; inventory != nil {
		for _, source := range keys(inventory.Sources) {
			counts := inventory.Sources[source]
			if counts == nil || (counts.OK && counts.Streak == 0) {
				continue
			}
			add("inventory_scan_incomplete", pressingSeverity, "One or more inventory scans are incomplete.")
			if counts.Streak >= 2 {
				detail(fmt.Sprintf("Inventory source %s has had %d consecutive failed or incomplete scans.", source, counts.Streak))
			} else {
				detail("Inventory source " + source + " has an incomplete scan.")
			}
		}
		if inventoryDrift(inventory) > 0 {
			add("inventory_drift", pressingSeverity, "Inventory changes need review.")
		}
		if !inventory.Seeded || len(inventory.SourceReviews) > 0 {
			add("inventory_baseline", advisorySeverity, "An inventory baseline needs review.")
		}
	}
	if snapshot.APTUpdates == nil {
		add("apt_unavailable", pressingSeverity, "The APT upgrade list is unavailable.")
	}
	if days := aptListAge(snapshot); days >= maxAPTListDays {
		add("apt_lists_stale", pressingSeverity, fmt.Sprintf("The APT package lists are %d days old, so upgrades may be missing.", days))
	}
	if snapshot.APTSecurity > 0 {
		add("security_updates", pressingSeverity, fmt.Sprintf("%d APT package(s) have security updates pending.", snapshot.APTSecurity))
	}
	if failed, ok := failedUnits(s); !ok {
		add("failed_units_unavailable", pressingSeverity, "Failed system unit status is unavailable.")
	} else if len(failed) > 0 {
		add("failed_units", pressingSeverity, failedUnitWarning(len(failed)))
	}
	if pending, _ := s["reboot_required"].(bool); pending {
		add("reboot_required", advisorySeverity, "A reboot is required.")
	}
	if days, ok := numeric(s["tls_days"]); ok && days < 14 {
		add("tls_expiry", pressingSeverity, "Fewer than 14 days remain on the TLS certificate.")
	}
	switch used, _ := numeric(s["root_used_pct"]); {
	case used >= 95:
		add("root_disk", pressingSeverity, "The root filesystem is at least 95% full.")
	case used >= 85:
		add("root_disk", advisorySeverity, "The root filesystem is at least 85% full.")
	}
	if live, lok := numeric(s["claude_expiry"]); lok {
		if saved, sok := numeric(s["claude_saved_expiry"]); sok && math.Abs(saved-live) > 5 {
			add("", advisorySeverity, "The live Claude SSH timer differs from the saved deadline.")
		}
	}
	return warnings
}

func activeWarnings(snapshot *statusSnapshot, stale bool) []string {
	var lines []string
	for _, warning := range statusWarnings(snapshot, stale) {
		if warning.detail != "" {
			lines = append(lines, warning.detail)
		} else {
			lines = append(lines, warning.Message)
		}
	}
	return lines
}

func inventoryDrift(inventory *inventorySnapshot) int {
	total := 0
	for _, source := range inventory.Sources {
		if source != nil {
			total += source.New + source.Changed + source.Gone
		}
	}
	return max(total, len(inventory.Items))
}

// serviceFindings lists what the report says about each flagged service. Every
// service the page puts under "Needs attention" yields at least one line, even if
// the web service's copy of the host config does not know it.
func serviceFindings(c configuration, rows []serviceRow) (updates, problems, unchecked []string) {
	for _, row := range rows {
		if !serviceAttention(row) {
			continue
		}
		switch row.Update {
		case "outdated":
			updates = append(updates, "Outdated component: "+row.Name+" (installed "+optionalText(row.Version)+", latest "+optionalText(row.Candidate)+")")
		case "unknown":
			unchecked = append(unchecked, "Version check unavailable: "+row.Name)
		}
		if serviceStopped(row) {
			backing := ""
			if container := c.Components[row.Name].Container; container != "" {
				backing = " (container " + container + ")"
			} else if row.Unit != nil {
				backing = " (" + *row.Unit + ")"
			}
			problems = append(problems, "Service problem: "+row.Name+backing+" is "+row.State)
		}
	}
	return updates, problems, unchecked
}

func failedUnitWarning(count int) string {
	return fmt.Sprintf("%d system unit(s) failed.", count)
}

func failedUnits(stats map[string]any) ([]string, bool) {
	units, ok := stats["failed_units"].([]any)
	if !ok {
		return nil, false
	}
	names := make([]string, 0, len(units))
	for _, unit := range units {
		if name, ok := unit.(string); ok && unitPattern.MatchString(name) {
			names = append(names, name)
		}
	}
	return names, true
}

// promptExport writes the report that the user pastes into Claude. The instructions
// only cover what the report lists, so a healthy host never asks for changes. Old or
// missing data never counts as healthy.
func promptExport(c configuration, s *statusSnapshot, warnings []string, measurements []reading) string {
	d := c.deployment()
	var rows []serviceRow
	for _, group := range serviceGroups(s.Services, false) {
		rows = append(rows, group.Rows...)
	}
	updates, problems, unchecked := serviceFindings(c, rows)
	packages, named := keys(s.APTUpdates), 0
	for _, pkg := range packages {
		v := s.APTUpdates[pkg]
		if named < maxNamedUpdates && packagePattern.MatchString(pkg) && version(v[0]) != "" && version(v[1]) != "" {
			updates = append(updates, "APT upgrade: "+pkg+" "+v[0]+" -> "+v[1])
			named++
		}
	}
	if rest := len(packages) - named; rest > 0 {
		updates = append(updates, fmt.Sprintf("APT upgrades not named here: %d. The APT step covers them too.", rest))
	}
	failed, failedKnown := failedUnits(s.Stats)
	for _, unit := range failed {
		problems = append(problems, "Failed unit: "+unit)
	}
	if len(failed) > 0 {
		// The report names these units as problems, so the bare count is not repeated.
		warnings = slices.DeleteFunc(slices.Clone(warnings), func(w string) bool { return w == failedUnitWarning(len(failed)) })
	}
	listed := len(updates) > 0 || len(problems) > 0
	incomplete := slices.Contains(warnings, staleWarning) || s.APTUpdates == nil || !failedKnown ||
		aptListAge(s) >= maxAPTListDays || slices.Contains(s.Errors, "APT") || slices.Contains(s.Errors, detectionSource)
	work := listed || incomplete
	status := d.State + "/status.json"

	opening := "Instructions: nothing below needs an update or a repair. Report that and change nothing."
	switch {
	case listed:
		opening = "Instructions: the user pastes this to have the updates and problems listed below handled."
	case incomplete:
		opening = "Instructions: this report is old or incomplete, so it cannot show whether this host needs work. Refresh it first, then handle what the fresh status lists."
	case len(warnings) > 0 || len(unchecked) > 0:
		opening = "Instructions: Look into the warnings and failed version checks, report the cause and change nothing."
	}
	lines := []string{opening, c.Name + " maintenance summary", "- Work directly over ssh " + c.SSHAlias + ".",
		"- Never print passwords, keys or tokens, including those in container settings and environment files."}
	if incomplete {
		lines = append(lines, "- Refresh first: run sudo apt-get update and sudo systemctl start "+d.collectUnit()+", then read "+status+" with sudo. Treat what it flags as listed. A refresh without fetch errors settles a warning about old package lists, even if the warning stays. If data is still missing, report why.")
	}
	if len(updates) > 0 || incomplete {
		lines = append(lines, "- Outdated components: update each one listed, with a backup of its settings and data first. The APT step covers components installed by APT. Follow the documented upgrade procedure for the others.")
	}
	if len(packages) > 0 || incomplete {
		lines = append(lines,
			"- APT: run sudo apt-get update. A \"Failed to fetch\" line means the refresh failed, even if the command succeeds: report it and stop the APT step. Then simulate with sudo apt-get -s upgrade --with-new-pkgs and report the result, including new packages. If it removes nothing, continue without asking: "+aptUpgradeCommand+". Upgrades that first appear after the refresh count as listed.",
			"- APT limits: this command keeps existing configuration files and installs new kernels, which only run after the user reboots. Do not use dist-upgrade, full-upgrade or autoremove. Leave held packages and any that are still kept back alone and report them.",
		)
	}
	if len(problems) > 0 || incomplete {
		lines = append(lines,
			"- Problems: for every service problem and failed unit listed, find the cause first (systemctl status and journalctl, or docker logs for a container), then fix it and confirm it stays up.",
			"- If a service looks switched off on purpose (disabled or masked), do not start it. Report it and suggest correcting its unit or setting allow_disabled in "+d.Config+".",
		)
	}
	if work && (len(warnings) > 0 || len(unchecked) > 0) {
		lines = append(lines, "- Warnings and unavailable version checks: look into them and report the cause. Change nothing for them without asking.")
	}
	if work {
		for _, note := range c.MaintenanceNotes {
			lines = append(lines, "- "+note)
		}
		if len(c.SiteChecks) > 0 {
			lines = append(lines, "- Site checks: record the HTTP status of every address below before the first change, then request them the same way afterwards. The results must match, apart from sites you repaired. An error or 4xx status that was there before is not a new problem.")
		}
	}
	access := ""
	if c.ClaudeAccess != "" {
		access = path.Base(c.ClaudeAccess) + ", "
	}
	lines = append(lines,
		"- Do not reboot. Do not accept or seed inventory items (the user runs sudo "+path.Base(d.inventoryShortcut())+"). Do not touch "+access+"firewall, SSH or web server config. If a fix needs any of these, ask first. Apart from the steps above, change nothing.",
	)
	if work {
		lines = append(lines, "- Last step: run sudo systemctl start "+d.collectUnit()+", then confirm in "+status+" that the updated items read up-to-date and the repaired services read active or running. Report anything left over.")
	}
	lines = append(lines, "Snapshot time (UTC): "+utc(s.Generated))
	for _, warning := range warnings {
		lines = append(lines, "Warning: "+warning)
	}
	lines = append(lines, problems...)
	lines = append(lines, updates...)
	for _, pkg := range keys(s.APTHeld) {
		v := s.APTHeld[pkg]
		if packagePattern.MatchString(pkg) && version(v[0]) != "" && version(v[1]) != "" {
			lines = append(lines, "Held package, do not upgrade: "+pkg+" "+v[0]+" ("+v[1]+" available)")
		}
	}
	lines = append(lines, unchecked...)
	count := "unknown"
	if s.APTUpdates != nil {
		count = strconv.Itoa(len(s.APTUpdates))
	}
	lines = append(lines, "APT packages with upgrades listed: "+count)
	lines = append(lines, "APT packages without a repository: "+optionalText(s.APTLocal))
	total := "unknown"
	if failedKnown {
		total = strconv.Itoa(len(failed))
	}
	lines = append(lines, "Failed system units total: "+total)
	if work {
		for _, address := range c.SiteChecks {
			lines = append(lines, "Site check: "+strings.ReplaceAll(address, "{host}", c.Hostname))
		}
	}
	for _, reading := range measurements {
		lines = append(lines, reading.Label+": "+reading.Value)
	}
	if inventory := s.Inventory; inventory != nil {
		for _, source := range sources {
			counts := inventory.Sources[source]
			if counts == nil {
				continue
			}
			value := "scan unavailable"
			if counts.OK {
				value = fmt.Sprintf("%d observed, %d new, %d changed, %d gone", counts.Count, counts.New, counts.Changed, counts.Gone)
			}
			lines = append(lines, "Inventory "+source+" "+value)
		}
		if inventory.Baseline != nil {
			lines = append(lines, "Inventory baseline review ID "+*inventory.Baseline)
		}
		for _, source := range keys(inventory.SourceReviews) {
			if id := inventory.SourceReviews[source]; id != nil {
				lines = append(lines, "Inventory "+source+" baseline review ID "+*id)
			}
		}
		for _, item := range inventory.Items {
			lines = append(lines, "Inventory "+item.Source+" review ID "+item.ID)
		}
	}
	seen := map[string]bool{}
	var unique []string
	for _, line := range lines {
		if !seen[line] {
			unique = append(unique, line)
			seen[line] = true
		}
	}
	return strings.Join(unique, "\n") + "\n"
}

func buildPage(c configuration, s *statusSnapshot, csrf, message string, all, refreshing bool, now time.Time) pageData {
	page := pageData{
		URL: c.Path + "/", Host: c.Hostname, CSRF: csrf, Message: message, All: all, Refreshing: refreshing, Access: c.ClaudeAccess != "",
		Timestamp: utc(s.Generated), Warnings: activeWarnings(s, snapshotStale(s, now)), Readings: readings(s.Stats),
		Groups: serviceGroups(s.Services, all), Inventory: s.Inventory, Metrics: s.Collection, APTUpdates: s.APTUpdates, APTHeld: s.APTHeld,
		APTLocal: s.APTLocal, Fail2ban: s.Fail2ban, ClaudeState: optionalText(s.Stats["claude_access"]),
		Public: "unknown", Failed: "unknown", InventoryCommand: "sudo " + path.Base(c.deployment().inventoryShortcut()),
	}
	page.PostURL = page.URL
	if all {
		page.PostURL += "?view=all"
	}
	if c.reloadWarning != "" {
		page.Warnings = append(page.Warnings, c.reloadWarning)
	}
	page.Export = promptExport(c, s, page.Warnings, page.Readings)
	needsInventory := false
	if inv := s.Inventory; inv != nil {
		page.InventoryTotal = inventoryDrift(inv)
		needsInventory = !inv.Seeded || page.InventoryTotal > 0 || len(inv.SourceReviews) > 0
		for _, source := range inv.Sources {
			if source == nil {
				continue
			}
			needsInventory = needsInventory || source.Streak > 0 || !source.OK
		}
	}
	if !all && !needsInventory {
		page.Inventory = nil
	}
	page.Quiet = !all && len(page.Warnings) == 0 && len(page.Groups) == 0 && len(page.APTUpdates) == 0 && !needsInventory
	if failed, ok := failedUnits(s.Stats); ok {
		page.Failed = formatIPs(failed)
	}
	if listeners, ok := s.Stats["public_listeners"].([]any); ok {
		ports := make([]string, 0, len(listeners))
		for _, listener := range listeners {
			if port, ok := listener.([]any); ok && len(port) == 2 {
				ports = append(ports, fmt.Sprintf("%v/%v", port[1], port[0]))
			}
		}
		page.Public = formatIPs(ports)
	}
	live, _ := numeric(s.Stats["claude_expiry"])
	if live != 0 {
		page.ClaudeExpiry = utc(int64(live))
	}
	if saved, _ := numeric(s.Stats["claude_saved_expiry"]); saved != 0 && math.Abs(saved-live) > 5 {
		page.ClaudeSaved = utc(int64(saved))
	}
	return page
}

const dashboardTemplate = `<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{{with .Host}}{{.}} · {{end}}pastemortem</title><link rel="stylesheet" href="{{.URL}}dashboard.css">
<script defer src="{{.URL}}dashboard.js"></script></head><body>
{{if .Setup}}<main><h1>Dashboard</h1><p>Dashboard setup is required.</p></main>
{{else if .Login}}
<main class="login"><header><p class="host">{{.Host}}</p><h1>Dashboard</h1></header>
{{if .Message}}<p class="notice" role="status">{{.Message}}</p>{{end}}
<form method="post" action="{{.URL}}">
<input type="hidden" name="csrf" value="{{.CSRF}}">
<label for="password">Dashboard password</label>
<input id="password" type="password" name="password" autocomplete="current-password" maxlength="72" required>
<button name="action" value="login">Sign in</button></form></main>
{{else}}
<main><header class="masthead"><div><p class="host">{{.Host}}</p><h1>Dashboard</h1><p>Snapshot {{.Timestamp}}</p></div>
<form method="post" action="{{.PostURL}}" class="actions">
<input type="hidden" name="csrf" value="{{.CSRF}}">
<button class="secondary" name="action" value="refresh"{{if .Refreshing}} disabled{{end}}>Refresh</button>
<button class="secondary" name="action" value="logout">Sign out</button></form></header>
{{if .Refreshing}}<p class="notice" role="status" id="refreshing" data-refresh-url="{{.URL}}?refresh=1">Refreshing...</p>{{end}}
{{if .Message}}<p class="notice" role="status">{{.Message}}</p>{{end}}
<nav aria-label="Status view"><a href="{{.URL}}"{{if not .All}} aria-current="page"{{end}}>Needs attention</a> ·
<a href="{{.URL}}?view=all"{{if .All}} aria-current="page"{{end}}>Show all</a></nav>
{{range .Warnings}}<p class="notice" role="status">{{.}}</p>{{end}}
{{if and (not .All) (ne .Failed "none") (ne .Failed "unknown")}}<p>Failed units: {{.Failed}}</p>{{end}}
{{if .Quiet}}<p class="notice">Nothing needs attention.</p>{{end}}
{{if .All}}
<div class="grid"><section><h2>System</h2><dl>
{{range .Readings}}<dt>{{.Label}}</dt><dd>{{.Value}}</dd>{{end}}
<dt>Public listeners</dt><dd>{{.Public}}</dd><dt>Failed system units</dt><dd>{{.Failed}}</dd></dl></section>
{{if .Access}}<section><h2>Claude SSH access</h2><p>Status <strong>{{.ClaudeState}}</strong></p>
{{if .ClaudeExpiry}}<p>Expires {{.ClaudeExpiry}}</p>{{else if eq .ClaudeState "ON"}}<p>Expiry unknown or access was enabled without a deadline.</p>{{end}}
{{if .ClaudeSaved}}<p class="notice" role="status">Saved deadline {{.ClaudeSaved}}. Check the running timer.</p>{{end}}
<form method="post" action="{{.PostURL}}"><input type="hidden" name="csrf" value="{{.CSRF}}">
<label for="password">Re-enter dashboard password to change access</label>
<input id="password" type="password" name="password" autocomplete="current-password" maxlength="72" required>
<div class="actions"><button class="secondary" name="action" value="off">Turn off</button>
<button name="action" value="1h">On · 1h</button><button name="action" value="4h">On · 4h</button>
<button name="action" value="12h">On · 12h</button><button name="action" value="24h">On · 24h</button></div></form></section>{{end}}
</div>{{end}}
{{if or .All .Groups .APTUpdates}}
<section><h2>Services and updates</h2>
{{if .Groups}}<p>State shows the backing service or scheduler. APT comparisons use existing lists.</p>
<div class="table-wrap"><table><thead><tr><th>Component</th><th>State</th><th>Installed</th><th>Candidate</th><th>Update status</th></tr></thead>
{{range .Groups}}<tbody><tr><th scope="rowgroup" colspan="5">{{.Name}}</th></tr>
{{range .Rows}}<tr><th scope="row">{{.Name}}</th><td>{{.State}}</td><td>{{text .Version}}</td><td>{{text .Candidate}}</td>
<td><span class="{{.Update}}">{{.Update}}</span></td></tr>{{end}}</tbody>{{end}}</table></div>{{end}}
{{if .All}}<p>Packages without a repository: {{text .APTLocal}}</p>{{end}}
{{if or .APTUpdates (and .All (ne .APTUpdates nil))}}
<details{{if .All}} open{{end}}><summary>APT packages with upgrades listed ({{len .APTUpdates}})</summary><ul>
{{range $pkg,$versions:=.APTUpdates}}<li>{{$pkg}} · {{index $versions 0}} → {{index $versions 1}}</li>{{end}}
</ul></details>{{end}}
{{if and .All .APTHeld}}<details open><summary>Held APT packages with newer versions ({{len .APTHeld}})</summary><ul>
{{range $pkg,$versions:=.APTHeld}}<li>{{$pkg}} · {{index $versions 0}} · {{index $versions 1}} available</li>{{end}}
</ul></details>{{end}}</section>{{end}}
{{with .Inventory}}
<section><h2>Inventory drift</h2>
<div class="actions"><input class="copy-field" id="inventory-command" type="text" size="23" readonly aria-label="Inventory SSH command" value="{{$.InventoryCommand}}">
<button type="button" class="secondary" data-copy-target="inventory-command" data-copy-result="inventory-copy-result">Copy command</button>
<span id="inventory-copy-result" role="status"></span></div>
{{if not .Seeded}}<p>The initial inventory baseline needs review over SSH.{{if not .Baseline}} The baseline is available after every source scans successfully.{{end}}</p>{{end}}
{{range $name,$id:=.SourceReviews}}<p>{{sourceLabel $name}} need an initial inventory review.
{{if $id}} Review {{(index $.Inventory.Sources $name).Count}} entries over SSH.{{else}} Review is available after the source scans successfully.{{end}}</p>{{end}}
{{range $name,$detail:=.Sources}}
{{if not $detail.OK}}<p class="notice" role="status">Inventory scan failed for {{$name}}. The last successful observation is retained.</p>
{{else if $detail.Problems}}<p class="notice" role="status">Inventory scan incomplete for {{$name}}. {{range $detail.Problems}}{{.}}. {{end}}</p>{{end}}
{{if and $.All $detail.OK}}<p>{{$name}} · {{$detail.Count}} observed{{if $detail.Transient}} · transient {{range $detail.Transient}}{{.}} {{end}}{{end}}</p>{{end}}
{{end}}
{{if .Items}}<div class="table-wrap"><table><thead><tr><th>Change</th><th>Identity</th><th>Evidence</th></tr></thead><tbody>
{{range .Items}}<tr><td>{{.Kind}}<br>{{.Source}}</td><th scope="row">{{.Identity}}</th><td>
{{if .Before}}Accepted {{.Before}}<br>{{end}}Observed {{if .After}}{{.After}}{{else}}absent{{end}}</td></tr>{{end}}
</tbody></table></div>
{{if gt $.InventoryTotal (len .Items)}}<p>{{$.InventoryTotal}} items need review. Use the SSH command above to see them all.</p>{{end}}
{{else if and .Seeded $.All}}<p>No pending drift in successfully scanned sources.</p>{{end}}
{{if $.All}}<p>Collection {{$.Metrics.Seconds}} s · collector process peak RSS {{$.Metrics.RSS}} MiB</p>{{end}}
</section>{{end}}
{{if and .All (not .Fail2ban.Absent)}}<section><h2>Fail2ban</h2>
{{if not .Fail2ban.Available}}<p>Current jail status unavailable.</p>{{end}}
{{if or (not .Fail2ban.History) .Fail2ban.Partial}}<p>Recent log history is unavailable or partial.</p>{{end}}
<div class="table-wrap"><table><thead><tr><th>Jail</th><th>Current bans</th><th>Matches (24h)</th><th>New bans (24h)</th></tr></thead><tbody>
{{range $name,$detail:=.Fail2ban.Jails}}<tr><th scope="row">{{$name}}</th><td class="ips">{{ipList $detail.Current}}</td>
<td>{{if $.Fail2ban.History}}{{$detail.Matches}}{{else}}unknown{{end}}</td><td>{{if $.Fail2ban.History}}{{$detail.Bans}}{{else}}unknown{{end}}</td></tr>{{end}}
</tbody></table></div><details><summary>Recent ban and unban events</summary><ul>
{{range .Fail2ban.Events}}<li>{{event .}}</li>{{else}}<li>No events in the available history.</li>{{end}}
</ul></details></section>{{end}}
<section><h2>Prompt export</h2><label for="export">Maintenance summary</label><textarea id="export" readonly rows="12">{{.Export}}</textarea>
<button type="button" class="secondary" data-copy-target="export" data-copy-result="copy-result">Copy report</button>
<span id="copy-result" role="status"></span></section>
<p><a href="` + sourceURL + `" rel="noreferrer">pastemortem source code</a> (AGPL-3.0)</p></main>
{{end}}</body></html>`
