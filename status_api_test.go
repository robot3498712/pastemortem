package main

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
)

func healthyStatus(now time.Time) statusSnapshot {
	return statusSnapshot{
		Generated: now.Unix(), Stats: map[string]any{"failed_units": []any{}},
		APTUpdates: map[string][2]string{},
	}
}

func TestStatusAPIAuth(t *testing.T) {
	c := configuration{Hostname: "example.test", Path: "/tools/status", Port: 8443, StatusAPI: true}
	d := newWeb(c, t.TempDir(), "")
	route := c.Path + "/api/status"
	tokenFile := filepath.Join(d.state, statusTokenFile)
	token := randomID(32)
	hash := sha256.Sum256([]byte(token))
	rotatedHash := sha256.Sum256([]byte(randomID(32)))
	snapshot := healthyStatus(time.Now())
	if err := writeJSON(filepath.Join(d.state, "status.json"), 0640, snapshot); err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		name, path, method, bearer, file string
		disabled                         bool
		want                             int
	}{
		{name: "disabled", path: route, file: fmt.Sprintf("%x\n", hash), disabled: true, want: 404},
		{name: "disabled method", path: route, method: "POST", want: 404},
		{name: "invalid hash", path: route, file: "invalid", want: 404},
		{name: "missing header", path: route, file: fmt.Sprintf("%x\n", hash), want: 401},
		{name: "wrong credentials", path: route, bearer: "Bearer " + randomID(32), want: 401},
		{name: "wrong scheme", path: route, bearer: "Basic " + token, want: 401},
		{name: "duplicate header", path: route, bearer: "Bearer " + token, want: 401},
		{name: "correct credentials", path: route, bearer: "Bearer " + token, want: 200},
		{name: "head", method: "HEAD", path: route, want: 405},
		{name: "post", method: "POST", path: route, bearer: "Bearer " + token, want: 405},
		{name: "query token", path: route + "?token=" + token, want: 404},
		{name: "query action", path: route + "?refresh=1", bearer: "Bearer " + token, want: 404},
		{name: "trailing slash", path: route + "/", want: 404},
		{name: "outside prefix", path: "/api/status", want: 404},
		{name: "encoded path", path: c.Path + "/api/%73tatus", want: 404},
		{name: "different host", path: route, bearer: "Bearer " + token, want: 404},
		{name: "dashboard password remains separate", path: d.url, bearer: "Bearer " + token, want: 503},
		{name: "old token after rotation", path: route, bearer: "Bearer " + token, file: fmt.Sprintf("%x\n", rotatedHash), want: 401},
		{name: "no configured token", path: route, bearer: "Bearer " + token, want: 404},
	} {
		t.Run(tt.name, func(t *testing.T) {
			d.config.StatusAPI = !tt.disabled
			switch tt.name {
			case "no configured token", "disabled method":
				if err := os.Remove(tokenFile); err != nil && !os.IsNotExist(err) {
					t.Fatal(err)
				}
			default:
				file := tt.file
				if file == "" {
					file = fmt.Sprintf("%x\n", hash)
				}
				if err := os.WriteFile(tokenFile, []byte(file), 0640); err != nil {
					t.Fatal(err)
				}
			}
			host := c.authority()
			if tt.name == "different host" {
				host = "other.example.test:8443"
			}
			r := httptest.NewRequest(tt.method, "https://"+host+tt.path, nil)
			if tt.bearer != "" {
				r.Header.Set("Authorization", tt.bearer)
			}
			if tt.name == "duplicate header" {
				r.Header.Add("Authorization", tt.bearer)
			}
			w := httptest.NewRecorder()
			d.ServeHTTP(w, r)
			if w.Code != tt.want || strings.Contains(w.Body.String(), token) {
				t.Fatalf("status = %d, want %d", w.Code, tt.want)
			}
			if logged := w.Header().Get("X-Dashboard-Auth-Failure") == "1"; logged != (tt.want == 401) {
				t.Fatalf("unexpected auth failure marker: %t", logged)
			}
			if tt.want == 405 && w.Header().Get("Allow") != http.MethodGet {
				t.Fatal("expected Allow: GET")
			}
			if tt.want == 200 {
				want := fmt.Sprintf("{\"version\":1,\"generated\":%d,\"stale\":false,\"pressing\":false,\"issues\":[]}\n", snapshot.Generated)
				if w.Body.String() != want || w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Content-Type") != "application/json" {
					t.Fatalf("unexpected success response: %s", w.Body.String())
				}
			}
		})
	}
}

func TestStatusAPIUsesApacheShield(t *testing.T) {
	c := configuration{Hostname: "example.test", Path: "/status", Port: 443, StatusAPI: true}
	d := newWeb(c, t.TempDir(), "")
	ip := netip.MustParseAddr("192.0.2.10")
	d.apache = &apacheShield{clients: map[netip.Addr]clientBucket{ip: {active: 4}}}
	target := "https://example.test/status/api/status"
	r := httptest.NewRequest(http.MethodGet, target, nil)
	w := httptest.NewRecorder()
	d.ServeHTTP(w, r)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("missing normalized client address: got %d", w.Code)
	}
	r = httptest.NewRequest(http.MethodGet, target, nil)
	r.Header.Set("X-Dashboard-Client", ip.String())
	r.Header.Set("X-Forwarded-For", "192.0.2.20")
	w = httptest.NewRecorder()
	d.ServeHTTP(w, r)
	if w.Code != http.StatusTooManyRequests {
		t.Fatalf("rate-limited normalized client: got %d", w.Code)
	}
}

func TestStatusSeverity(t *testing.T) {
	now := time.Now()
	for _, tt := range []struct {
		kind, severity string
		change         func(*statusSnapshot)
	}{
		{"snapshot_stale", "pressing", func(s *statusSnapshot) { s.Generated = now.Add(-21 * time.Minute).Unix() }},
		{"snapshot_stale", "pressing", func(s *statusSnapshot) { s.Generated = 0 }},
		{"collection_incomplete", "pressing", func(s *statusSnapshot) { s.Errors = []string{"example", "other"} }},
		{"failed_units", "pressing", func(s *statusSnapshot) { s.Stats["failed_units"] = []any{"example.service"} }},
		{"failed_units_unavailable", "pressing", func(s *statusSnapshot) { delete(s.Stats, "failed_units") }},
		{"service_problem", "pressing", func(s *statusSnapshot) { s.Services = []serviceRow{{State: "failed", Update: "n/a"}} }},
		{"root_disk", "pressing", func(s *statusSnapshot) { s.Stats["root_used_pct"] = 95 }},
		{"root_disk", "advisory", func(s *statusSnapshot) { s.Stats["root_used_pct"] = 94 }},
		{"tls_expiry", "pressing", func(s *statusSnapshot) { s.Stats["tls_days"] = 13 }},
		{"reboot_required", "advisory", func(s *statusSnapshot) { s.Stats["reboot_required"] = true }},
		{"apt_lists_stale", "pressing", func(s *statusSnapshot) { s.Stats["apt_lists_refreshed"] = s.Generated - 3*86400 }},
		{"apt_unavailable", "pressing", func(s *statusSnapshot) { s.APTUpdates = nil }},
		{"apt_updates", "advisory", func(s *statusSnapshot) { s.APTUpdates["example"] = [2]string{"1", "2"} }},
		{"security_updates", "pressing", func(s *statusSnapshot) { s.APTSecurity = 1 }},
		{"component_updates", "advisory", func(s *statusSnapshot) { s.Services = []serviceRow{outdatedRow()} }},
		{"version_check_unavailable", "advisory", func(s *statusSnapshot) { s.Services = []serviceRow{{State: "n/a", Update: "unknown"}} }},
		{"inventory_drift", "pressing", func(s *statusSnapshot) {
			s.Inventory = &inventorySnapshot{Seeded: true, Sources: map[string]*inventorySource{"example": {OK: true, Changed: 1}}}
		}},
		{"inventory_scan_incomplete", "pressing", func(s *statusSnapshot) {
			s.Inventory = &inventorySnapshot{Seeded: true, Sources: map[string]*inventorySource{"example": {Streak: 1}}}
		}},
		{"inventory_baseline", "advisory", func(s *statusSnapshot) { s.Inventory = &inventorySnapshot{} }},
	} {
		t.Run(tt.kind+"_"+tt.severity, func(t *testing.T) {
			s := healthyStatus(now)
			tt.change(&s)
			got := statusSummary(configuration{}, &s, now)
			if got.Pressing != (tt.severity == "pressing") || got.Stale != (tt.kind == "snapshot_stale") ||
				len(got.Issues) != 1 || got.Issues[0].Severity != tt.severity || got.Issues[0].Kind != tt.kind {
				t.Fatalf("unexpected summary: %+v", got)
			}
			if slices.ContainsFunc(statusWarnings(&s, got.Stale), func(w statusWarning) bool { return w.Kind == tt.kind }) {
				page := buildPage(configuration{}, &s, "", "", false, false, now)
				if len(page.Warnings) == 0 || !strings.Contains(page.Export, "Warning: ") && tt.kind != "failed_units" {
					t.Fatalf("issue missing from dashboard or report: %+v", got.Issues)
				}
			}
		})
	}
}

func TestStatusOmitsPrivateDetails(t *testing.T) {
	now := time.Now()
	s := healthyStatus(now)
	s.Stats["failed_units"] = []any{"private-unit.service"}
	s.Stats["public_listeners"] = []any{"192.0.2.19:8443"}
	s.Stats["claude_access"] = "private-access"
	s.Errors = []string{"private-source"}
	s.Services = []serviceRow{{Name: "private-service", State: "failed"}}
	s.APTUpdates["private-package"] = [2]string{"1", "2"}
	s.Inventory = &inventorySnapshot{
		Seeded: true, Items: []inventoryItem{{ID: "private-id", Identity: "private-account"}},
		Sources: map[string]*inventorySource{"private-inventory": {Streak: 2}},
	}
	s.Fail2ban.Jails = map[string]*jailDetail{"private-jail": {Current: []string{"198.51.100.15"}}}
	c := configuration{Hostname: "private-host.example.test", Name: "private-name", reloadWarning: "private-config"}
	raw, err := json.Marshal(statusSummary(c, &s, now))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"failed_units", "collection_incomplete", "service_problem", "apt_updates", "inventory_drift", "inventory_scan_incomplete", "config_warning"} {
		if !strings.Contains(string(raw), want) {
			t.Errorf("missing issue %q in %s", want, raw)
		}
	}
	for _, unwanted := range []string{"private-", "192.0.2.", "198.51.100."} {
		if strings.Contains(string(raw), unwanted) {
			t.Errorf("private data in %s", raw)
		}
	}
}

func TestAPTSecurityCandidates(t *testing.T) {
	updates, security := parseAPTUpdates(`example/stable,stable-security 2.0 amd64 [upgradable from: 1.0]
example/stable-security 2.0 arm64 [upgradable from: 1.0]
routine/stable-updates 3.0 all [upgradable from: 2.0]
held/oldstable-security 4.0 amd64 [upgradable from: 1.0]
`)
	held := splitHeld(updates, "held\n")
	if security != 2 || len(updates) != 2 || len(held) != 1 {
		t.Fatalf("security=%d, upgrades=%v, held=%v", security, updates, held)
	}
}

func TestAuthFailureFilter(t *testing.T) {
	_, after, _ := strings.Cut(jailFilter, "failregex = ")
	pattern, _, _ := strings.Cut(after, "\n")
	filter := regexp.MustCompile(strings.ReplaceAll(pattern, "<HOST>", `(?:192[.]0[.]2[.]10|2001:db8::1)`))
	for _, ip := range []string{"192.0.2.10", "2001:db8::1"} {
		for _, line := range []string{
			authFailureLine(netip.MustParseAddr(ip), "GET", "/tools/status/api/status", time.Now()),
			authFailureLine(netip.MustParseAddr(ip), "POST", "/tools/status/", time.Now()),
			ip + ` - - [01/Jan/2026:00:00:00 +0000] "GET /tools/status/api/status" 401 0`,
			ip + ` - - [01/Jan/2026:00:00:00 +0000] "POST /tools/status/ HTTP/1.1" 401 123 "-" "example"`,
		} {
			if !filter.MatchString(strings.TrimSuffix(line, "\n")) {
				t.Errorf("auth log line did not match: %s", line)
			}
		}
	}
	for _, line := range []string{
		`192.0.2.10 - - [01/Jan/2026:00:00:00 +0000] "GET /tools/status/" 401 0`,
		`192.0.2.10 - - [01/Jan/2026:00:00:00 +0000] "GET /tools/status/api/status" 200 50`,
	} {
		if filter.MatchString(line) {
			t.Errorf("unexpected auth log match: %s", line)
		}
	}
}
