package main

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"
)

func TestHostData(t *testing.T) {
	c, err := readConfig("examples/full.json")
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := parseAPTUpdates("Listing..."); got == nil || len(got) != 0 {
		t.Fatalf("empty upgrade list: %v", got)
	}
	for name, line := range map[string]string{
		"IPv4": "1: 00000000:01BB 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1001 1 0000000000000000 100 0 0 10 0",
		"IPv6": "0: 00000000000000000000000000000000:01BB 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000 0 0 1002 1 00000000 100 0 0 10 0",
	} {
		socket, ok, err := parseSocket(line, "tcp", "0A")
		if err != nil || !ok || socket.Port != 443 || !socket.Address.IsUnspecified() || socket.UID != 0 {
			t.Fatalf("%s: unexpected socket: %+v (%v)", name, socket, err)
		}
		if got := publicListeners(c, []listener{socket}); len(got) != 1 {
			t.Fatalf("%s: expected a public https listener, got %v", name, got)
		}
	}
	updates, _ := parseAPTUpdates("example/stable 2.1-1 amd64 [upgradable from: 2.0-1]\nfoo/trixie no-version all [upgradable from: 1]")
	if len(updates) != 1 || updates["example"] != [2]string{"2.0-1", "2.1-1"} {
		t.Fatalf("incorrect upgrades: %v", updates)
	}
}

func TestLoginRefreshAndExpiry(t *testing.T) {
	c, err := readConfig("examples/full.json")
	if err != nil {
		t.Fatal(err)
	}
	state, runtime := t.TempDir(), t.TempDir()
	if err := os.Mkdir(filepath.Join(runtime, "spool"), 0700); err != nil {
		t.Fatal(err)
	}
	d := newWeb(c, state, runtime)
	d.submit = func(verb string) error {
		return os.WriteFile(filepath.Join(runtime, "spool", "request"), []byte(verb+"\n"), 0600)
	}
	password := []byte(randomID(24))
	hash, err := bcrypt.GenerateFromPassword(password, passwordCost)
	if err != nil {
		t.Fatal(err)
	}
	hash[2] = 'y'
	if err := os.WriteFile(filepath.Join(state, "password"), hash, 0600); err != nil {
		t.Fatal(err)
	}
	if err := writeJSON(filepath.Join(state, "status.json"), 0640, statusSnapshot{
		Generated: time.Now().Unix(), APTUpdates: map[string][2]string{},
		Stats:     map[string]any{"failed_units": []string{}},
		Inventory: &inventorySnapshot{Sources: map[string]*inventorySource{"web": {OK: true}}, Seeded: true},
	}); err != nil {
		t.Fatal(err)
	}
	call := func(method, path, origin string, cookie *http.Cookie, form url.Values) *httptest.ResponseRecorder {
		request := httptest.NewRequest(method, d.origin+path, strings.NewReader(form.Encode()))
		if cookie != nil {
			request.AddCookie(cookie)
		}
		if method == http.MethodPost {
			request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			request.Header.Set("Origin", origin)
		}
		recorder := httptest.NewRecorder()
		d.ServeHTTP(recorder, request)
		return recorder
	}
	get := call(http.MethodGet, d.url, "", nil, nil)
	if get.Code != 200 || len(get.Result().Cookies()) != 1 || !strings.Contains(get.Body.String(), "Sign in") {
		t.Fatalf("login GET returned %d", get.Code)
	}
	tokenPattern := regexp.MustCompile(`name="csrf" value="([^"]+)"`)
	loginCookie := get.Result().Cookies()[0]
	if !loginCookie.Secure || !loginCookie.HttpOnly || loginCookie.Path != d.url || loginCookie.SameSite != http.SameSiteStrictMode {
		t.Fatal("unsafe login cookie attributes")
	}
	form := url.Values{"action": {"login"}, "csrf": {loginCookie.Value}, "password": {string(password)}}
	if result := call(http.MethodPost, d.url, "null", loginCookie, form); result.Code != 403 {
		t.Fatalf("Origin rejection %d", result.Code)
	}
	form.Set("csrf", "invalid")
	if result := call(http.MethodPost, d.url, d.origin, loginCookie, form); result.Code != 403 {
		t.Fatalf("CSRF rejection %d", result.Code)
	}
	form.Set("csrf", loginCookie.Value)
	form.Set("password", "incorrect-test-value")
	if result := call(http.MethodPost, d.url, d.origin, loginCookie, form); result.Code != 401 || result.Header().Get("X-Dashboard-Auth-Failure") != "1" {
		t.Fatalf("failed authentication marker or code incorrect: %d", result.Code)
	}
	form.Set("password", string(password))
	post := call(http.MethodPost, d.url, d.origin, loginCookie, form)
	if post.Code != 303 {
		t.Fatalf("bcrypt 2y login failed: %d", post.Code)
	}
	session := post.Result().Cookies()[0]
	all := call(http.MethodGet, d.url+"?view=all", "", session, nil)
	if all.Code != 200 || !strings.Contains(all.Body.String(), "Prompt export") || !strings.Contains(all.Body.String(), "Claude SSH access") {
		t.Fatalf("authenticated rendering failed: %d %s", all.Code, all.Body.String())
	}
	csrf := capture(tokenPattern, all.Body.String())
	form = url.Values{"action": {"refresh"}, "csrf": {csrf}}
	if result := call(http.MethodPost, d.url+"?view=all", d.origin, session, form); result.Code != 303 {
		t.Fatalf("refresh POST returned %d", result.Code)
	}
	refresh := call(http.MethodGet, d.url+"?view=all", "", session, nil)
	if !strings.Contains(refresh.Body.String(), "Refreshing...") {
		notice := capture(regexp.MustCompile(`<p class="notice" role="status">([^<]+)</p>`), refresh.Body.String())
		t.Fatalf("missing refresh feedback (%d): %s", refresh.Code, notice)
	}
	content, err := os.ReadFile(filepath.Join(runtime, "spool", "request"))
	if err != nil || string(content) != "refresh\n" {
		t.Fatal("refresh request not queued")
	}
	if err := writeJSON(filepath.Join(state, "status.json"), 0640, statusSnapshot{Generated: time.Now().Unix()}); err != nil {
		t.Fatal(err)
	}
	status := call(http.MethodGet, d.url+"?refresh=1", "", session, nil)
	if !strings.Contains(status.Body.String(), `"refreshing":false`) {
		t.Fatalf("refresh did not complete: %s", status.Body.String())
	}
	entry := d.sessions[session.Value]
	entry.Seen = time.Now().Add(-idleLimit - time.Second)
	d.sessions[session.Value] = entry
	if result := call(http.MethodGet, d.url, "", session, nil); !strings.Contains(result.Body.String(), "Sign in") || len(d.sessions) != 0 {
		t.Fatal("expired session persisted")
	}
}

func TestLegacyInventoryTransitions(t *testing.T) {
	db, err := connectInventory(filepath.Join(t.TempDir(), "inventory.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	_, err = db.Exec(`INSERT INTO observed VALUES
('systemd','"dashboard.socket"','"old \u00b7 evidence"',100,110,0,'old-revision','"old \u00b7 evidence"');
INSERT INTO acceptance VALUES (1,100,'test','old audit','id','{}');`)
	if err != nil {
		t.Fatal(err)
	}
	first := newScan()
	first.rows["dashboard.socket"] = "old · evidence"
	apply := func(scan *inventoryScan, now int64) inventoryReviewState {
		t.Helper()
		tx, err := db.Begin()
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		if err := recordScan(tx, map[string]*inventoryScan{"systemd": scan}, now); err != nil {
			t.Fatal(err)
		}
		if err := tx.Commit(); err != nil {
			t.Fatal(err)
		}
		view, err := readReview(db)
		if err != nil {
			t.Fatal(err)
		}
		return view
	}
	if view := apply(&first, 120); !view.Seeded || len(view.Items) != 0 {
		t.Fatal("legacy evidence or audit history was lost")
	}
	first.rows["dashboard.socket"] = "new · evidence"
	if view := apply(&first, 130); len(view.Items) != 1 || view.Items[0].Kind != "Changed" {
		t.Fatal("changed item was not reported")
	}
	if view := apply(nil, 140); view.Sources["systemd"].OK || view.Sources["systemd"].Count != 1 {
		t.Fatal("failed scan discarded an observation")
	}
	missing := newScan()
	if view := apply(&missing, 150); len(view.Items) != 0 {
		t.Fatal("premature gone observation")
	}
	missing.uncertain = true
	if view := apply(&missing, 160); len(view.Items) != 0 {
		t.Fatal("withheld observation aged")
	}
	missing.uncertain = false
	if view := apply(&missing, 170); len(view.Items) != 0 {
		t.Fatal("withheld interval counted as absence")
	}
	view := apply(&missing, 180)
	if len(view.Items) != 1 || view.Items[0].Kind != "Gone" {
		t.Fatal("second successful absence did not report drift")
	}
	var accepted int
	if err := db.QueryRow("SELECT COUNT(*) FROM acceptance").Scan(&accepted); err != nil || accepted != 1 {
		t.Fatal("collector changed audit history")
	}
}

func TestCronEvidenceAndReview(t *testing.T) {
	parsed, err := parseCron("/etc/crontab", "", []byte("PATH=/bin\n17 * * * * root sample-private-payload\n"))
	if err != nil {
		t.Fatal(err)
	}
	id := "/etc/crontab · root #1"
	got := parsed.rows[id]
	if !strings.HasPrefix(got, "17 * * * * · root · sha256 ") || strings.Contains(got, "sample-private-payload") {
		t.Fatalf("invalid cron evidence: %q", got)
	}
	pending := reviewChoice{ID: "id", Item: &inventoryItem{Source: "cron", Identity: id, After: &got}}
	if !stillObserved(pending, map[string]*inventoryScan{"cron": &parsed}) {
		t.Fatal("covered item failed recheck")
	}
	parsed.rows[id] = "changed"
	if stillObserved(pending, map[string]*inventoryScan{"cron": &parsed}) {
		t.Fatal("changed item accepted after recheck")
	}
	if method, hash := shippedChecksum([]string{"/lib/test", "/usr/lib/test"}, map[string]string{"/lib/test": ""}, map[string]string{"/usr/lib/test": "hash"}); method != "" || hash != "" {
		t.Fatal("invalid Conffiles entry fell back to md5sums")
	}
}

func TestVersionMarkerInLargeFile(t *testing.T) {
	file := filepath.Join(t.TempDir(), "tool.php")
	if err := os.WriteFile(file, []byte(`const VERSION="1.2.3";`+strings.Repeat("x", 400<<10)), 0600); err != nil {
		t.Fatal(err)
	}
	if got := manualVersion(component{File: file, Pattern: `\bVERSION="([^"]+)";`, FollowLink: true}); got != "1.2.3" {
		t.Fatalf("version marker after bounded read: %q", got)
	}
}
