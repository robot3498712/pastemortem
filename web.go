package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/bcrypt"
)

const (
	idleLimit     = 30 * time.Minute
	absoluteLimit = 8 * time.Hour
	loginLimit    = 15 * time.Minute
	maxSessions   = 256
)

type webSession struct {
	CSRF          string
	Revision      [32]byte
	Started, Seen time.Time
	Message       string
}

func (s webSession) valid(now time.Time, revision [32]byte) bool {
	return now.Sub(s.Started) >= 0 && now.Sub(s.Started) < absoluteLimit &&
		now.Sub(s.Seen) >= 0 && now.Sub(s.Seen) < idleLimit && s.Revision == revision
}

type dashboardWeb struct {
	config                                  configuration
	state, runtime                          string
	url, origin, sessionCookie, loginCookie string
	key                                     []byte
	verifySlot                              chan struct{}
	submit                                  func(string) error
	mu                                      sync.Mutex
	sessions                                map[string]webSession
	refresh                                 time.Time
	refreshPrevious                         time.Time
	cacheMu                                 sync.Mutex
	cachedFile                              os.FileInfo
	cachedStatus                            *statusSnapshot
	apache                                  *apacheShield
	configPath                              string
	configMu                                sync.Mutex
	configFile                              os.FileInfo
	liveConfig                              configuration
}

// currentConfig returns the host config, reread when the file changes, so the report
// follows the config the collector used. The address the service answers on stays
// fixed until a restart. An unusable file keeps the previous config and adds a warning.
func (d *dashboardWeb) currentConfig() configuration {
	if d.configPath == "" {
		return d.config
	}
	d.configMu.Lock()
	defer d.configMu.Unlock()
	info, err := os.Stat(d.configPath)
	if err == nil && d.configFile != nil && os.SameFile(info, d.configFile) &&
		info.Size() == d.configFile.Size() && info.ModTime().Equal(d.configFile.ModTime()) {
		return d.liveConfig
	}
	if d.configFile == nil && d.liveConfig.Hostname == "" {
		d.liveConfig = d.config
	}
	var fresh configuration
	if err == nil {
		fresh, err = readConfig(d.configPath)
	}
	if err != nil {
		d.configFile = nil
		d.liveConfig.reloadWarning = "The web service cannot read the current host config and uses an older copy."
		return d.liveConfig
	}
	if fresh.authority() != d.config.authority() || fresh.Path != d.config.Path {
		fresh.reloadWarning = "The dashboard address in the host config changed. Restart the web service to apply it."
	}
	fresh.Hostname, fresh.Port, fresh.Path = d.config.Hostname, d.config.Port, d.config.Path
	d.configFile, d.liveConfig = info, fresh
	return fresh
}

func newWeb(c configuration, state, runtime string) *dashboardWeb {
	key, _ := hex.DecodeString(randomID(32))
	port := strconv.Itoa(c.Port)
	return &dashboardWeb{config: c, state: state, runtime: runtime,
		url: c.Path + "/", origin: "https://" + c.authority(),
		sessionCookie: "__Secure-dashboard_status_" + port, loginCookie: "__Secure-dashboard_login_" + port,
		key: key, verifySlot: make(chan struct{}, 1), sessions: map[string]webSession{},
		submit: func(verb string) error { return enqueue(runtime, verb) },
	}
}

func cookieValue(r *http.Request, name string) string {
	cookie, err := r.Cookie(name)
	if err != nil {
		return ""
	}
	return cookie.Value
}

func (d *dashboardWeb) cookie(w http.ResponseWriter, name, value string, life time.Duration) {
	c := http.Cookie{Name: name, Value: value, Path: d.url, Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode}
	if life != 0 {
		c.MaxAge = int(life / time.Second)
	}
	http.SetCookie(w, &c)
}

func secureEqual(a, b string) bool { return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1 }

var loginPattern = regexp.MustCompile(`^([0-9]{10})\.([0-9a-f]{64})\.([0-9a-f]{64})$`)

func (d *dashboardWeb) signLogin(value string, revision [32]byte) string {
	h := hmac.New(sha256.New, d.key)
	h.Write(revision[:])
	h.Write([]byte(value))
	return hex.EncodeToString(h.Sum(nil))
}

func (d *dashboardWeb) token(now time.Time, revision [32]byte) string {
	value := strconv.FormatInt(now.Unix(), 10) + "." + randomID(32)
	return value + "." + d.signLogin(value, revision)
}

func (d *dashboardWeb) checkLogin(token string, now time.Time, revision [32]byte) bool {
	fields := loginPattern.FindStringSubmatch(token)
	if len(fields) == 0 {
		return false
	}
	timestamp, _ := strconv.ParseInt(fields[1], 10, 64)
	age := now.Sub(time.Unix(timestamp, 0))
	return age >= 0 && age < loginLimit && secureEqual(fields[3], d.signLogin(fields[1]+"."+fields[2], revision))
}

func (d *dashboardWeb) purgeSessions(now time.Time, revision [32]byte) {
	for id, session := range d.sessions {
		if !session.valid(now, revision) {
			delete(d.sessions, id)
		}
	}
}

func (d *dashboardWeb) session(id string, now time.Time, revision [32]byte) (webSession, bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.purgeSessions(now, revision)
	session, ok := d.sessions[id]
	if ok {
		session.Seen = now
		d.sessions[id] = session
	}
	return session, ok
}

func (d *dashboardWeb) newSession(now time.Time, revision [32]byte) (string, bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.purgeSessions(now, revision)
	if len(d.sessions) >= maxSessions {
		return "", false
	}
	id := randomID(32)
	d.sessions[id] = webSession{CSRF: randomID(32), Revision: revision, Started: now, Seen: now}
	return id, true
}

func (d *dashboardWeb) setMessage(id, message string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if s, ok := d.sessions[id]; ok {
		s.Message = message
		d.sessions[id] = s
	}
}

func compatibleHash(hash []byte) bool {
	cost, err := bcrypt.Cost(hash)
	return err == nil && cost == passwordCost && len(hash) == 60 &&
		(bytes.HasPrefix(hash, []byte("$2y$")) || bytes.HasPrefix(hash, []byte("$2a$")) || bytes.HasPrefix(hash, []byte("$2b$")))
}

func (d *dashboardWeb) verify(hash, password []byte) (valid, busy bool) {
	if !goodPassword(password) {
		return false, false
	}
	select {
	case d.verifySlot <- struct{}{}:
		defer func() { <-d.verifySlot }()
		return bcrypt.CompareHashAndPassword(hash, password) == nil, false
	default:
		return false, true
	}
}

func (d *dashboardWeb) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'")
	w.Header().Set("Referrer-Policy", "same-origin")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cross-Origin-Resource-Policy", "same-origin")
	w.Header().Set("Cross-Origin-Opener-Policy", "same-origin")
	requestPath := r.URL.EscapedPath()
	api := requestPath == d.url+statusAPIRoute
	if r.Host != d.config.authority() || (requestPath != d.url && !api) || len(r.URL.RawQuery) > 256 {
		http.NotFound(w, r)
		return
	}
	if d.apache != nil {
		address, err := netip.ParseAddr(r.Header.Get("X-Dashboard-Client"))
		if err != nil || address.Zone() != "" || len(r.Header.Values("X-Dashboard-Client")) != 1 {
			http.Error(w, "Missing normalized client address", http.StatusBadRequest)
			return
		}
		ip := address.Unmap()
		if !d.apache.begin(ip, time.Now()) {
			http.Error(w, "Too many requests", http.StatusTooManyRequests)
			return
		}
		defer d.apache.end(ip)
	}
	if api {
		d.serveStatusAPI(w, r, d.currentConfig())
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, HEAD, POST")
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if r.Method == http.MethodPost {
		origin := r.Header.Values("Origin")
		if len(origin) != 1 || origin[0] != d.origin {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		if strings.SplitN(r.Header.Get("Content-Type"), ";", 2)[0] != "application/x-www-form-urlencoded" {
			w.WriteHeader(http.StatusUnsupportedMediaType)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 4096)
		if err := r.ParseForm(); err != nil {
			var tooLarge *http.MaxBytesError
			if errors.As(err, &tooLarge) {
				w.WriteHeader(http.StatusRequestEntityTooLarge)
			} else {
				w.WriteHeader(http.StatusBadRequest)
			}
			return
		}
		for _, key := range []string{"csrf", "action", "password"} {
			if len(r.PostForm[key]) > 1 {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
		}
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	hash, err := readRegular(filepath.Join(d.state, "password"), 128)
	hash = bytes.TrimSpace(hash)
	if err != nil || !compatibleHash(hash) {
		d.page(w, http.StatusServiceUnavailable, pageData{URL: d.url, Host: d.config.Hostname, Setup: true})
		return
	}
	if r.Method == http.MethodHead {
		return
	}
	now := time.Now()
	revision := sha256.Sum256(hash)
	id := cookieValue(r, d.sessionCookie)
	session, authorized := d.session(id, now, revision)
	if !authorized {
		if id != "" {
			d.cookie(w, d.sessionCookie, "", -time.Second)
		}
		if r.URL.Query().Get("refresh") == "1" && r.Method == http.MethodGet {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		d.login(w, r, hash, revision, now)
		return
	}
	showAll := r.URL.Query().Get("view") == "all"
	if r.URL.Query().Get("refresh") == "1" && r.Method == http.MethodGet {
		_, modified := d.status()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]bool{"refreshing": d.refreshing(modified, now)})
		return
	}
	code, message := http.StatusOK, session.Message
	if message != "" {
		d.setMessage(id, "")
	}
	if r.Method == http.MethodPost {
		if !secureEqual(session.CSRF, r.PostForm.Get("csrf")) {
			code, message = http.StatusForbidden, "This form expired. Reload the page and try again."
		} else {
			action := r.PostForm.Get("action")
			switch _, isAccess := accessArgs(action); {
			case action == "logout":
				d.mu.Lock()
				delete(d.sessions, id)
				d.mu.Unlock()
				d.cookie(w, d.sessionCookie, "", -time.Second)
				http.Redirect(w, r, d.url, http.StatusSeeOther)
				return
			case action == "refresh":
				message = d.queueRefresh(now)
				d.setMessage(id, message)
				d.redirect(w, r, showAll)
				return
			case isAccess && d.currentConfig().ClaudeAccess != "":
				valid, busy := d.verify(hash, []byte(r.PostForm.Get("password")))
				switch {
				case busy:
					code, message = http.StatusTooManyRequests, "Another password check is running. Try again."
				case !valid:
					d.authFailure(w, r)
					code, message = http.StatusUnauthorized, "Incorrect password."
				default:
					message = "Request queued. Refresh in a few seconds to see the updated status."
					if err := d.submit(action); err != nil {
						message = "Could not queue the request. A previous request may still be pending."
					}
					d.setMessage(id, message)
					d.redirect(w, r, showAll)
					return
				}
			default:
				code, message = http.StatusBadRequest, "Invalid action."
			}
		}
	}
	snapshot, modified := d.status()
	d.page(w, code, buildPage(d.currentConfig(), snapshot, session.CSRF, message, showAll, d.refreshing(modified, now), now))
}

func (d *dashboardWeb) redirect(w http.ResponseWriter, r *http.Request, all bool) {
	target := d.url
	if all {
		target += "?view=all"
	}
	http.Redirect(w, r, target, http.StatusSeeOther)
}

func (d *dashboardWeb) login(w http.ResponseWriter, r *http.Request, hash []byte, revision [32]byte, now time.Time) {
	csrf := cookieValue(r, d.loginCookie)
	if !d.checkLogin(csrf, now, revision) {
		csrf = ""
	}
	code, message := http.StatusOK, ""
	if r.Method == http.MethodPost {
		switch {
		case csrf == "" || !secureEqual(csrf, r.PostForm.Get("csrf")):
			code, message = http.StatusForbidden, "This form expired. Reload the page and try again."
		case r.PostForm.Get("action") != "login":
			code, message = http.StatusBadRequest, "Invalid action."
		default:
			valid, busy := d.verify(hash, []byte(r.PostForm.Get("password")))
			switch {
			case busy:
				code, message = http.StatusTooManyRequests, "Another password check is running. Try again."
			case !valid:
				d.authFailure(w, r)
				code, message = http.StatusUnauthorized, "Incorrect password."
			default:
				if id, ok := d.newSession(now, revision); ok {
					d.cookie(w, d.sessionCookie, id, absoluteLimit)
					d.cookie(w, d.loginCookie, "", -time.Second)
					d.redirect(w, r, r.URL.Query().Get("view") == "all")
					return
				}
				code, message = http.StatusServiceUnavailable, "The dashboard session limit has been reached."
			}
		}
	}
	if csrf == "" {
		csrf = d.token(now, revision)
		d.cookie(w, d.loginCookie, csrf, loginLimit)
	}
	d.page(w, code, pageData{URL: d.url, Host: d.config.Hostname, Login: true, CSRF: csrf, Message: message})
}

func (d *dashboardWeb) status() (*statusSnapshot, time.Time) {
	d.cacheMu.Lock()
	defer d.cacheMu.Unlock()
	path := filepath.Join(d.state, "status.json")
	info, err := os.Stat(path)
	if err != nil {
		return &statusSnapshot{}, time.Time{}
	}
	if d.cachedFile != nil && os.SameFile(info, d.cachedFile) && info.ModTime() == d.cachedFile.ModTime() {
		return d.cachedStatus, info.ModTime()
	}
	raw, err := readRegular(path, 4<<20)
	result := new(statusSnapshot)
	if err != nil || json.Unmarshal(raw, result) != nil {
		return &statusSnapshot{}, time.Time{}
	}
	d.cachedFile, d.cachedStatus = info, result
	return result, info.ModTime()
}

func (d *dashboardWeb) queueRefresh(now time.Time) string {
	_, previous := d.status()
	d.mu.Lock()
	defer d.mu.Unlock()
	if now.Sub(d.refresh) < refreshInterval {
		return "A refresh was requested recently. Try again in a minute."
	}
	if !d.refresh.IsZero() && now.Sub(d.refresh) < 110*time.Second && !previous.After(d.refreshPrevious) {
		return "A refresh is already running."
	}
	if marker, err := os.Stat(filepath.Join(d.runtime, "refresh-requested")); err == nil && now.Sub(marker.ModTime()) < refreshInterval {
		return "A refresh was requested recently. Try again in a minute."
	}
	if err := d.submit("refresh"); err != nil {
		return "Could not queue the refresh. A previous request may still be pending."
	}
	d.refresh, d.refreshPrevious = now, previous
	return ""
}

func (d *dashboardWeb) refreshing(modified, now time.Time) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return !d.refresh.IsZero() && now.Sub(d.refresh) < 110*time.Second && !modified.After(d.refreshPrevious)
}

func (d *dashboardWeb) page(w http.ResponseWriter, code int, page pageData) {
	var out bytes.Buffer
	if err := pageTemplate.Execute(&out, page); err != nil {
		http.Error(w, "Dashboard rendering failed.", http.StatusInternalServerError)
		fmt.Fprintln(os.Stderr, "render dashboard:", err)
		return
	}
	w.WriteHeader(code)
	_, _ = out.WriteTo(w)
}

func serve(c configuration, configPath, state, runtime, socket string, apacheEdge bool) error {
	if apacheEdge && socket != "" {
		return errors.New("Apache edge requires the systemd-owned socket")
	}
	if os.Geteuid() == 0 {
		return errors.New("web server must run unprivileged")
	}
	var listener net.Listener
	var err error
	if socket != "" {
		listener, err = net.Listen("unix", socket)
		if err == nil {
			err = os.Chmod(socket, 0600)
		}
	} else if os.Getenv("LISTEN_PID") == strconv.Itoa(os.Getpid()) && os.Getenv("LISTEN_FDS") == "1" {
		file := os.NewFile(3, "systemd socket")
		listener, err = net.FileListener(file)
		_ = file.Close()
	} else {
		return errors.New("expected a Unix socket from systemd or -socket")
	}
	if err != nil {
		return err
	}
	defer listener.Close()
	if listener.Addr().Network() != "unix" {
		return errors.New("listener must be a Unix socket")
	}
	web := newWeb(c, state, runtime)
	web.configPath = configPath
	if apacheEdge {
		web.apache = &apacheShield{clients: make(map[netip.Addr]clientBucket)}
	}
	server := http.Server{
		Handler: web, ReadHeaderTimeout: 3 * time.Second, ReadTimeout: 5 * time.Second,
		WriteTimeout: 12 * time.Second, IdleTimeout: 10 * time.Second, MaxHeaderBytes: 8 << 10,
	}
	return server.Serve(listener)
}

var pageTemplate = template.Must(template.New("dashboard").Funcs(template.FuncMap{
	"text": optionalText, "ipList": formatIPs, "event": formatEvent, "sourceLabel": sourceLabel,
}).Parse(dashboardTemplate))
