package main

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const (
	statusAPIRoute   = "api/status"
	statusTokenFile  = "status-token.sha256"
	pressingSeverity = "pressing"
	advisorySeverity = "advisory"
)

func statusTokenCommand(c configuration, state string, remove bool) error {
	if os.Geteuid() != 0 {
		return errors.New("status-token requires root")
	}
	path := filepath.Join(state, statusTokenFile)
	if remove {
		if err := os.Remove(path); !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}
	group, err := user.LookupGroup(c.deployment().User)
	if err != nil {
		return err
	}
	gid, err := strconv.Atoi(group.Gid)
	if err != nil || gid <= 0 {
		return errors.New("invalid web service group ID")
	}
	token := randomID(32)
	hash := sha256.Sum256([]byte(token))
	if err := atomicWrite(path, 0640, func(f *os.File) error {
		if err := f.Chown(0, gid); err != nil {
			return err
		}
		_, err := fmt.Fprintf(f, "%x\n", hash)
		return err
	}); err != nil {
		return err
	}
	_, err = fmt.Fprintln(os.Stdout, token)
	return err
}

type statusIssue struct {
	Severity string `json:"severity"`
	Kind     string `json:"kind"`
	Message  string `json:"message"`
}

type apiStatus struct {
	Version   int           `json:"version"`
	Generated int64         `json:"generated"`
	Stale     bool          `json:"stale"`
	Pressing  bool          `json:"pressing"`
	Issues    []statusIssue `json:"issues"`
}

func statusSummary(c configuration, snapshot *statusSnapshot, now time.Time) apiStatus {
	out := apiStatus{
		Version: 1, Generated: snapshot.Generated, Stale: snapshotStale(snapshot, now),
		Issues: []statusIssue{},
	}
	seen := map[string]bool{}
	add := func(issue statusIssue) {
		if issue.Kind != "" && !seen[issue.Kind] {
			seen[issue.Kind] = true
			out.Issues = append(out.Issues, issue)
			out.Pressing = out.Pressing || issue.Severity == pressingSeverity
		}
	}
	for _, warning := range statusWarnings(snapshot, out.Stale) {
		add(warning.statusIssue)
	}
	if c.reloadWarning != "" {
		add(statusIssue{pressingSeverity, "config_warning", "The dashboard configuration needs attention."})
	}
	var stopped, outdated, unchecked int
	for _, row := range snapshot.Services {
		if serviceStopped(row) {
			stopped++
		}
		switch row.Update {
		case "outdated":
			outdated++
		case "unknown":
			unchecked++
		}
	}
	if stopped > 0 {
		add(statusIssue{pressingSeverity, "service_problem", fmt.Sprintf("%d service(s) need attention.", stopped)})
	}
	if outdated > 0 {
		add(statusIssue{advisorySeverity, "component_updates", fmt.Sprintf("%d component(s) have updates pending.", outdated)})
	}
	if unchecked > 0 {
		add(statusIssue{advisorySeverity, "version_check_unavailable", fmt.Sprintf("%d component version check(s) are unavailable.", unchecked)})
	}
	if count := len(snapshot.APTUpdates); count > 0 {
		add(statusIssue{advisorySeverity, "apt_updates", fmt.Sprintf("%d APT package(s) have upgrades listed.", count)})
	}
	return out
}

func (d *dashboardWeb) serveStatusAPI(w http.ResponseWriter, r *http.Request, c configuration) {
	if !c.StatusAPI || r.URL.RawQuery != "" || r.URL.ForceQuery {
		http.NotFound(w, r)
		return
	}
	raw, err := readRegular(filepath.Join(d.state, statusTokenFile), sha256.Size*2+1)
	hash, decodeErr := hex.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil || decodeErr != nil || len(hash) != sha256.Size {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	header := r.Header.Values("Authorization")
	token := ""
	if len(header) == 1 {
		scheme, value, _ := strings.Cut(header[0], " ")
		if strings.EqualFold(scheme, "Bearer") {
			token = strings.TrimLeft(value, " ")
		}
	}
	supplied := sha256.Sum256([]byte(token))
	if subtle.ConstantTimeCompare(hash, supplied[:]) != 1 || token == "" {
		d.authFailure(w, r)
		w.Header().Set("WWW-Authenticate", "Bearer")
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	snapshot, _ := d.status()
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(statusSummary(c, snapshot, time.Now()))
}
