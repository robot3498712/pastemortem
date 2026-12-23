package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/url"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf16"

	"golang.org/x/term"
	_ "modernc.org/sqlite"
)

const inventorySchema = `
CREATE TABLE IF NOT EXISTS observed (
    source TEXT NOT NULL, identity TEXT NOT NULL, evidence TEXT NOT NULL,
    first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL,
    missing INTEGER NOT NULL, revision TEXT NOT NULL,
    accepted TEXT, PRIMARY KEY (source, identity)
);
CREATE TABLE IF NOT EXISTS source_state (
    source TEXT PRIMARY KEY, ok INTEGER NOT NULL, checked INTEGER NOT NULL, transient TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS source_health (
    source TEXT PRIMARY KEY, streak INTEGER NOT NULL, problems TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS acceptance (
    id INTEGER PRIMARY KEY, stamp INTEGER NOT NULL, operator TEXT NOT NULL,
    note TEXT NOT NULL, review_id TEXT NOT NULL, observation TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS source_baseline (source TEXT PRIMARY KEY);`

func asciiJSON(value any) string {
	var raw bytes.Buffer
	encoder := json.NewEncoder(&raw)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(value); err != nil {
		panic(err)
	}
	var out strings.Builder
	for _, ch := range strings.TrimSuffix(raw.String(), "\n") {
		switch {
		case ch < 127:
			out.WriteRune(ch)
		case ch <= 0xffff:
			fmt.Fprintf(&out, "\\u%04x", ch)
		default:
			first, second := utf16.EncodeRune(ch)
			fmt.Fprintf(&out, "\\u%04x\\u%04x", first, second)
		}
	}
	return out.String()
}

func digest(value any) string   { return fmt.Sprintf("%x", sha256.Sum256([]byte(asciiJSON(value)))) }
func reviewID(value any) string { return digest(value)[:24] }

func display(s string, maxRunes int) string {
	var out strings.Builder
	written := 0
	for _, ch := range s {
		token := string(ch)
		switch {
		case ch == '\n':
			token = `\n`
		case ch == '\r':
			token = `\r`
		case ch == '\t':
			token = `\t`
		case unicode.IsPrint(ch):
		case ch <= 0xff:
			token = fmt.Sprintf(`\x%02x`, ch)
		case ch <= 0xffff:
			token = fmt.Sprintf(`\u%04x`, ch)
		default:
			token = fmt.Sprintf(`\U%08x`, ch)
		}
		for _, part := range token {
			if written >= maxRunes {
				return out.String()
			}
			out.WriteRune(part)
			written++
		}
	}
	return out.String()
}

func randomID(bytes int) string {
	value := make([]byte, bytes)
	rand.Read(value)
	return hex.EncodeToString(value)
}

func openInventory(state string) (*sql.DB, error) {
	if os.Geteuid() != 0 {
		return nil, errors.New("inventory requires root")
	}
	dir := filepath.Join(state, "inventory")
	if err := os.Mkdir(dir, 0700); err != nil && !errors.Is(err, os.ErrExist) {
		return nil, err
	}
	info, err := os.Lstat(dir)
	if err != nil {
		return nil, err
	}
	uid, _ := fileOwner(info)
	if !info.IsDir() || info.Mode().Perm() != 0700 || uid != 0 {
		return nil, errors.New("inventory directory must be root-only")
	}
	path := filepath.Join(dir, "inventory.sqlite")
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err == nil {
		if err := f.Close(); err != nil {
			return nil, err
		}
	} else if !errors.Is(err, os.ErrExist) {
		return nil, err
	}
	info, err = os.Lstat(path)
	if err != nil {
		return nil, err
	}
	uid, _ = fileOwner(info)
	if !info.Mode().IsRegular() || info.Mode().Perm() != 0600 || uid != 0 {
		return nil, errors.New("inventory database must be root-only")
	}
	return connectInventory(path)
}

func connectInventory(path string) (*sql.DB, error) {
	uri := url.URL{Path: filepath.ToSlash(path)}
	db, err := sql.Open("sqlite", "file:"+uri.EscapedPath()+"?_txlock=immediate&_pragma=busy_timeout(10000)")
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(inventorySchema); err != nil {
		db.Close()
		return nil, err
	}
	return db, nil
}

type inventorySource struct {
	OK        bool     `json:"ok"`
	Count     int      `json:"count"`
	Transient []string `json:"transient"`
	Streak    int      `json:"failure_streak"`
	Problems  []string `json:"problems"`
	New       int      `json:"new"`
	Changed   int      `json:"changed"`
	Gone      int      `json:"gone"`
}

type inventoryItem struct {
	ID       string  `json:"id"`
	Source   string  `json:"source"`
	Kind     string  `json:"kind"`
	Identity string  `json:"identity"`
	Before   *string `json:"before"`
	After    *string `json:"after"`
	dbKey    string
}

type inventorySnapshot struct {
	Sources       map[string]*inventorySource `json:"sources"`
	Baseline      *string                     `json:"baseline"`
	Items         []inventoryItem             `json:"items"`
	SourceReviews map[string]*string          `json:"source_reviews,omitempty"`
	Seeded        bool                        `json:"seeded"`
}

type observedRow struct {
	source, key, evidence, revision string
	missing                         int
	accepted                        sql.NullString
}

func decodeString(raw string) (string, error) {
	var result string
	err := json.Unmarshal([]byte(raw), &result)
	return result, err
}

func readObserved(tx *sql.Tx) ([]observedRow, error) {
	rows, err := tx.Query("SELECT source,identity,evidence,revision,missing,accepted FROM observed ORDER BY source,identity")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var observed []observedRow
	for rows.Next() {
		var row observedRow
		if err := rows.Scan(&row.source, &row.key, &row.evidence, &row.revision, &row.missing, &row.accepted); err != nil {
			return nil, err
		}
		if slices.Contains(sources, row.source) {
			observed = append(observed, row)
		}
	}
	return observed, rows.Err()
}

func recordScan(tx *sql.Tx, results map[string]*inventoryScan, now int64) error {
	observed, err := readObserved(tx)
	if err != nil {
		return err
	}
	prior := map[string]map[string]observedRow{}
	for _, row := range observed {
		if prior[row.source] == nil {
			prior[row.source] = map[string]observedRow{}
		}
		identity, err := decodeString(row.key)
		if err != nil {
			return err
		}
		if _, duplicate := prior[row.source][identity]; duplicate {
			return errors.New("duplicate decoded inventory identity")
		}
		prior[row.source][identity] = row
	}
	update, err := tx.Prepare(`INSERT INTO observed VALUES (?, ?, ?, ?, ?, 0, ?, NULL)
		ON CONFLICT(source,identity) DO UPDATE SET evidence=excluded.evidence,last_seen=excluded.last_seen,
		missing=0,revision=excluded.revision`)
	if err != nil {
		return err
	}
	defer update.Close()
	for _, source := range keys(results) {
		scan := results[source]
		transient, problems := []string{}, []string{"Source unavailable"}
		if scan != nil {
			transient, problems = scan.transient, scan.problems
		}
		if _, err := tx.Exec(`INSERT INTO source_state VALUES (?, ?, ?, ?)
			ON CONFLICT(source) DO UPDATE SET ok=excluded.ok,checked=excluded.checked,transient=excluded.transient`,
			source, scan != nil, now, asciiJSON(transient)); err != nil {
			return err
		}
		streak := 0
		if len(problems) > 0 {
			streak = 1
		}
		if _, err := tx.Exec(`INSERT INTO source_health VALUES (?, ?, ?)
			ON CONFLICT(source) DO UPDATE SET streak=CASE WHEN excluded.streak=1 THEN source_health.streak+1 ELSE 0 END,
			problems=excluded.problems`, source, streak, asciiJSON(problems)); err != nil {
			return err
		}
		if scan == nil {
			continue
		}
		for id, evidence := range scan.rows {
			key, value := asciiJSON(id), asciiJSON(evidence)
			var revision string
			if previous, ok := prior[source][id]; ok {
				key = previous.key
				old, err := decodeString(previous.evidence)
				if err != nil {
					return err
				}
				if old == evidence {
					value = previous.evidence
				}
				if old == evidence && previous.missing == 0 {
					revision = previous.revision
				}
				delete(prior[source], id)
			}
			if revision == "" {
				revision = randomID(12)
			}
			if _, err := update.Exec(source, key, value, now, now, revision); err != nil {
				return err
			}
		}
		for id, old := range prior[source] {
			missing := old.missing
			switch {
			case scan.omits(id):
				missing = -1
			case !old.accepted.Valid && old.missing >= 1:
				if _, err := tx.Exec("DELETE FROM observed WHERE source=? AND identity=?", source, old.key); err != nil {
					return err
				}
				continue
			case old.missing < 2:
				missing = max(0, old.missing) + 1
			}
			if missing != old.missing {
				if _, err := tx.Exec("UPDATE observed SET missing=?,revision=? WHERE source=? AND identity=?",
					missing, randomID(12), source, old.key); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func pendingItem(row observedRow) (inventoryItem, bool, error) {
	out := inventoryItem{Source: row.source, dbKey: row.key}
	var err error
	out.Identity, err = decodeString(row.key)
	if err != nil {
		return out, false, err
	}
	if row.accepted.Valid {
		before, err := decodeString(row.accepted.String)
		if err != nil {
			return out, false, err
		}
		out.Before = &before
	}
	switch {
	case row.missing == 2 && out.Before != nil:
		out.Kind = "Gone"
	case row.missing == 0:
		after, err := decodeString(row.evidence)
		if err != nil {
			return out, false, err
		}
		out.After = &after
		if out.Before == nil {
			out.Kind = "New"
		} else if *out.Before != after {
			out.Kind = "Changed"
		}
	}
	if out.Kind == "" {
		return out, false, nil
	}
	out.ID = reviewID([]any{row.source, out.Identity, out.Before, out.After, row.revision, out.Kind})
	return out, true, nil
}

type inventoryReviewState struct {
	inventorySnapshot
	rows map[string]map[string]string
}

func reviewState(tx *sql.Tx) (inventoryReviewState, error) {
	result := inventoryReviewState{
		inventorySnapshot: inventorySnapshot{Sources: map[string]*inventorySource{}, Items: []inventoryItem{}, SourceReviews: map[string]*string{}},
		rows:              map[string]map[string]string{},
	}
	for _, source := range sources {
		result.Sources[source] = &inventorySource{Transient: []string{}, Problems: []string{}}
		result.rows[source] = map[string]string{}
	}
	if err := tx.QueryRow("SELECT EXISTS(SELECT 1 FROM acceptance)").Scan(&result.Seeded); err != nil {
		return result, err
	}
	rows, err := tx.Query(`SELECT source,ok,transient,COALESCE(streak,0),COALESCE(problems,'[]')
		FROM source_state LEFT JOIN source_health USING(source)`)
	if err != nil {
		return result, err
	}
	for rows.Next() {
		var source, transient, problems string
		var ok bool
		var streak int
		if err := rows.Scan(&source, &ok, &transient, &streak, &problems); err != nil {
			rows.Close()
			return result, err
		}
		if target := result.Sources[source]; target != nil {
			target.OK, target.Streak = ok, streak
			if err := errors.Join(json.Unmarshal([]byte(transient), &target.Transient),
				json.Unmarshal([]byte(problems), &target.Problems)); err != nil {
				rows.Close()
				return result, err
			}
		}
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return result, err
	}
	baseline := map[string]bool{}
	rows, err = tx.Query("SELECT source FROM source_baseline")
	if err != nil {
		return result, err
	}
	for rows.Next() {
		var source string
		if err := rows.Scan(&source); err != nil {
			rows.Close()
			return result, err
		}
		baseline[source] = true
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return result, err
	}
	observed, err := readObserved(tx)
	if err != nil {
		return result, err
	}
	for _, row := range observed {
		source := result.Sources[row.source]
		if row.missing == 0 {
			key, keyErr := decodeString(row.key)
			value, valErr := decodeString(row.evidence)
			if err := errors.Join(keyErr, valErr); err != nil {
				return result, err
			}
			result.rows[row.source][key] = value
			source.Count++
		}
		if !result.Seeded || !source.OK || slices.Contains(independentBaselines, row.source) && !baseline[row.source] {
			continue
		}
		item, pending, err := pendingItem(row)
		if err != nil {
			return result, err
		}
		if !pending {
			continue
		}
		switch item.Kind {
		case "New":
			source.New++
		case "Changed":
			source.Changed++
		case "Gone":
			source.Gone++
		}
		result.Items = append(result.Items, item)
	}
	if !result.Seeded {
		for _, source := range result.Sources {
			if !source.OK || len(source.Problems) > 0 {
				return result, nil
			}
		}
		result.Baseline = strptr(reviewID(result.rows))
		return result, nil
	}
	for _, source := range independentBaselines {
		if baseline[source] {
			continue
		}
		var id *string
		if status := result.Sources[source]; status.OK && len(status.Problems) == 0 {
			id = strptr(reviewID([]any{"source baseline", source, result.rows[source]}))
		}
		result.SourceReviews[source] = id
	}
	return result, nil
}

func readReview(db *sql.DB) (inventoryReviewState, error) {
	tx, err := db.Begin()
	if err != nil {
		return inventoryReviewState{}, err
	}
	defer tx.Rollback()
	v, err := reviewState(tx)
	if err != nil {
		return v, err
	}
	return v, tx.Commit()
}

func (s inventoryReviewState) forWeb() *inventorySnapshot {
	result := s.inventorySnapshot
	result.Items = slices.Clone(result.Items[:min(len(result.Items), 150)])
	for i, item := range result.Items {
		item.Identity = display(item.Identity, 240)
		if item.Before != nil {
			text := display(*item.Before, 260)
			item.Before = &text
		}
		if item.After != nil {
			text := display(*item.After, 260)
			item.After = &text
		}
		result.Items[i] = item
	}
	return &result
}

func collectInventory(c configuration, state string, now time.Time, listeners []listener, problems []string, observeOnly bool) (*inventorySnapshot, error) {
	results := scanInventory(c, sources, listeners, problems)
	db, err := openInventory(state)
	if err != nil {
		return nil, err
	}
	defer db.Close()
	tx, err := db.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	if err := recordScan(tx, results, now.Unix()); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	review, err := readReview(db)
	if err != nil {
		return nil, err
	}
	if !observeOnly && review.Seeded {
		matches := dpkgMatches(review.Items, results)
		if len(matches) > 0 {
			if err := acceptPackageMatches(db, matches); err != nil {
				return nil, err
			}
			review, err = readReview(db)
			if err != nil {
				return nil, err
			}
		}
	}
	return review.forWeb(), nil
}

type reviewChoice struct {
	ID   string
	Item *inventoryItem
	Rows map[string]map[string]string
}

func (s inventoryReviewState) choices() []reviewChoice {
	var choices []reviewChoice
	if !s.Seeded {
		if s.Baseline != nil {
			choices = append(choices, reviewChoice{ID: *s.Baseline, Rows: s.rows})
		}
		return choices
	}
	for _, item := range s.Items {
		choices = append(choices, reviewChoice{ID: item.ID, Item: &item})
	}
	for _, source := range keys(s.SourceReviews) {
		if id := s.SourceReviews[source]; id != nil {
			choices = append(choices, reviewChoice{ID: *id, Rows: map[string]map[string]string{source: s.rows[source]}})
		}
	}
	return choices
}

func itemDescription(item inventoryItem) string {
	return item.Kind + " " + item.Source + " " + display(item.Identity, 240)
}

func (choice reviewChoice) label() string {
	if choice.Item != nil {
		return itemDescription(*choice.Item)
	}
	if len(choice.Rows) == 1 {
		return "Initial source baseline " + keys(choice.Rows)[0]
	}
	return "Initial inventory baseline"
}

func showChoice(w io.Writer, choice reviewChoice, index int) {
	fmt.Fprintf(w, "%d. %s [%s]\n", index, choice.label(), choice.ID)
	if choice.Item != nil {
		if choice.Item.Before != nil {
			fmt.Fprintf(w, "   Accepted %s\n", display(*choice.Item.Before, 340))
		}
		if choice.Item.After != nil {
			fmt.Fprintf(w, "   Observed %s\n", display(*choice.Item.After, 340))
		}
		return
	}
	for _, source := range keys(choice.Rows) {
		for _, id := range keys(choice.Rows[source]) {
			fmt.Fprintf(w, "   %s %s · %s\n", source, display(id, 240), display(choice.Rows[source][id], 340))
		}
	}
}

func reviewInventory(c configuration, state, note, mode, review string) error {
	if len([]rune(note)) > 1024 {
		return errors.New("notes may contain at most 1024 characters")
	}
	if mode != "review" && (!term.IsTerminal(int(os.Stdin.Fd())) || !term.IsTerminal(int(os.Stdout.Fd()))) {
		return errors.New("run inventory approval from an interactive SSH terminal")
	}
	db, err := openInventory(state)
	if err != nil {
		return err
	}
	defer db.Close()
	view, err := readReview(db)
	if err != nil {
		return err
	}
	for _, name := range sources {
		s := view.Sources[name]
		if !s.OK || len(s.Problems) > 0 {
			fmt.Println("Inventory coverage incomplete:", name)
		}
	}
	choices := view.choices()
	if mode != "" && mode != "review" {
		choices = slices.DeleteFunc(choices, func(c reviewChoice) bool { return c.ID != review })
		if len(choices) != 1 {
			return errors.New("review ID unavailable")
		}
		choice := choices[0]
		if mode == "accept" && choice.Item == nil ||
			mode == "baseline" && len(choice.Rows) != len(sources) ||
			mode == "baseline-source" && len(choice.Rows) != 1 {
			return errors.New("review ID does not match the review type")
		}
	}
	if len(choices) == 0 {
		fmt.Println("No inventory changes available to review.")
		return nil
	}
	operator := os.Getenv("SUDO_USER")
	if _, err := user.Lookup(operator); err != nil {
		operator = "root"
	}
	fmt.Println("Inventory review ·", display(operator, 100))
	for i, choice := range choices {
		showChoice(os.Stdout, choice, i+1)
	}
	if mode == "review" {
		return nil
	}
	reader := bufio.NewReader(os.Stdin)
	prompt := "Accept everything listed? [y/N/s (step through)] "
	if mode != "" {
		prompt = "Accept this review? [y/N] "
	}
	fmt.Print(prompt)
	answer, _ := reader.ReadString('\n')
	var selected []reviewChoice
	switch strings.ToLower(strings.TrimSpace(answer)) {
	case "y":
		selected = choices
	case "s":
		if mode == "" {
			for i, choice := range choices {
				fmt.Printf("Accept %d. %s? [y/N] ", i+1, choice.label())
				answer, _ := reader.ReadString('\n')
				if strings.EqualFold(strings.TrimSpace(answer), "y") {
					selected = append(selected, choice)
				}
			}
		}
	}
	if len(selected) == 0 {
		fmt.Println("No changes accepted.")
		return nil
	}
	requested := map[string]bool{}
	for _, choice := range selected {
		if choice.Item != nil {
			requested[choice.Item.Source] = true
		}
		for source := range choice.Rows {
			requested[source] = true
		}
	}
	listeners, problems := kernelListeners("/proc/net")
	scan := scanInventory(c, keys(requested), listeners, problems)
	tx, err := db.BeginTx(context.Background(), nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	current, err := reviewState(tx)
	if err != nil {
		return err
	}
	currentIDs := map[string]bool{}
	for _, choice := range current.choices() {
		currentIDs[choice.ID] = true
	}
	accepted := 0
	for _, choice := range selected {
		if !currentIDs[choice.ID] || !stillObserved(choice, scan) {
			fmt.Printf("Skipped %s (observation changed or scan unavailable).\n", choice.label())
			continue
		}
		if choice.Item != nil {
			if err := acceptItem(tx, *choice.Item); err != nil {
				return err
			}
			if err := inventoryAudit(tx, operator, note, choice.ID, *choice.Item); err != nil {
				return err
			}
		} else if err := acceptBaseline(tx, choice, operator, note); err != nil {
			return err
		}
		accepted++
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	fmt.Printf("Accepted %d of %d review selections.\n", accepted, len(selected))
	if accepted > 0 {
		if err := startCollection(c, false); err != nil {
			fmt.Fprintln(os.Stderr, "Immediate refresh unavailable:", err)
		} else {
			fmt.Println("Dashboard refresh queued.")
		}
	}
	return nil
}

func stillObserved(choice reviewChoice, scan map[string]*inventoryScan) bool {
	if item := choice.Item; item != nil {
		source := scan[item.Source]
		if source == nil {
			return false
		}
		value, found := source.rows[item.Identity]
		if item.After == nil {
			return !found && !source.omits(item.Identity)
		}
		return found && value == *item.After
	}
	for name, expected := range choice.Rows {
		if source := scan[name]; source == nil || len(source.problems) > 0 || !maps.Equal(source.rows, expected) {
			return false
		}
	}
	return true
}

func acceptItem(tx *sql.Tx, item inventoryItem) error {
	if item.After == nil {
		_, err := tx.Exec("DELETE FROM observed WHERE source=? AND identity=?", item.Source, item.dbKey)
		return err
	}
	_, err := tx.Exec("UPDATE observed SET accepted=evidence WHERE source=? AND identity=?", item.Source, item.dbKey)
	return err
}

func inventoryAudit(tx *sql.Tx, operator, note, id string, observation any) error {
	_, err := tx.Exec("INSERT INTO acceptance(stamp,operator,note,review_id,observation) VALUES (?, ?, ?, ?, ?)",
		time.Now().Unix(), operator, note, id, asciiJSON(observation))
	return err
}

func acceptBaseline(tx *sql.Tx, choice reviewChoice, operator, note string) error {
	audited := false
	for source, entries := range choice.Rows {
		if _, err := tx.Exec("UPDATE observed SET accepted=evidence WHERE source=? AND missing=0", source); err != nil {
			return err
		}
		if slices.Contains(independentBaselines, source) {
			if _, err := tx.Exec("INSERT INTO source_baseline VALUES (?)", source); err != nil {
				return err
			}
		}
		for id, value := range entries {
			observation := map[string]string{"kind": "Initial baseline", "source": source, "identity": id, "after": value, "baseline_review_id": choice.ID}
			if err := inventoryAudit(tx, operator, note, reviewID(observation), observation); err != nil {
				return err
			}
			audited = true
		}
	}
	if !audited {
		return inventoryAudit(tx, operator, note, choice.ID, choice.Rows)
	}
	return nil
}

var (
	fileSignature  = regexp.MustCompile(`\d+ B · sha256 [a-f0-9]{64}$`)
	dpkgPath       = regexp.MustCompile(`^/[a-zA-Z0-9_./+@-]+$`)
	md5Sum         = regexp.MustCompile(`^[a-f0-9]{32}$`)
	packageVersion = regexp.MustCompile(`^[a-zA-Z0-9.+:~_-]{1,120}$`)
)

func dpkgPaths(path string) []string {
	if !dpkgPath.MatchString(path) {
		return nil
	}
	names := []string{path}
	if strings.HasPrefix(path, "/usr/lib/") {
		target, ok, _ := trustedLink("/lib")
		if ok && (target == "usr/lib" || target == "/usr/lib") {
			names = append(names, strings.TrimPrefix(path, "/usr"))
		}
	}
	return names
}

type packageMatch struct {
	inventoryItem
	Package  string            `json:"package"`
	Version  string            `json:"version"`
	Checksum map[string]string `json:"checksum"`
}

type packageRecord struct {
	version   string
	conffiles map[string]string
}

func dpkgMatches(items []inventoryItem, results map[string]*inventoryScan) []packageMatch {
	type candidate struct {
		item inventoryItem
		file fileEvidence
	}
	var candidates []candidate
	paths := map[string]bool{}
	for _, item := range items {
		if item.Kind != "Changed" || results[item.Source] == nil {
			continue
		}
		observed := results[item.Source]
		file, known := observed.files[item.Identity]
		if !known || observed.rows[item.Identity] != *item.After || len(file.linkText) >= 108 {
			continue
		}
		if file.mode != nil && fileSignature.ReplaceAllString(*item.Before, "") != fileSignature.ReplaceAllString(*item.After, "") {
			continue
		}
		candidates = append(candidates, candidate{item, file})
		for _, name := range append(dpkgPaths(file.target), dpkgPaths(file.linkPath)...) {
			paths[name] = true
		}
	}
	if len(paths) == 0 {
		return nil
	}
	raw, _ := runCommand(5*time.Second, []int{1}, append([]string{"dpkg-query", "-S", "--"}, keys(paths)...)...)
	ownership := map[string]map[string]bool{}
	for line := range strings.SplitSeq(raw, "\n") {
		pkg, file, ok := strings.Cut(line, ": ")
		if ok && paths[file] {
			if ownership[file] == nil {
				ownership[file] = map[string]bool{}
			}
			ownership[file][pkg] = true
		}
	}
	owner := func(path string) string {
		owners := map[string]bool{}
		for _, file := range dpkgPaths(path) {
			for pkg := range ownership[file] {
				owners[pkg] = true
			}
		}
		if len(owners) == 1 {
			for pkg := range owners {
				if packagePattern.MatchString(pkg) {
					return pkg
				}
			}
		}
		return ""
	}
	packages := map[string]bool{}
	owned := map[string][]candidate{}
	for _, candidate := range candidates {
		file := candidate.file
		pkg := owner(file.target)
		if pkg != "" && (file.linkPath == "" || owner(file.linkPath) == pkg) {
			packages[pkg] = true
			owned[pkg] = append(owned[pkg], candidate)
		}
	}
	if len(packages) == 0 {
		return nil
	}
	raw, _ = runCommand(5*time.Second, []int{1}, append([]string{
		"dpkg-query", "-W", "-f=${db:Status-Status}\\t${binary:Package}\\t${Version}\\n${Conffiles}\\n", "--",
	}, keys(packages)...)...)
	records := map[string]*packageRecord{}
	var current *packageRecord
	for line := range strings.SplitSeq(raw, "\n") {
		if line == "" {
			continue
		}
		if line[0] != ' ' && line[0] != '\t' {
			current = nil
			f := strings.Split(line, "\t")
			if len(f) == 3 && f[0] == "installed" && packages[f[1]] && packageVersion.MatchString(f[2]) {
				current = &packageRecord{f[2], map[string]string{}}
				records[f[1]] = current
			}
			continue
		}
		if current == nil {
			continue
		}
		f := strings.Fields(line)
		if len(f) >= 2 && strings.HasPrefix(f[0], "/") {
			current.conffiles[f[0]] = ""
			if len(f) == 2 && md5Sum.MatchString(f[1]) {
				current.conffiles[f[0]] = f[1]
			}
		}
	}
	var matches []packageMatch
	for pkg, candidates := range owned {
		record := records[pkg]
		if record == nil {
			continue
		}
		sums := map[string]string{}
		content, _ := readRegular(filepath.Join("/var/lib/dpkg/info", pkg+".md5sums"), maxConfigBytes)
		for line := range strings.SplitSeq(string(content), "\n") {
			md5, name, ok := strings.Cut(line, "  ")
			if ok && md5Sum.MatchString(md5) {
				sums["/"+name] = md5
			}
		}
		for _, candidate := range candidates {
			file := candidate.file
			names := dpkgPaths(file.target)
			method, expected := shippedChecksum(names, record.conffiles, sums)
			if expected != "" && verifyPackageFile(file, expected) {
				matches = append(matches, packageMatch{candidate.item, pkg, record.version, map[string]string{"method": method, "md5": expected}})
			}
		}
	}
	return matches
}

func shippedChecksum(paths []string, conffiles, sums map[string]string) (string, string) {
	found := map[string]bool{}
	for _, path := range paths {
		if sum, ok := conffiles[path]; ok {
			found[sum] = true
		}
	}
	method := "Conffiles"
	if len(found) == 0 {
		method = "md5sums"
		for _, path := range paths {
			if sum, ok := sums[path]; ok {
				found[sum] = true
			}
		}
	}
	if len(found) != 1 || found[""] {
		return "", ""
	}
	for sum := range found {
		return method, sum
	}
	return "", ""
}

func verifyPackageFile(file fileEvidence, expected string) bool {
	if file.linkPath != "" {
		target, text, err := configuredFile(file.linkPath, file.linkDirs)
		if err != nil || target != file.target || text != file.linkText {
			return false
		}
	}
	fd, info, err := openRegular(file.target)
	if err != nil {
		return false
	}
	defer fd.Close()
	uid, _ := fileOwner(info)
	mode := modeBits(info.Mode())
	if uid != 0 || mode&0022 != 0 || info.Size() > maxExecutableBytes || file.mode != nil && *file.mode != mode {
		return false
	}
	h256, hmd5 := sha256.New(), md5.New()
	if _, err := io.CopyN(io.MultiWriter(h256, hmd5), fd, info.Size()); err != nil {
		return false
	}
	return fileUnchanged(fd, info) && hex.EncodeToString(h256.Sum(nil)) == file.sha && hex.EncodeToString(hmd5.Sum(nil)) == expected
}

func acceptPackageMatches(db *sql.DB, matches []packageMatch) error {
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	current, err := reviewState(tx)
	if err != nil {
		return err
	}
	ids := map[string]bool{}
	for _, item := range current.Items {
		ids[item.ID] = true
	}
	for _, match := range matches {
		if !ids[match.ID] {
			continue
		}
		if err := acceptItem(tx, match.inventoryItem); err != nil {
			return err
		}
		if err := inventoryAudit(tx, "automatic dpkg checksum match", "", match.ID, match); err != nil {
			return err
		}
	}
	return tx.Commit()
}
