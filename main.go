package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"golang.org/x/crypto/bcrypt"
	"golang.org/x/term"
)

const (
	passwordCost   = 12
	defaultWebRoot = "/var/www"
)

type component struct {
	Package       string   `json:"package"`
	Unit          string   `json:"unit"`
	File          string   `json:"file"`
	Pattern       string   `json:"pattern"`
	Command       []string `json:"command"`
	User          string   `json:"user"`
	Repository    string   `json:"repository"`
	CommitBranch  string   `json:"commit_branch"`
	StableSuffix  string   `json:"stable_suffix"`
	Container     string   `json:"container"`
	AllowDisabled bool     `json:"allow_disabled"`
	FollowLink    bool     `json:"follow_link"`
	VersionGlob   string   `json:"version_glob"`
}

type configuration struct {
	Hostname         string               `json:"hostname"`
	Name             string               `json:"name"`
	SSHAlias         string               `json:"ssh_alias"`
	Path             string               `json:"path"`
	Port             int                  `json:"port"`
	TLSCert          string               `json:"tls_cert"`
	TLSKey           string               `json:"tls_key"`
	Deployment       deploymentConfig     `json:"deployment"`
	ClaudeAccess     string               `json:"claude_access"`
	StatusAPI        bool                 `json:"status_api"`
	ClaudeExpiry     string               `json:"claude_expiry_file"`
	IsolatedFail2ban bool                 `json:"isolated_fail2ban"`
	WatchPath        string               `json:"watch_directory"`
	WatchUser        string               `json:"watch_directory_user"`
	Crontabs         string               `json:"inventory_crontabs"`
	WebRoot          string               `json:"inventory_web_root"`
	DynamicListeners map[uint32]string    `json:"inventory_dynamic_listeners"`
	PublicPorts      map[string][]int     `json:"public_ports"`
	MaintenanceNotes []string             `json:"maintenance_notes"`
	SiteChecks       []string             `json:"site_checks"`
	Components       map[string]component `json:"components"`
	// Adds well-known installed services (see detect.go) to the configured components.
	AutoComponents bool `json:"auto_components"`
	// reloadWarning is set by the web service when it cannot use the current config file.
	reloadWarning string
}

var (
	hostPattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9.-]{0,252}$`)
	// Docker names and SSH aliases may contain underscores.
	namePattern    = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,252}$`)
	branchPattern  = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_./-]{0,252}$`)
	pathPattern    = regexp.MustCompile(`^(/[a-zA-Z0-9_-]+)+$`)
	packagePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9+.-]*(?::[a-z0-9-]+)?$`)
	unitPattern    = regexp.MustCompile(`^[a-zA-Z0-9_.@:\\-]{1,160}$`)
	sitePattern    = regexp.MustCompile(`^https?://[^\s]{1,400}$`)
	repoPattern    = regexp.MustCompile(`^[a-zA-Z0-9_.-]+/[a-zA-Z0-9_.-]+$`)
)

func readConfig(configPath string) (configuration, error) { return loadConfig(configPath, true) }

// loadConfig reads a host config. The installer passes needComponents=false, because
// it turns on auto_components for a config that sets neither field.
func loadConfig(configPath string, needComponents bool) (configuration, error) {
	c := configuration{
		Path: "/status", Port: 443, Crontabs: "/var/spool/cron/crontabs",
		WebRoot: defaultWebRoot,
	}
	file, err := os.Open(configPath)
	if err != nil {
		return c, err
	}
	defer file.Close()
	if err := json.NewDecoder(io.LimitReader(file, 256<<10)).Decode(&c); err != nil {
		return c, err
	}
	c.Path = strings.TrimSuffix(c.Path, "/")
	if !hostPattern.MatchString(c.Hostname) || !pathPattern.MatchString(c.Path) ||
		c.Port < 1 || c.Port > 65535 || !namePattern.MatchString(c.SSHAlias) || needComponents && len(c.Components) == 0 && !c.AutoComponents {
		return c, errors.New("invalid host, port, path, SSH alias or components")
	}
	for _, file := range []string{c.TLSCert, c.TLSKey, c.ClaudeAccess, c.ClaudeExpiry, c.WatchPath, c.Crontabs, c.WebRoot} {
		if file != "" && (!path.IsAbs(file) || path.Clean(file) != file) {
			return c, fmt.Errorf("invalid absolute path %q", file)
		}
	}
	for name, probe := range c.Components {
		if probe.Package != "" && !packagePattern.MatchString(probe.Package) ||
			probe.Unit != "" && (!unitPattern.MatchString(probe.Unit) || strings.HasPrefix(probe.Unit, "-")) ||
			probe.Repository != "" && !repoPattern.MatchString(probe.Repository) ||
			probe.CommitBranch != "" && (!branchPattern.MatchString(probe.CommitBranch) || strings.Contains(probe.CommitBranch, "..")) ||
			probe.Container != "" && !namePattern.MatchString(probe.Container) ||
			len(probe.Command) != 0 && (probe.User == "" || !path.IsAbs(probe.Command[0])) {
			return c, fmt.Errorf("invalid component %q", name)
		}
		if _, err := regexp.Compile(probe.Pattern); err != nil {
			return c, fmt.Errorf("invalid version pattern for %q: %w", name, err)
		}
	}
	for _, address := range c.SiteChecks {
		if !sitePattern.MatchString(address) {
			return c, fmt.Errorf("invalid site check %q", address)
		}
	}
	if c.Deployment.Config == "" && layoutFor(configPath) == originalLayout {
		c.Deployment.Config = originalLayout.config
	}
	if c.Name == "" {
		c.Name = c.Hostname
	}
	return c, nil
}

// deployment returns the deployment settings with the installer's defaults filled in.
func (c configuration) deployment() deploymentConfig {
	d := c.Deployment
	d.defaults()
	return d
}

func (c configuration) authority() string {
	if c.Port == 443 {
		return c.Hostname
	}
	return net.JoinHostPort(c.Hostname, strconv.Itoa(c.Port))
}

func atomicWrite(path string, mode os.FileMode, write func(*os.File) error) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".dashboard-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	err = errors.Join(write(f), f.Chmod(mode), f.Sync(), f.Close())
	if err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

func writeJSON(path string, mode os.FileMode, value any) error {
	return atomicWrite(path, mode, func(w *os.File) error {
		return json.NewEncoder(w).Encode(value)
	})
}

func goodPassword(password []byte) bool {
	return len(password) > 0 && len(password) <= 72 && !strings.ContainsRune(string(password), 0)
}

func passwordCommand(state string) error {
	if os.Geteuid() != 0 || !term.IsTerminal(int(os.Stdin.Fd())) {
		return errors.New("password command requires a root terminal")
	}
	fmt.Fprint(os.Stderr, "Dashboard password: ")
	password, err := term.ReadPassword(int(os.Stdin.Fd()))
	fmt.Fprintln(os.Stderr)
	if err != nil {
		return err
	}
	if !goodPassword(password) {
		return errors.New("password must be 1–72 bytes with no NUL")
	}
	fmt.Fprint(os.Stderr, "Confirm password: ")
	confirm, err := term.ReadPassword(int(os.Stdin.Fd()))
	fmt.Fprintln(os.Stderr)
	if err != nil || string(password) != string(confirm) {
		return errors.New("passwords do not match")
	}
	hash, err := bcrypt.GenerateFromPassword(password, passwordCost)
	if err != nil {
		return err
	}
	return atomicWrite(filepath.Join(state, "password"), 0640, func(w *os.File) error {
		_, err := fmt.Fprintf(w, "%s\n", hash)
		return err
	})
}

func runMain(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: " + program + " {install|upgrade|uninstall|rollback|serve|collect|action|inventory|password|status-token|check-config} [options]")
	}
	command := args[0]
	switch command {
	case "install", "upgrade", "uninstall", "rollback":
		return deploymentCommand(command, args[1:])
	}
	f := flag.NewFlagSet(command, flag.ContinueOnError)
	var removeToken bool
	if command == "status-token" {
		f.BoolVar(&removeToken, "remove", false, "revoke the status API token")
	}
	configPath := f.String("config", defaultConfig(), "host configuration")
	state := f.String("state", "", "state directory (default from the config)")
	runtime := f.String("runtime", "", "runtime directory (default from the config)")
	socket := f.String("socket", "", "listen on a Unix socket instead of inheriting the systemd socket")
	apacheEdge := f.Bool("apache-edge", false, "use Apache's normalized client address on the systemd socket")
	readOnly := f.Bool("observe-only", false, "update only a copy of the inventory, without automatic acceptance")
	note := f.String("note", "", "inventory approval audit note")
	reviewMode := f.String("review", "", "inventory mode: review, accept, baseline or baseline-source")
	reviewID := f.String("review-id", "", "inventory selection ID")
	if err := f.Parse(args[1:]); err != nil {
		return err
	}
	if f.NArg() != 0 {
		return errors.New("unexpected positional argument")
	}
	c, err := readConfig(*configPath)
	if err != nil {
		return err
	}
	d := c.deployment()
	if *state == "" {
		*state = d.State
	}
	if *runtime == "" {
		*runtime = d.Runtime
	}
	switch command {
	case "check-config":
		return nil
	case "password":
		return passwordCommand(*state)
	case "status-token":
		return statusTokenCommand(c, *state, removeToken)
	case "serve":
		return serve(c, *configPath, *state, *runtime, *socket, *apacheEdge)
	case "collect":
		if *readOnly && path.Clean(*state) == d.State {
			return errors.New("observe-only collection requires an isolated state directory")
		}
		return collect(c, *state, *readOnly)
	case "action":
		return action(c, *runtime)
	case "inventory":
		switch *reviewMode {
		case "", "review", "accept", "baseline", "baseline-source":
			return reviewInventory(c, *state, *note, *reviewMode, *reviewID)
		default:
			return errors.New("unknown inventory review mode")
		}
	default:
		return fmt.Errorf("unknown command %q", command)
	}
}

func main() {
	args := os.Args[1:]
	if isInventoryShortcut(os.Args[0]) {
		args = append([]string{"inventory"}, args...)
	}
	if err := runMain(args); err != nil {
		fmt.Fprintln(os.Stderr, program+":", err)
		os.Exit(1)
	}
}
