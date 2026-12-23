package main

import (
	"os"
	"path"
	"path/filepath"
	"strings"
)

const (
	program   = "pastemortem"
	sourceURL = "https://github.com/robot3498712/pastemortem"
)

// layout holds the default names of an installation.
type layout struct {
	name    string // program directory, account and unit prefix
	label   string // web server, Fail2ban, logrotate and firewall entries
	config  string
	records string // install records
}

var (
	currentLayout = layout{program, program, "/etc/" + program + ".json", "/etc/" + program + "-installs"}
	// originalLayout is what installs from before the project had a name use. They
	// keep their file names, and the config name identifies them.
	originalLayout = layout{"dashboard", "dashboard-go", "/etc/dashboard-go.json", "/etc/dashboard-deploy"}
)

func (l layout) binary() string  { return "/opt/" + l.name + "/" + l.name }
func (l layout) state() string   { return "/var/lib/" + l.name }
func (l layout) runtime() string { return "/run/" + l.name }
func (l layout) authLog() string { return "/var/log/" + l.name + "-auth.log" }

func layoutFor(config string) layout {
	if path.Base(filepath.ToSlash(config)) == path.Base(originalLayout.config) {
		return originalLayout
	}
	return currentLayout
}

// defaultConfig is the config used without -config. The units of the oldest installs
// pass no options, so the location of the running program decides for them.
func defaultConfig() string {
	executable, _ := os.Executable()
	return chooseConfig(executable, func(name string) bool {
		_, err := os.Stat(name)
		return err == nil
	})
}

func chooseConfig(executable string, exists func(string) bool) string {
	if filepath.ToSlash(executable) == originalLayout.binary() ||
		!exists(currentLayout.config) && exists(originalLayout.config) {
		return originalLayout.config
	}
	return currentLayout.config
}

// label names the entries that an install adds to other services' configuration.
func (d deploymentConfig) label() string {
	l := layoutFor(d.Config)
	if l.label == d.UnitPrefix {
		return l.label
	}
	return l.label + "-" + d.UnitPrefix
}

// isInventoryShortcut reports whether the program was started as NAME-inventory.
func isInventoryShortcut(name string) bool {
	return strings.HasSuffix(filepath.Base(name), "-inventory")
}
