package main

import (
	"errors"
	"maps"
	"strings"
	"time"
)

// knownComponent is a common Debian package whose service is listed automatically
// when a host config sets auto_components. An empty unit lists the package alone.
type knownComponent struct {
	label, pkg, unit string
}

var knownComponents = []knownComponent{
	{"Apache", "apache2", "apache2"},
	{"BIND", "bind9", "named"},
	{"Chrony", "chrony", "chrony"},
	{"containerd", "containerd.io", "containerd"},
	{"containerd", "containerd", "containerd"},
	{"Cron", "cron", "cron"},
	{"Docker", "docker-ce", "docker"},
	{"Docker", "docker.io", "docker"},
	{"Exim", "exim4-daemon-light", "exim4"},
	{"Exim", "exim4-daemon-heavy", "exim4"},
	{"Fail2ban", "fail2ban", "fail2ban"},
	{"Icecast", "icecast2", "icecast2"},
	{"MariaDB", "mariadb-server", "mariadb"},
	{"Memcached", "memcached", "memcached"},
	{"MPD", "mpd", "mpd"},
	{"MySQL", "mysql-community-server", "mysql"},
	{"MySQL", "mysql-server", "mysql"},
	{"nginx", "nginx", "nginx"},
	{"Node.js", "nodejs", ""},
	{"NTPsec", "ntpsec", "ntpsec"},
	{"Postfix", "postfix", "postfix"},
	{"PostgreSQL", "postgresql", "postgresql"},
	{"Python", "python3", ""},
	{"Redis", "redis-server", "redis-server"},
	{"Sphinx search", "sphinxsearch", "sphinxsearch"},
	{"Squid", "squid", "squid"},
	{"SSH", "openssh-server", "ssh"},
	{"systemd-timesyncd", "systemd-timesyncd", "systemd-timesyncd"},
	{"UFW", "ufw", "ufw"},
	{"Unattended upgrades", "unattended-upgrades", "apt-daily-upgrade.timer"},
	{"Unbound", "unbound", "unbound"},
	{"uWSGI", "uwsgi", "uwsgi"},
	{"ZNC", "znc", "znc"},
}

var kernelMetapackages = []string{
	"linux-image-amd64", "linux-image-cloud-amd64", "linux-image-arm64", "linux-image-cloud-arm64",
	"linux-image-armmp", "linux-image-armmp-lpae", "linux-image-rpi-v8", "linux-image-rpi-2712",
	"linux-image-rpi-v7", "linux-image-rpi-v7l", "linux-image-rpi-v6",
	// Ubuntu
	"linux-image-generic", "linux-image-virtual", "linux-image-raspi",
	"linux-image-generic-hwe-22.04", "linux-image-generic-hwe-24.04", "linux-image-generic-hwe-26.04",
}

// detectionSource names failed service detection in the snapshot's errors.
const detectionSource = "service detection"

// phpFPMPackages matches versioned PHP-FPM packages such as php8.5-fpm.
const phpFPMPackages = "php*-fpm"

// detectionCandidates lists the well-known components whose package is installed,
// skipping any whose package or label is already configured. Explicit entries win.
func detectionCandidates(configured map[string]component, installed []string) []knownComponent {
	labels, packages, units := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for label, probe := range configured {
		labels[strings.ToLower(label)] = true
		if probe.Package != "" {
			// A package-backed entry already covers its service. Unit-only entries,
			// such as an application served by Apache, do not hide the server itself.
			packages[probe.Package] = true
			units[unitName(probe.Unit)] = probe.Unit != ""
		}
	}
	present := map[string]bool{}
	var php []string
	for _, pkg := range installed {
		present[pkg] = true
		if strings.HasPrefix(pkg, "php") && strings.HasSuffix(pkg, "-fpm") && packagePattern.MatchString(pkg) && len(pkg) > len("php-fpm") {
			php = append(php, pkg)
		}
	}
	known := append([]knownComponent{}, knownComponents...)
	for _, pkg := range kernelMetapackages {
		known = append(known, knownComponent{"Linux kernel metapackage", pkg, ""})
	}
	for _, pkg := range php {
		known = append(known, knownComponent{"PHP-FPM " + strings.TrimSuffix(strings.TrimPrefix(pkg, "php"), "-fpm"), pkg, pkg})
	}
	var out []knownComponent
	for _, k := range known {
		if !present[k.pkg] || packages[k.pkg] || labels[strings.ToLower(k.label)] || k.unit != "" && units[unitName(k.unit)] {
			continue
		}
		labels[strings.ToLower(k.label)] = true
		out = append(out, k)
	}
	return out
}

// mergeDetected keeps candidates without a unit and those whose unit is enabled or active.
// states holds the systemctl properties of each candidate unit, in candidate order.
func mergeDetected(configured map[string]component, candidates []knownComponent, states map[string]map[string]string) map[string]component {
	out := maps.Clone(configured)
	if out == nil {
		out = map[string]component{}
	}
	for _, k := range candidates {
		if k.unit != "" {
			props := states[unitName(k.unit)]
			if props["ActiveState"] != "active" && !strings.HasPrefix(props["UnitFileState"], "enabled") {
				continue
			}
		}
		out[k.label] = component{Package: k.pkg, Unit: k.unit}
	}
	return out
}

// effectiveComponents returns the configured components, plus detected ones when enabled.
func effectiveComponents(c configuration) (map[string]component, error) {
	if !c.AutoComponents {
		return c.Components, nil
	}
	patterns := []string{phpFPMPackages}
	for _, k := range knownComponents {
		patterns = append(patterns, k.pkg)
	}
	patterns = append(patterns, kernelMetapackages...)
	raw, err := runCommand(8*time.Second, []int{1}, append([]string{
		"dpkg-query", "-W", "-f=${Package}\\t${db:Status-Status}\\n", "--"}, patterns...)...)
	if err != nil {
		return c.Components, err
	}
	var installed []string
	for line := range strings.SplitSeq(raw, "\n") {
		if pkg, status, ok := strings.Cut(line, "\t"); ok && status == "installed" {
			installed = append(installed, strings.SplitN(pkg, ":", 2)[0])
		}
	}
	candidates := detectionCandidates(c.Components, installed)
	var units []string
	for _, k := range candidates {
		if k.unit != "" {
			units = append(units, unitName(k.unit))
		}
	}
	states := showUnits(units)
	if len(units) > 0 && len(states) == 0 {
		err = errors.New("service states unavailable")
	}
	return mergeDetected(c.Components, candidates, states), err
}
