package main

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path"
	"regexp"
	"slices"
	"strings"
	"text/template"
)

//go:embed systemd/pastemortem-web.service
var webUnit string

//go:embed systemd/pastemortem.socket
var socketUnit string

//go:embed systemd/pastemortem-action.service
var actionUnit string

//go:embed systemd/pastemortem-collect.service
var collectUnit string

//go:embed installer-nginx.conf
var nginxSite string

//go:embed installer-apache.conf
var apacheSite string

//go:embed dashboard.css
var stylesheet []byte

//go:embed dashboard.js
var javascript []byte

type deploymentConfig struct {
	User       string      `json:"user"`
	WebUser    string      `json:"web_user"`
	WebServer  string      `json:"web_server"`
	Binary     string      `json:"binary"`
	Config     string      `json:"config"`
	State      string      `json:"state"`
	Runtime    string      `json:"runtime"`
	UnitPrefix string      `json:"unit_prefix"`
	AuthLog    string      `json:"auth_log"`
	SelfSigned bool        `json:"self_signed"`
	SkipJail   bool        `json:"skip_fail2ban"`
	SkipUFW    bool        `json:"skip_ufw"`
	Proxy      proxyConfig `json:"proxy"`
}

type proxyConfig struct {
	Header string   `json:"client_header"`
	CIDRs  []string `json:"trusted_cidrs"`
	File   string   `json:"trusted_cidrs_file"`
	// Only reaches the edge configuration. The real TCP peer must be a trusted
	// proxy or loopback; the client header cannot satisfy the check.
	Only bool `json:"only_from_proxy"`
}

func (d *deploymentConfig) UnmarshalJSON(data []byte) error {
	type fields deploymentConfig
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	return decoder.Decode((*fields)(d))
}

var accountName = regexp.MustCompile("^[_a-z][_a-z0-9-]{0,30}$")
var deploymentPath = regexp.MustCompile("^(/[a-zA-Z0-9_.+-]+)+$")
var headerName = regexp.MustCompile("^[A-Za-z][A-Za-z0-9-]{0,62}$")

func safeDeploymentPath(s string) bool {
	return deploymentPath.MatchString(s) && path.Clean(s) == s
}

func (d *deploymentConfig) defaults() {
	if d.Config == "" {
		d.Config = currentLayout.config
	}
	l := layoutFor(d.Config)
	for target, value := range map[*string]string{
		&d.User: l.name, &d.WebUser: "www-data", &d.WebServer: "auto",
		&d.Binary: l.binary(), &d.State: l.state(),
		&d.Runtime: l.runtime(), &d.UnitPrefix: l.name, &d.AuthLog: l.authLog(),
	} {
		if *target == "" {
			*target = value
		}
	}
}

func (d deploymentConfig) validate() error {
	if !accountName.MatchString(d.User) || !accountName.MatchString(d.WebUser) ||
		d.User == "root" || d.WebUser == "root" || d.User == d.WebUser || !accountName.MatchString(d.UnitPrefix) {
		return fmt.Errorf("invalid dashboard user, web user or unit prefix")
	}
	if !slices.Contains([]string{"auto", "nginx", "apache"}, d.WebServer) {
		return fmt.Errorf("web_server must be auto, nginx or apache")
	}
	if !strings.HasPrefix(d.Runtime, "/run/") || len(d.Runtime)+len("/http.sock") >= 108 {
		return fmt.Errorf("runtime must be under /run and fit a Unix socket path")
	}
	paths := []string{d.Binary, d.Config, d.State, d.Runtime, d.AuthLog, d.recordPath()}
	for i, name := range paths {
		if !safeDeploymentPath(name) {
			return fmt.Errorf("invalid deployment path %q", name)
		}
		for _, other := range paths[:i] {
			if name == other || strings.HasPrefix(name, other+"/") || strings.HasPrefix(other, name+"/") {
				return fmt.Errorf("overlapping deployment paths %q and %q", name, other)
			}
		}
	}
	if isInventoryShortcut(d.Binary) {
		return fmt.Errorf("the binary name cannot end in -inventory")
	}
	if !strings.HasPrefix(d.State, "/var/lib/") || !strings.HasPrefix(d.AuthLog, "/var/log/") ||
		!strings.HasPrefix(d.Config, "/etc/") || !strings.HasPrefix(path.Dir(d.Binary), "/opt/") &&
		!strings.HasPrefix(path.Dir(d.Binary), "/usr/local/lib/") {
		return fmt.Errorf("use a dedicated application directory under /opt or /usr/local/lib, config under /etc, state under /var/lib and log under /var/log")
	}
	return nil
}

func (p proxyConfig) trustedCIDRs(configPath string) ([]string, error) {
	values := slices.Clone(p.CIDRs)
	if p.File != "" {
		name := p.File
		if !path.IsAbs(name) {
			// Relative to the input configuration file on the installer machine.
			name = path.Join(path.Dir(strings.ReplaceAll(configPath, "\\", "/")), name)
		}
		f, err := os.Open(name)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		lines, err := readCIDRFile(f)
		if err != nil {
			return nil, err
		}
		values = append(values, lines...)
	}
	if len(values) == 0 && p.Header == "" && !p.Only {
		return nil, nil
	}
	if strings.EqualFold(p.Header, "Authorization") {
		return nil, fmt.Errorf("Authorization cannot be used as the proxy client address header")
	}
	if !headerName.MatchString(p.Header) || len(values) == 0 || len(values) > 1024 {
		return nil, fmt.Errorf("proxy requires a client header and between 1 and 1024 trusted CIDRs")
	}
	var result []string
	for _, value := range values {
		prefix, err := netip.ParsePrefix(value)
		if err != nil || prefix.Bits() == 0 || prefix.Addr().Is4In6() {
			return nil, fmt.Errorf("invalid trusted proxy CIDR")
		}
		canonical := prefix.Masked().String()
		if !slices.Contains(result, canonical) {
			result = append(result, canonical)
		}
	}
	return result, nil
}

type webRender struct {
	Host, Authority, Route        string
	Port                          int
	Name, Socket, Assets, AuthLog string
	TLSCert, TLSKey, ClientHeader string
	CIDRs                         []string
	NginxRealIP                   bool
	// ProxyOnly closes connections whose TCP peer is neither loopback (installer
	// health checks, local diagnostics) nor in CIDRs.
	ProxyOnly bool
}

// PeerVar is the nginx variable for the proxy-only peer check. Variable names cannot contain hyphens.
func (w webRender) PeerVar() string {
	return strings.ReplaceAll(w.Name, "-", "_") + "_peer"
}

func renderWeb(server string, cfg webRender) (string, error) {
	if cfg.ProxyOnly && len(cfg.CIDRs) == 0 {
		return "", fmt.Errorf("only_from_proxy requires trusted proxy CIDRs")
	}
	source := nginxSite
	if server == "apache" {
		source = apacheSite
	}
	t, err := template.New(server).Parse(source)
	if err != nil {
		return "", err
	}
	var output strings.Builder
	err = t.Execute(&output, cfg)
	return output.String(), err
}

const jailFilter = `[Definition]
failregex = ^<HOST> - \S+ \[[^\]]*\] "(?:POST [^"]+|GET (?:/[a-zA-Z0-9_-]+)+/api/status)" 401 \d+(?: |$)
ignoreregex =
`

func renderJail(name, log string, port int) string {
	return fmt.Sprintf("[%s]\nenabled = true\nfilter = %s\nbackend = polling\nlogpath = %s\nport = %d\nusedns = no\nmaxretry = 5\nfindtime = 10m\nbantime = 1h\nignoreip = 127.0.0.1/8 ::1\n", name, name, log, port)
}

func (d deploymentConfig) unitFiles() map[string]string {
	subst := strings.NewReplacer(
		currentLayout.binary(), d.Binary,
		currentLayout.state(), d.State,
		currentLayout.runtime(), d.Runtime,
		"User="+program, "User="+d.User, "Group="+program, "Group="+d.User,
		"User=www-data", "User="+d.WebUser, "Group=www-data", "Group="+d.WebUser,
		program+".socket", d.UnitPrefix+".socket",
		program+"-web.service", d.UnitPrefix+"-web.service",
		"InaccessiblePaths=", "InaccessiblePaths=-",
	)
	args := " -config " + d.Config + " -state " + d.State + " -runtime " + d.Runtime
	web := subst.Replace(webUnit)
	webArgs := args
	if d.WebServer == "apache" {
		webArgs += " -apache-edge"
		web += "StandardOutput=append:" + d.AuthLog + "\n"
	}
	collector := strings.ReplaceAll(subst.Replace(collectUnit), " collect\n", " collect"+args+"\n")
	web = strings.ReplaceAll(web, " serve\n", " serve"+webArgs+"\n")
	action := strings.ReplaceAll(subst.Replace(actionUnit), " action\n", " action"+args+"\n")
	return map[string]string{
		d.UnitPrefix + ".socket":          subst.Replace(socketUnit),
		d.UnitPrefix + "-web.service":     web,
		d.UnitPrefix + "-collect.service": collector,
		d.UnitPrefix + "-action.service":  action,
		d.UnitPrefix + "-collect.timer":   "[Unit]\nDescription=Refresh dashboard status every fifteen minutes\n\n[Timer]\nOnBootSec=45s\nOnUnitInactiveSec=15min\nAccuracySec=15s\n\n[Install]\nWantedBy=timers.target\n",
		d.UnitPrefix + "-action.path":     "[Unit]\nDescription=Watch for a dashboard access request\n\n[Path]\nPathExists=" + d.Runtime + "/spool/request\n\n[Install]\nWantedBy=multi-user.target\n",
	}
}
