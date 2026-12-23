package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path"
	"strings"
	"time"
)

func (p *installPlan) selfSigned(c configuration) error {
	cert, err := readInstallFile(p.at(c.TLSCert))
	if err != nil {
		return err
	}
	key, err := readInstallFile(p.at(c.TLSKey))
	if err != nil {
		return err
	}
	if cert.data != nil || key.data != nil {
		if cert.data == nil || key.data == nil {
			return errors.New("retained self-signed TLS files are incomplete")
		}
		fmt.Println("Reusing the retained self-signed TLS pair.")
		return nil
	}
	created := false
	p.steps = append(p.steps, installStep{
		description: "generate self-signed TLS files " + c.TLSCert + " and " + c.TLSKey,
		apply: func() error {
			private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			if err != nil {
				return err
			}
			now := time.Now()
			spec := &x509.Certificate{
				SerialNumber: big.NewInt(now.UnixNano()),
				Subject:      pkix.Name{CommonName: c.Hostname}, DNSNames: []string{c.Hostname},
				NotBefore: now.Add(-time.Hour), NotAfter: now.AddDate(1, 0, 0),
				KeyUsage:    x509.KeyUsageDigitalSignature,
				ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			}
			der, err := x509.CreateCertificate(rand.Reader, spec, spec, &private.PublicKey, private)
			if err != nil {
				return err
			}
			keyDER, err := x509.MarshalPKCS8PrivateKey(private)
			if err != nil {
				return err
			}
			tlsPlan := installPlan{root: p.root}
			tlsPlan.file(c.TLSKey, diskFile{}, diskFile{data: pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), mode: 0600}, true)
			tlsPlan.file(c.TLSCert, diskFile{}, diskFile{data: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), mode: 0644}, true)
			err = tlsPlan.run(os.Stdout)
			created = err == nil
			return err
		},
		undo: func() error {
			if created {
				return errors.Join(removeIfExists(p.at(c.TLSKey)), removeIfExists(p.at(c.TLSCert)))
			}
			return nil
		},
	})
	return nil
}

func removeIfExists(file string) error {
	err := os.Remove(file)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

func (p *installPlan) legacy(d deploymentConfig, config string, c configuration) error {
	l := originalLayout
	if d.Binary != l.binary() || d.Config != l.config || d.State != l.state() ||
		d.Runtime != l.runtime() || d.UnitPrefix != l.name {
		return errors.New("legacy upgrade requires the established dashboard paths and unit names")
	}
	if p.root == "" && config != d.Config {
		return errors.New("legacy upgrade requires the deployed /etc/dashboard-go.json")
	}
	for _, unit := range append(d.enabledUnits(), d.UnitPrefix+"-web.service") {
		if file, err := readInstallFile(p.at("/etc/systemd/system/" + unit)); err != nil || file.data == nil {
			return fmt.Errorf("legacy unit %s is unavailable", unit)
		}
	}
	sock, err := os.ReadFile(p.at("/etc/systemd/system/dashboard.socket"))
	if err != nil || !bytes.Contains(sock, []byte("ListenStream=/run/dashboard/http.sock")) ||
		!bytes.Contains(sock, []byte("Accept=no")) {
		return errors.New("legacy dashboard socket differs from the Go layout")
	}
	web, err := os.ReadFile(p.at("/etc/systemd/system/dashboard-web.service"))
	if err != nil || !bytes.Contains(web, []byte("ExecStart=/opt/dashboard/dashboard serve\n")) {
		return errors.New("legacy dashboard web unit differs from the Go layout")
	}
	for _, target := range []string{"/opt/dashboard/dashboard.css", "/opt/dashboard/dashboard.js",
		"/etc/nginx/sites-enabled/dashboard", "/etc/fail2ban/jail.d/dashboard.local",
		"/etc/fail2ban/filter.d/dashboard.conf"} {
		info, err := os.Stat(p.at(target))
		if err != nil || !info.Mode().IsRegular() {
			return fmt.Errorf("legacy dashboard dependency unavailable: %s", target)
		}
	}
	link, err := os.Readlink(p.at("/usr/local/sbin/dashboard-inventory"))
	if err != nil || link != d.Binary {
		return errors.New("legacy dashboard-inventory entry point differs from the Go layout")
	}
	fmt.Printf("Legacy wiring retained for https://%s%s/: nginx/Apache, auth log, Fail2ban, UFW and units.\n", c.authority(), c.Path)
	fmt.Println("Preserving the password, snapshot, inventory database and audit history.")
	return nil
}

func (p *installPlan) replaceRelease(action string, c configuration, d deploymentConfig, binary []byte, managed bool) error {
	if err := p.dir(path.Dir(d.Binary), 0755, ""); err != nil {
		return err
	}
	for _, name := range d.enabledUnits() {
		if p.root == "" && !systemActive(name) {
			return fmt.Errorf("expected active dashboard unit %s", name)
		}
	}
	current, err := readInstallFile(p.at(d.Binary))
	if err != nil || current.data == nil || current.mode&0111 == 0 && p.root == "" {
		return errors.New("expected an installed executable dashboard binary")
	}
	type releaseFile struct {
		name      string
		candidate diskFile
	}
	// The page markup in the binary and the static assets belong to one release.
	// Managed installs keep the assets in web/, the pre-installer Go layout next to the binary.
	assets := path.Dir(d.Binary) + "/"
	if managed {
		assets += "web/"
	}
	files := []releaseFile{{d.Binary, diskFile{data: binary, mode: 0755}},
		{assets + "dashboard.css", diskFile{data: stylesheet, mode: 0644}},
		{assets + "dashboard.js", diskFile{data: javascript, mode: 0644}}}
	restart := []string{"systemctl", "try-restart", d.UnitPrefix + "-web.service"}
	changed := false
	p.afterAttempt(&changed, restart)
	type replacement struct {
		target         releaseFile
		before, backup diskFile
	}
	var replacements []replacement
	needed := false
	for _, target := range files {
		if err := p.dir(path.Dir(target.name), 0755, ""); err != nil {
			return err
		}
		before, err := readInstallFile(p.at(target.name))
		if err != nil || before.data == nil {
			return fmt.Errorf("installed release file unavailable: %s", target.name)
		}
		backup, err := readInstallFile(p.at(target.name + ".previous"))
		if err != nil {
			return err
		}
		if action == "rollback" {
			switch {
			case backup.data != nil:
				target.candidate.data = backup.data
			case target.name != d.Binary:
				// Releases before asset backups only saved the binary; keep the current asset.
				target.candidate = before
			default:
				return fmt.Errorf("previous release file unavailable: %s", target.name)
			}
		}
		needed = needed || !bytes.Equal(before.data, target.candidate.data)
		replacements = append(replacements, replacement{target, before, backup})
	}
	if !needed {
		fmt.Println("Installed release already matches.")
		return nil
	}
	for _, r := range replacements {
		p.file(r.target.name+".previous", r.backup, diskFile{data: r.before.data, mode: 0600}, true)
		p.file(r.target.name, r.before, r.target.candidate, false)
	}
	p.mark(&changed)
	p.command(restart, nil)
	p.probe(c, d, true)
	return nil
}

func (p *installPlan) uninstall(record installedDashboard) error {
	d := record.Settings
	name := d.label()
	webTest, webReload := webCommands(d.WebServer)
	assets := path.Dir(d.Binary) + "/web/"
	toRemove := append(append([]string{}, record.Files...), d.Binary+".previous", assets+"dashboard.css.previous", assets+"dashboard.js.previous", d.recordPath())
	for _, name := range toRemove {
		if !safeDeploymentPath(name) {
			return errors.New("invalid managed file path")
		}
		if err := p.dir(path.Dir(name), 0755, ""); err != nil {
			return err
		}
	}
	var files []diskFile
	for _, name := range toRemove {
		prior, err := readInstallFile(p.at(name))
		if err != nil {
			return err
		}
		if prior.data == nil && !strings.HasSuffix(name, ".previous") {
			return fmt.Errorf("managed file is missing: %s", name)
		}
		files = append(files, prior)
	}

	var systemdChanged, webChanged, jailChanged bool
	for _, unit := range append(d.enabledUnits(), d.UnitPrefix+"-web.service") {
		if p.root != "" {
			break
		}
		if systemActive(unit) {
			p.afterAttempt(&systemdChanged, []string{"systemctl", "start", unit})
		}
		if execute([]string{"systemctl", "is-enabled", "--quiet", unit}) == nil {
			p.afterAttempt(&systemdChanged, []string{"systemctl", "enable", "--no-reload", unit})
		}
	}
	p.afterAttempt(&systemdChanged, []string{"systemctl", "daemon-reload"})
	p.afterAttempt(&webChanged, webTest, webReload)
	if record.Jail {
		p.afterAttempt(&jailChanged, []string{"fail2ban-client", "-t"}, []string{"fail2ban-client", "reload"})
	}
	p.mark(&systemdChanged)
	p.command([]string{"systemctl", "disable", "--now", "--no-reload", d.UnitPrefix + "-collect.timer", d.UnitPrefix + "-action.path"}, nil)
	p.steps = append(p.steps, installStep{
		description: "check that the collector and action service are idle and the action spool is empty",
		apply: func() error {
			if p.root != "" {
				return nil
			}
			for _, unit := range []string{d.UnitPrefix + "-collect.service", d.UnitPrefix + "-action.service"} {
				state, err := output("systemctl", "show", "--property=ActiveState", "--value", unit)
				if err != nil {
					return err
				}
				if active := strings.TrimSpace(string(state)); active != "inactive" && active != "failed" {
					return fmt.Errorf("%s is still %s", unit, active)
				}
			}
			if _, err := os.Lstat(d.Runtime + "/spool/request"); !errors.Is(err, os.ErrNotExist) {
				return errors.New("dashboard action spool cannot be confirmed idle")
			}
			return nil
		},
	})
	p.command([]string{"systemctl", "stop", d.UnitPrefix + "-web.service", d.UnitPrefix + ".socket"}, nil)
	p.command([]string{"systemctl", "disable", "--no-reload", d.UnitPrefix + ".socket"}, nil)
	for i, name := range toRemove {
		p.file(name, files[i], diskFile{}, name == d.Config || name == d.recordPath())
	}
	p.command(webTest, nil)
	if record.Jail {
		p.command([]string{"fail2ban-client", "-t"}, nil)
	}
	p.command([]string{"systemctl", "daemon-reload"}, nil)
	p.mark(&webChanged)
	p.command(webReload, nil)
	if record.Jail {
		p.mark(&jailChanged)
		p.command([]string{"fail2ban-client", "reload"}, nil)
	}
	if record.Firewall {
		if p.root == "" && (!p.dry || os.Geteuid() == 0) {
			rules, err := output("ufw", "show", "added")
			if err != nil {
				return err
			}
			expected := fmt.Sprintf("ufw allow %d/tcp comment '%s'", record.Port, name)
			found := false
			for _, rule := range strings.Split(string(rules), "\n") {
				if strings.TrimSpace(rule) == expected || strings.TrimSpace(rule) == strings.ReplaceAll(expected, "'", "") {
					found = true
				}
			}
			if !found {
				return errors.New("the recorded dashboard UFW rule changed or disappeared")
			}
		}
		p.command(ufwRule(d, record.Port, true), ufwRule(d, record.Port, false))
	}
	fmt.Println("Uninstall retains the dashboard account, state, auth log and any generated TLS pair.")
	return nil
}
