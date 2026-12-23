package main

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestWebConfigGoldens(t *testing.T) {
	for _, tc := range []struct {
		server, name string
		cidrs        []string
		only         bool
	}{
		{"nginx", "nginx-direct", nil, false},
		{"nginx", "nginx-proxy", []string{"192.0.2.0/24", "2001:db8::/32"}, false},
		{"nginx", "nginx-proxy-only", []string{"192.0.2.0/24", "2001:db8::/32"}, true},
		{"apache", "apache-direct", nil, false},
		{"apache", "apache-proxy", []string{"192.0.2.0/24", "2001:db8::/32"}, false},
		{"apache", "apache-proxy-only", []string{"192.0.2.0/24", "2001:db8::/32"}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := renderWeb(tc.server, webRender{
				Host: "example.test", Authority: "example.test:8443", Port: 8443, Route: "/tools/status/",
				Name: "pastemortem-status", Socket: "/run/status/http.sock", Assets: "/opt/status/web",
				AuthLog: "/var/log/status-auth.log", TLSCert: "/etc/ssl/status.crt", TLSKey: "/etc/ssl/status.key",
				ClientHeader: "X-Client-IP", CIDRs: tc.cidrs, NginxRealIP: tc.server == "nginx", ProxyOnly: tc.only,
			})
			if err != nil {
				t.Fatal(err)
			}
			golden := filepath.Join("testdata", tc.name+".golden")
			if os.Getenv("UPDATE_GOLDENS") == "1" {
				if err := os.WriteFile(golden, []byte(got), 0644); err != nil {
					t.Fatal(err)
				}
			}
			want, err := os.ReadFile(golden)
			if err != nil {
				t.Fatal(err)
			}
			if got != string(want) {
				t.Fatalf("generated config differs from %s:\n%s", golden, got)
			}
		})
	}
}

func TestProxyCIDRs(t *testing.T) {
	cfg, err := readConfig("examples/cloudflare.json")
	if err != nil {
		t.Fatal(err)
	}
	ranges, err := cfg.Deployment.Proxy.trustedCIDRs("examples/cloudflare.json")
	if err != nil || len(ranges) != 22 {
		t.Fatalf("proxy list has %d ranges: %v", len(ranges), err)
	}
	for _, cfg := range []proxyConfig{
		{Header: "X-IP"},
		{CIDRs: []string{"192.0.2.0/24"}},
		{Header: "X-IP", CIDRs: []string{"0.0.0.0/0"}},
		{Header: "X-IP", CIDRs: []string{"::/0"}},
		{Header: "X-IP\n", CIDRs: []string{"192.0.2.0/24"}},
		{Only: true},
		{Header: "X-IP", Only: true},
	} {
		if _, err := cfg.trustedCIDRs("host.json"); err == nil {
			t.Fatalf("accepted unsafe proxy settings %+v", cfg)
		}
	}
	if _, err := renderWeb("nginx", webRender{Name: "x", ProxyOnly: true}); err == nil {
		t.Fatal("rendered proxy-only edge without trusted CIDRs")
	}
}

func TestStagedDeploymentLifecycle(t *testing.T) {
	cfg, err := readConfig("examples/cloudflare.json")
	if err != nil {
		t.Fatal(err)
	}
	d := cfg.Deployment
	d.defaults()
	root := t.TempDir()
	plan := installPlan{root: root, dry: true}
	if err := plan.fresh(cfg, d, "examples/cloudflare.json", []byte("first binary")); err != nil {
		t.Fatal(err)
	}
	var preview bytes.Buffer
	if err := plan.run(&preview); err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{"+++ /etc/nginx/conf.d/pastemortem.conf", "real_ip_header CF-Connecting-IP", "geo $realip_remote_addr $pastemortem_peer {", "if ($pastemortem_peer = 0) { return 444; }", "'nginx' '-t'", "'systemctl' 'reload' 'nginx'", "'ufw' 'allow' '8443/tcp'"} {
		if !strings.Contains(preview.String(), expected) {
			t.Errorf("missing from preview: %s", expected)
		}
	}
	if strings.Contains(preview.String(), "fail2ban-client") {
		t.Fatal("proxy plan attempted to use fail2ban")
	}
	if entries, err := os.ReadDir(root); err != nil || len(entries) != 0 {
		t.Fatalf("dry run wrote staging files: %v %v", entries, err)
	}
	plan.dry = false
	if err := plan.run(io.Discard); err != nil {
		t.Fatal(err)
	}
	recordFile, err := os.ReadFile(plan.at(d.recordPath()))
	if err != nil {
		t.Fatal(err)
	}
	var record installedDashboard
	if err := json.Unmarshal(recordFile, &record); err != nil {
		t.Fatal(err)
	}
	shortcut := "/usr/local/sbin/pastemortem-inventory"
	assertStage(t, plan.at(shortcut), "#!/bin/sh\n# Managed by pastemortem install. Review the dashboard inventory as root.\n"+
		"exec '/opt/pastemortem/pastemortem' 'inventory' '-config' '/etc/pastemortem.json' '-state' '/var/lib/pastemortem' \"$@\"\n")
	if info, err := os.Stat(plan.at(shortcut)); err != nil || info.Mode().Perm()&0111 == 0 && runtime.GOOS != "windows" {
		t.Fatalf("inventory shortcut is not executable: %v", err)
	}
	if !slices.Contains(record.Files, shortcut) {
		t.Fatal("install record omits the inventory shortcut")
	}
	installed, err := readConfig(plan.at(d.Config))
	if err != nil || !installed.AutoComponents {
		t.Fatalf("installed config lacks automatic components: %v", err)
	}
	for _, leaf := range []string{"password", "inventory/inventory.sqlite"} {
		if _, err := os.Stat(plan.at(d.State + "/" + leaf)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("installer touched %s: %v", leaf, err)
		}
		writeStage(t, plan.at(d.State+"/"+leaf), "retained state")
	}
	writeStage(t, plan.at("/etc/nginx/conf.d/other.conf"), "unrelated site")
	for _, action := range []string{"upgrade", "rollback"} {
		update := installPlan{root: root}
		if err := update.replaceRelease(action, cfg, record.Settings, []byte("second binary"), true); err != nil {
			t.Fatal(err)
		}
		if err := update.run(io.Discard); err != nil {
			t.Fatal(err)
		}
		want := "second binary"
		if action == "rollback" {
			want = "first binary"
		}
		assertStage(t, plan.at(d.Binary), want)
	}
	remove := installPlan{root: root}
	if err := remove.uninstall(record); err != nil {
		t.Fatal(err)
	}
	if err := remove.run(io.Discard); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(plan.at(d.Binary)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("binary remains after uninstall: %v", err)
	}
	if _, err := os.Lstat(plan.at(shortcut)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("inventory shortcut remains after uninstall: %v", err)
	}
	assertStage(t, plan.at(d.State+"/password"), "retained state")
	assertStage(t, plan.at(d.State+"/inventory/inventory.sqlite"), "retained state")
	assertStage(t, plan.at("/etc/nginx/conf.d/other.conf"), "unrelated site")
}

func TestUpgradeAddsInventoryShortcut(t *testing.T) {
	cfg, err := readConfig("examples/cloudflare.json")
	if err != nil {
		t.Fatal(err)
	}
	d := cfg.Deployment
	d.defaults()
	root := t.TempDir()
	plan := installPlan{root: root}
	if err := plan.fresh(cfg, d, "examples/cloudflare.json", []byte("first binary")); err != nil {
		t.Fatal(err)
	}
	if err := plan.run(io.Discard); err != nil {
		t.Fatal(err)
	}
	// Recreate an install from before the shortcut existed.
	shortcut := d.inventoryShortcut()
	recordFile, err := readInstallFile(plan.at(d.recordPath()))
	if err != nil {
		t.Fatal(err)
	}
	var record installedDashboard
	if err := json.Unmarshal(recordFile.data, &record); err != nil {
		t.Fatal(err)
	}
	record.Files = slices.DeleteFunc(record.Files, func(name string) bool { return name == shortcut })
	older, _ := json.MarshalIndent(record, "", "  ")
	writeStage(t, plan.at(d.recordPath()), string(older)+"\n")
	if err := os.Remove(plan.at(shortcut)); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := deploymentCommand("upgrade", []string{"-root", root, "-config", d.Config}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := os.Stat(plan.at(shortcut)); err != nil {
		t.Fatal(err)
	}
	upgraded, err := os.ReadFile(plan.at(d.recordPath()))
	if err != nil {
		t.Fatal(err)
	}
	var after installedDashboard
	if err := json.Unmarshal(upgraded, &after); err != nil || slices.Index(after.Files, shortcut) != len(after.Files)-1 ||
		len(after.Files) != len(record.Files)+1 {
		t.Fatalf("upgrade did not record the shortcut once: %v %v", after.Files, err)
	}
	// A pre-existing entry the installer does not manage stays untouched.
	if err := os.Remove(plan.at(shortcut)); err != nil {
		t.Fatal(err)
	}
	writeStage(t, plan.at(shortcut), "local tool")
	writeStage(t, plan.at(d.recordPath()), string(older)+"\n")
	if err := deploymentCommand("upgrade", []string{"-root", root, "-config", d.Config}); err != nil {
		t.Fatal(err)
	}
	assertStage(t, plan.at(shortcut), "local tool")
	assertStage(t, plan.at(d.recordPath()), string(older)+"\n")
}

func TestLegacyReleaseReplacesBinaryAndAssets(t *testing.T) {
	root := t.TempDir()
	cfg := configuration{Hostname: "example.test", Path: "/status", Port: 8443}
	d := deploymentConfig{Config: originalLayout.config}
	d.defaults()
	if err := os.MkdirAll(filepath.Join(root, "opt", "dashboard"), 0755); err != nil {
		t.Fatal(err)
	}
	for name, value := range map[string]string{"dashboard": "old binary", "dashboard.css": "old css", "dashboard.js": "old js"} {
		writeStage(t, filepath.Join(root, "opt", "dashboard", name), value)
	}
	upgrade := installPlan{root: root}
	if err := upgrade.replaceRelease("upgrade", cfg, d, []byte("new binary"), false); err != nil {
		t.Fatal(err)
	}
	if err := upgrade.run(io.Discard); err != nil {
		t.Fatal(err)
	}
	assertStage(t, upgrade.at("/opt/dashboard/dashboard.css"), string(stylesheet))
	assertStage(t, upgrade.at("/opt/dashboard/dashboard.css.previous"), "old css")
	rollback := installPlan{root: root}
	if err := rollback.replaceRelease("rollback", cfg, d, nil, false); err != nil {
		t.Fatal(err)
	}
	if err := rollback.run(io.Discard); err != nil {
		t.Fatal(err)
	}
	assertStage(t, rollback.at("/opt/dashboard/dashboard"), "old binary")
	assertStage(t, rollback.at("/opt/dashboard/dashboard.js"), "old js")
}

func TestStageApacheSelfSigned(t *testing.T) {
	root := t.TempDir()
	plan := installPlan{root: root}
	source := filepath.Join(t.TempDir(), "host.json")
	writeStage(t, source, `{"hostname":"example.test","ssh_alias":"example","port":8443,"components":{"Apache":{"package":"apache2"}}}`)
	cfg, err := readConfig(source)
	if err != nil {
		t.Fatal(err)
	}
	d := deploymentConfig{WebServer: "apache", SelfSigned: true, User: "status", UnitPrefix: "status"}
	d.defaults()
	if err := plan.fresh(cfg, d, source, []byte("test binary")); err != nil {
		t.Fatal(err)
	}
	if err := plan.run(io.Discard); err != nil {
		t.Fatal(err)
	}
	if _, err := tls.LoadX509KeyPair(plan.at(d.State+"/tls.crt"), plan.at(d.State+"/tls.key")); err != nil {
		t.Fatal(err)
	}
	web, err := os.ReadFile(plan.at("/etc/systemd/system/status-web.service"))
	if err != nil || !bytes.Contains(web, []byte(" -apache-edge\n")) || !bytes.Contains(web, []byte("StandardOutput=append:"+d.AuthLog)) ||
		!bytes.Contains(web, []byte("Requires=status.socket")) || !bytes.Contains(web, []byte("User=status\n")) {
		t.Fatalf("incorrect Apache service wiring: %v\n%s", err, web)
	}
	if _, err := os.Stat(plan.at("/etc/fail2ban/jail.d/pastemortem-status.local")); err != nil {
		t.Fatal(err)
	}
}

func TestInstallRestoresFilesAndSkipsReloadAfterConfigtestFailure(t *testing.T) {
	plan := installPlan{root: t.TempDir()}
	if err := plan.dir("/etc/dashboard", 0755, ""); err != nil {
		t.Fatal(err)
	}
	testErr := errors.New("configtest failed")
	plan.file("/etc/dashboard/site", diskFile{}, diskFile{data: []byte("new site"), mode: 0644}, false)
	plan.steps = append(plan.steps, installStep{apply: func() error { return testErr }})
	plan.steps = append(plan.steps, installStep{apply: func() error { t.Error("reloaded after failing configtest"); return nil }})
	if err := plan.run(io.Discard); !errors.Is(err, testErr) {
		t.Fatalf("expected configtest failure: %v", err)
	}
	if _, err := os.Stat(plan.at("/etc/dashboard")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("failed transaction did not roll back: %v", err)
	}
}

func TestApacheShieldLimitsPerNormalizedAddress(t *testing.T) {
	shield := apacheShield{clients: make(map[netip.Addr]clientBucket)}
	client, other := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2")
	now := time.Now()
	for i := 0; i < 9; i++ {
		if !shield.begin(client, now) {
			t.Fatal("rejected permitted initial burst")
		}
		shield.end(client)
	}
	if shield.begin(client, now) || !shield.begin(other, now) {
		t.Fatal("request limit did not isolate client addresses")
	}
	if !shield.begin(client, now.Add(500*time.Millisecond)) {
		t.Fatal("request-rate bucket did not refill")
	}
}

func writeStage(t *testing.T, path, value string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(value), 0600); err != nil {
		t.Fatal(err)
	}
}

func assertStage(t *testing.T, path, value string) {
	t.Helper()
	got, err := os.ReadFile(path)
	if err != nil || string(got) != value {
		t.Fatalf("unexpected contents at %s: %v", path, err)
	}
}
