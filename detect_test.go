package main

import (
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestConfiguredComponentsWithoutDetection(t *testing.T) {
	c, err := readConfig("examples/full.json")
	if err != nil {
		t.Fatal(err)
	}
	c.AutoComponents = false
	// The configured map is used as is, with no host commands.
	if got, err := effectiveComponents(c); err != nil || !reflect.DeepEqual(got, c.Components) {
		t.Fatalf("components changed: %v", err)
	}
}

func TestDetectedComponents(t *testing.T) {
	configured := map[string]component{
		"PHP-FPM":      {Package: "php8.6-fpm", Unit: "php8.6-fpm"},
		"MySQL server": {Package: "mysql-community-server", Unit: "mysql"},
		"docker":       {Unit: "docker"},
	}
	installed := []string{"nginx", "php8.6-fpm", "php8.4-fpm", "mysql-community-server", "mysql-server",
		"docker-ce", "fail2ban", "python3", "linux-image-cloud-amd64", "ufw", "openssh-server", "squid", "php-fpm"}
	candidates := detectionCandidates(configured, installed)
	labels := map[string]knownComponent{}
	for _, k := range candidates {
		if _, dup := labels[k.label]; dup {
			t.Fatalf("duplicate detected label %q", k.label)
		}
		labels[k.label] = k
	}
	for _, label := range []string{"PHP-FPM 8.6", "MySQL", "Docker", "PHP-FPM ", "Apache"} {
		if _, ok := labels[label]; ok {
			t.Errorf("detected %q despite configuration or absence", label)
		}
	}
	if labels["PHP-FPM 8.4"].unit != "php8.4-fpm" || labels["Linux kernel metapackage"].pkg != "linux-image-cloud-amd64" {
		t.Fatalf("unexpected candidates: %+v", candidates)
	}
	states := map[string]map[string]string{
		"nginx.service":      {"ActiveState": "active", "UnitFileState": "enabled"},
		"fail2ban.service":   {"ActiveState": "inactive", "UnitFileState": "enabled"},
		"php8.4-fpm.service": {"ActiveState": "inactive", "UnitFileState": "disabled"},
		"ufw.service":        {"ActiveState": "active", "UnitFileState": "static"},
		"ssh.service":        {"ActiveState": "active", "UnitFileState": "enabled"},
		"squid.service":      {"ActiveState": "inactive", "UnitFileState": "masked"},
	}
	merged := mergeDetected(configured, candidates, states)
	want := maps.Clone(configured)
	want["nginx"] = component{Package: "nginx", Unit: "nginx"}
	want["Fail2ban"] = component{Package: "fail2ban", Unit: "fail2ban"}
	want["UFW"] = component{Package: "ufw", Unit: "ufw"}
	want["SSH"] = component{Package: "openssh-server", Unit: "ssh"}
	want["Python"] = component{Package: "python3"}
	want["Linux kernel metapackage"] = component{Package: "linux-image-cloud-amd64"}
	if !reflect.DeepEqual(merged, want) {
		t.Fatalf("unexpected merge:\n%+v\nwant\n%+v", merged, want)
	}
	if len(configured) != 3 {
		t.Fatal("merge modified the configured components")
	}
}

func TestAutoComponentsAllowEmptyList(t *testing.T) {
	dir := t.TempDir()
	source := filepath.Join(dir, "host.json")
	if err := os.WriteFile(source, []byte(`{"hostname":"example.test","ssh_alias":"example","auto_components":true}`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := readConfig(source); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(source, []byte(`{"hostname":"example.test","ssh_alias":"example"}`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := readConfig(source); err == nil {
		t.Fatal("accepted a config without components or detection")
	}
}

func TestLocalVersionWithoutUpstream(t *testing.T) {
	dir := t.TempDir()
	marker := filepath.Join(dir, "configure.ac")
	if err := os.WriteFile(marker, []byte("AC_INIT(example, 1.0)\n"), 0644); err != nil {
		t.Fatal(err)
	}
	cfg := configuration{Components: map[string]component{
		"In-house service": {File: marker, Pattern: `AC_INIT\(example, ([^)\s]+)\)`},
		"Plain":            {},
	}}
	rows := readServices(cfg, aptData{}, nil, nil)
	if rows[0].Name != "In-house service" || rows[0].Version == nil || *rows[0].Version != "1.0" || rows[0].Update != "n/a" ||
		*rows[0].Candidate != "n/a" || serviceAttention(rows[0]) {
		t.Fatalf("unexpected local version row: %+v", rows[0])
	}
	if *rows[1].Version != "n/a" {
		t.Fatalf("unexpected plain row: %+v", rows[1])
	}
}
