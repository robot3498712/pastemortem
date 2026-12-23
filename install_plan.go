package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

type installStep struct {
	description string
	apply, undo func() error
}

type installPlan struct {
	root  string
	dry   bool
	steps []installStep
}

func (p *installPlan) at(name string) string {
	if p.root == "" {
		return name
	}
	return filepath.Join(p.root, filepath.FromSlash(strings.TrimPrefix(name, "/")))
}

func quoteCommand(args []string) string {
	quoted := make([]string, len(args))
	for i, arg := range args {
		quoted[i] = "'" + strings.ReplaceAll(arg, "'", "'\\''") + "'"
	}
	return strings.Join(quoted, " ")
}

func output(args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 110*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, args[0], args[1:]...)
	cmd.Env = append(os.Environ(), "LC_ALL=C")
	result, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("%s: %w", quoteCommand(args), err)
	}
	return result, nil
}

func execute(args []string) error {
	_, err := output(args...)
	return err
}

func (p *installPlan) command(args, undo []string) {
	step := installStep{description: quoteCommand(args)}
	if p.root == "" {
		step.apply = func() error { return execute(args) }
		if len(undo) > 0 {
			step.undo = func() error { return execute(undo) }
		}
	}
	p.steps = append(p.steps, step)
}

func (p *installPlan) afterAttempt(attempted *bool, commands ...[]string) {
	p.steps = append(p.steps, installStep{undo: func() error {
		if p.root != "" || !*attempted {
			return nil
		}
		for _, command := range commands {
			if err := execute(command); err != nil {
				return err
			}
		}
		return nil
	}})
}

func (p *installPlan) mark(attempted *bool) {
	p.steps = append(p.steps, installStep{apply: func() error {
		*attempted = true
		return nil
	}})
}

func (p *installPlan) run(w io.Writer) error {
	if p.dry {
		for _, step := range p.steps {
			if step.description != "" {
				fmt.Fprintln(w, step.description)
			}
		}
		return nil
	}
	var attempted []installStep
	for _, step := range p.steps {
		attempted = append(attempted, step)
		if step.apply == nil {
			continue
		}
		if err := step.apply(); err != nil {
			result := fmt.Errorf("installation transaction failed: %w", err)
			for i := len(attempted) - 1; i >= 0; i-- {
				if attempted[i].undo != nil {
					if restore := attempted[i].undo(); restore != nil {
						result = errors.Join(result, fmt.Errorf("rollback failed: %w", restore))
					}
				}
			}
			return result
		}
	}
	return nil
}

type diskFile struct {
	data  []byte
	mode  os.FileMode
	group uint32
}

func readInstallFile(name string) (diskFile, error) {
	info, err := os.Lstat(name)
	if errors.Is(err, os.ErrNotExist) {
		return diskFile{}, nil
	}
	if err != nil {
		return diskFile{}, err
	}
	if !info.Mode().IsRegular() {
		return diskFile{}, fmt.Errorf("expected a regular file at %s", name)
	}
	if runtime.GOOS == "linux" {
		uid, _ := fileOwner(info)
		if uid != 0 && os.Geteuid() == 0 || info.Mode().Perm()&0022 != 0 {
			return diskFile{}, fmt.Errorf("unsafe owner or permissions at %s", name)
		}
	}
	if info.Size() > 128<<20 {
		return diskFile{}, fmt.Errorf("file too large at %s", name)
	}
	data, err := os.ReadFile(name)
	_, group := fileOwner(info)
	return diskFile{data: data, mode: info.Mode().Perm(), group: group}, err
}

func putInstallFile(name string, f diskFile) error {
	if f.data == nil {
		err := os.Remove(name)
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	return atomicWrite(name, f.mode, func(w io.Writer) error {
		if runtime.GOOS == "linux" && os.Geteuid() == 0 {
			if err := w.(*os.File).Chown(0, int(f.group)); err != nil {
				return err
			}
		}
		_, err := w.Write(f.data)
		return err
	})
}

func (p *installPlan) file(name string, prior, next diskFile, sensitive bool) {
	if bytes.Equal(prior.data, next.data) && prior.mode == next.mode {
		return
	}
	var description string
	switch {
	case next.mode&0111 != 0 || prior.mode&0111 != 0 || strings.HasSuffix(name, ".previous"):
		description = fmt.Sprintf("change %s (%d -> %d bytes)", name, len(prior.data), len(next.data))
	case sensitive:
		description = fmt.Sprintf("change %s (contents withheld)", name)
	default:
		var diff strings.Builder
		fmt.Fprintf(&diff, "--- %s\n+++ %s\n@@ -1,%d +1,%d @@\n", name, name, lineCount(prior.data), lineCount(next.data))
		for _, version := range []struct {
			prefix string
			data   []byte
		}{{"-", prior.data}, {"+", next.data}} {
			for _, line := range strings.Split(strings.TrimSuffix(string(version.data), "\n"), "\n") {
				if len(version.data) != 0 {
					fmt.Fprintln(&diff, version.prefix+line)
				}
			}
		}
		description = strings.TrimSuffix(diff.String(), "\n")
	}
	target := p.at(name)
	applied := false
	p.steps = append(p.steps, installStep{description, func() error {
		current, err := readInstallFile(target)
		if err != nil {
			return err
		}
		if current.mode != prior.mode || current.group != prior.group || !bytes.Equal(current.data, prior.data) {
			return fmt.Errorf("%s changed after planning", name)
		}
		if err := putInstallFile(target, next); err != nil {
			return err
		}
		applied = true
		return nil
	}, func() error {
		if applied {
			return putInstallFile(target, prior)
		}
		return nil
	}})
}

func lineCount(data []byte) int {
	if len(data) == 0 {
		return 0
	}
	return strings.Count(strings.TrimSuffix(string(data), "\n"), "\n") + 1
}

func readCIDRFile(f io.Reader) ([]string, error) {
	scanner := bufio.NewScanner(io.LimitReader(f, 128<<10))
	var lines []string
	for scanner.Scan() {
		line, _, _ := strings.Cut(scanner.Text(), "#")
		if line = strings.TrimSpace(line); line != "" {
			lines = append(lines, line)
		}
	}
	return lines, scanner.Err()
}

func (p *installPlan) dir(name string, mode os.FileMode, group string) error {
	if name == "/" {
		return nil
	}
	folder := p.at(name)
	info, err := os.Lstat(folder)
	if err == nil {
		if !info.IsDir() {
			return fmt.Errorf("%s is not a real directory", name)
		}
		if p.root == "" && (!p.dry || os.Geteuid() == 0) {
			uid, _ := fileOwner(info)
			unsafe := info.Mode().Perm() & 0022
			if name == "/var/log" {
				// Ubuntu lets the syslog group write here.
				unsafe &= 0002
			}
			if uid != 0 || (unsafe != 0 && mode&os.ModeSticky == 0) {
				return fmt.Errorf("unsafe directory %s", name)
			}
		}
		// Still check the parent chain before using an existing destination.
		return p.dir(filepath.ToSlash(filepath.Dir(name)), 0755, "")
	}
	if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	for _, step := range p.steps {
		if step.description == "mkdir "+name {
			return nil
		}
	}
	if err := p.dir(filepath.ToSlash(filepath.Dir(name)), 0755, ""); err != nil {
		return err
	}
	created := false
	p.steps = append(p.steps, installStep{"mkdir " + name, func() error {
		if err := os.Mkdir(folder, mode.Perm()); err != nil {
			return err
		}
		created = true
		if group != "" && p.root == "" {
			if err := execute([]string{"chgrp", group, folder}); err != nil {
				return err
			}
		}
		return os.Chmod(folder, mode)
	}, func() error {
		if created {
			return os.Remove(folder)
		}
		return nil
	}})
	if group != "" {
		p.steps = append(p.steps, installStep{description: fmt.Sprintf("set group %s on %s and mode %s", group, name, mode)})
	}
	return nil
}

func (p *installPlan) probe(c configuration, d deploymentConfig, throughTLS bool) {
	name := "HTTP health check over " + d.Runtime + "/http.sock"
	if throughTLS {
		name = "HTTPS health check on loopback for https://" + c.authority() + c.Path + "/ and assets"
	}
	step := installStep{description: name}
	if p.root == "" {
		step.apply = func() error {
			deadline := time.Now().Add(8 * time.Second)
			for {
				if err := checkDeploymentHTTP(c, d, throughTLS); err == nil {
					return nil
				} else if time.Now().After(deadline) {
					return err
				}
				time.Sleep(250 * time.Millisecond)
			}
		}
	}
	p.steps = append(p.steps, step)
}

func checkDeploymentHTTP(c configuration, d deploymentConfig, throughTLS bool) error {
	dial := &net.Dialer{Timeout: 2 * time.Second}
	transport := &http.Transport{
		// The check talks directly to loopback and also supports self-signed origins.
		TLSClientConfig: &tls.Config{ServerName: c.Hostname, InsecureSkipVerify: true},
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			if throughTLS {
				return dial.DialContext(ctx, "tcp", fmt.Sprintf("127.0.0.1:%d", c.Port))
			}
			return dial.DialContext(ctx, "unix", d.Runtime+"/http.sock")
		},
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{Timeout: 3 * time.Second, Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	endpoint := "http://"
	if throughTLS {
		endpoint = "https://"
	}
	endpoint += c.authority() + c.Path + "/"
	paths := []string{""}
	if throughTLS {
		paths = append(paths, "dashboard.css", "dashboard.js")
	}
	for _, asset := range paths {
		req, err := http.NewRequest(http.MethodHead, endpoint+asset, nil)
		if err != nil {
			return err
		}
		if d.WebServer == "apache" && !throughTLS {
			req.Header.Set("X-Dashboard-Client", "127.0.0.1")
		}
		response, err := client.Do(req)
		if err != nil {
			return err
		}
		response.Body.Close()
		if response.StatusCode != 200 && (asset != "" || response.StatusCode != 503) {
			return fmt.Errorf("dashboard health check returned HTTP %d", response.StatusCode)
		}
	}
	return nil
}
