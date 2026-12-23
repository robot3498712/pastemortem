package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"time"
)

const refreshInterval = time.Minute

func accessArgs(verb string) ([]string, bool) {
	switch verb {
	case "off":
		return []string{"off"}, true
	case "1h", "4h", "12h", "24h":
		return []string{"on", verb}, true
	default:
		return nil, false
	}
}

func enqueue(runtime, verb string) error {
	spool := filepath.Join(runtime, "spool")
	f, err := os.CreateTemp(spool, ".request-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err := io.WriteString(f, verb+"\n"); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Link(f.Name(), filepath.Join(spool, "request"))
}

func collectionCommand(c configuration, wait bool) []string {
	command := []string{"systemctl", "start"}
	if !wait {
		command = append(command, "--no-block")
	}
	return append(command, c.deployment().collectUnit())
}

func startCollection(c configuration, wait bool) error {
	_, err := runCommand(5*time.Second, nil, collectionCommand(c, wait)...)
	return err
}

// requestOwner is the web service's account, the only one whose requests count.
func requestOwner(c configuration) string { return c.deployment().User }

func action(c configuration, runtime string) error {
	if os.Geteuid() != 0 {
		return errors.New("action worker requires root")
	}
	account, err := user.Lookup(requestOwner(c))
	if err != nil {
		return err
	}
	uid, err := strconv.ParseUint(account.Uid, 10, 32)
	if err != nil {
		return err
	}
	// Move the request atomically into a root-owned directory before opening it.
	// Rename replaces only the fixed leaf and never follows a spool symlink.
	claimDir, err := os.MkdirTemp(runtime, ".claim-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(claimDir)
	claim := filepath.Join(claimDir, "request")
	if err := os.Rename(filepath.Join(runtime, "spool", "request"), claim); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	f, info, err := openRegular(claim)
	if err != nil {
		return nil
	}
	defer f.Close()
	owner, _ := fileOwner(info)
	age := time.Since(info.ModTime())
	if owner != uint32(uid) || age < 0 || age > time.Minute || info.Size() > 8 {
		return nil
	}
	raw, err := io.ReadAll(io.LimitReader(f, 9))
	if err != nil || !fileUnchanged(f, info) {
		return nil
	}
	if string(raw) == "refresh\n" {
		timestamp := filepath.Join(runtime, "refresh-requested")
		if info, err := os.Stat(timestamp); err == nil && time.Since(info.ModTime()) < refreshInterval {
			return nil
		}
		if err := atomicWrite(timestamp, 0644, func(w io.Writer) error {
			_, err := fmt.Fprintln(w, time.Now().Unix())
			return err
		}); err != nil {
			return err
		}
		return startCollection(c, false)
	}
	if len(raw) < 2 || raw[len(raw)-1] != '\n' {
		return nil
	}
	args, ok := accessArgs(string(raw[:len(raw)-1]))
	if !ok || c.ClaudeAccess == "" {
		return nil
	}
	if _, err := runCommand(20*time.Second, nil, append([]string{c.ClaudeAccess}, args...)...); err != nil {
		return err
	}
	return startCollection(c, false)
}
