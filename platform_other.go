//go:build !linux

package main

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
)

var errLinux = errors.New("operation requires Linux")

func setCommandGroup(*exec.Cmd)              {}
func fileOwner(os.FileInfo) (uint32, uint32) { return 0, 0 }
func trustedLink(path string) (string, bool, error) {
	if info, err := os.Lstat(path); err != nil || info.Mode()&os.ModeSymlink == 0 {
		return "", false, err
	}
	target, err := os.Readlink(path)
	return target, false, err
}
func lockState(string) (func(), error)         { return nil, errLinux }
func hostSystemStats() (map[string]any, error) { return nil, errLinux }
func peakRSS() float64                         { return 0 }

func openRegular(path string) (*os.File, os.FileInfo, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, nil, errors.New("expected a regular file")
	}
	file, err := os.Open(path)
	return file, info, err
}

func fileUnchanged(file *os.File, before os.FileInfo) bool {
	info, err := file.Stat()
	return err == nil && os.SameFile(info, before) && info.Size() == before.Size() && info.ModTime() == before.ModTime()
}

func fileEntries(path string, limit int) ([]os.FileInfo, error) {
	dir, err := os.ReadDir(path)
	if err != nil {
		return nil, err
	}
	if len(dir) > limit {
		return nil, errors.New("directory entry limit exceeded")
	}
	files := make([]os.FileInfo, 0, len(dir))
	for _, entry := range dir {
		info, err := os.Lstat(filepath.Join(path, entry.Name()))
		if err != nil {
			return nil, err
		}
		files = append(files, info)
	}
	return files, nil
}
