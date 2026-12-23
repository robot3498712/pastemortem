//go:build linux

package main

import (
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

func setCommandGroup(cmd *exec.Cmd) {
	cmd.SysProcAttr = &unix.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		err := unix.Kill(-cmd.Process.Pid, unix.SIGKILL)
		if errors.Is(err, unix.ESRCH) {
			return os.ErrProcessDone
		}
		return err
	}
}

func openDirectory(path string) (*os.File, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, errors.New("expected a clean absolute path")
	}
	flags := unix.O_RDONLY | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC
	fd, err := unix.Open("/", flags, 0)
	if err != nil {
		return nil, err
	}
	for part := range strings.SplitSeq(strings.TrimPrefix(path, "/"), "/") {
		if part == "" {
			continue
		}
		next, err := unix.Openat(fd, part, flags, 0)
		unix.Close(fd)
		if err != nil {
			return nil, err
		}
		fd = next
	}
	return os.NewFile(uintptr(fd), path), nil
}

func openRegular(path string) (*os.File, os.FileInfo, error) {
	parent, err := openDirectory(filepath.Dir(path))
	if err != nil {
		return nil, nil, err
	}
	defer parent.Close()
	handle, err := unix.Openat(int(parent.Fd()), filepath.Base(path), unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, nil, err
	}
	defer unix.Close(handle)
	var meta unix.Stat_t
	if err := unix.Fstat(handle, &meta); err != nil {
		return nil, nil, err
	}
	if meta.Mode&unix.S_IFMT != unix.S_IFREG {
		return nil, nil, errors.New("expected a regular file")
	}
	file, err := os.Open(fmt.Sprintf("/proc/self/fd/%d", handle))
	if err != nil {
		return nil, nil, err
	}
	info, err := file.Stat()
	if err != nil {
		file.Close()
		return nil, nil, err
	}
	return file, info, nil
}

func fileOwner(info os.FileInfo) (uid, gid uint32) {
	stat := info.Sys().(*syscall.Stat_t)
	return stat.Uid, stat.Gid
}

func fileUnchanged(f *os.File, before os.FileInfo) bool {
	after, err := f.Stat()
	if err != nil {
		return false
	}
	return os.SameFile(before, after) && before.Size() == after.Size() &&
		before.ModTime() == after.ModTime() && before.Sys().(*syscall.Stat_t).Ctim == after.Sys().(*syscall.Stat_t).Ctim
}

func fileEntries(path string, limit int) ([]os.FileInfo, error) {
	root, err := openDirectory(path)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	// Resolve entries through the open directory descriptor to keep the listing
	// anchored if a writable parent is renamed while the scan is in progress.
	names, err := root.Readdirnames(limit + 1)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	if len(names) > limit {
		return nil, errors.New("directory entry limit exceeded")
	}
	out := make([]os.FileInfo, 0, len(names))
	anchor := fmt.Sprintf("/proc/self/fd/%d", root.Fd())
	for _, name := range names {
		info, err := os.Lstat(filepath.Join(anchor, name))
		if err != nil {
			return nil, err
		}
		out = append(out, info)
	}
	return out, nil
}

func trustedLink(path string) (string, bool, error) {
	parent, err := openDirectory(filepath.Dir(path))
	if err != nil {
		return "", false, err
	}
	defer parent.Close()
	anchor := fmt.Sprintf("/proc/self/fd/%d/%s", parent.Fd(), filepath.Base(path))
	info, err := os.Lstat(anchor)
	if err != nil {
		return "", false, err
	}
	if info.Mode()&os.ModeSymlink == 0 {
		return "", false, nil
	}
	raw, err := os.Readlink(anchor)
	if err != nil {
		return "", false, err
	}
	parentInfo, err := parent.Stat()
	if err != nil {
		return "", false, err
	}
	uid, _ := fileOwner(info)
	parentUID, _ := fileOwner(parentInfo)
	return raw, uid == 0 && parentUID == 0 && parentInfo.Mode().Perm()&0022 == 0, nil
}

func lockState(state string) (func(), error) {
	dir, err := openDirectory(state)
	if err != nil {
		return nil, err
	}
	defer dir.Close()
	info, err := dir.Stat()
	if err != nil {
		return nil, err
	}
	uid, _ := fileOwner(info)
	if uid != 0 || info.Mode().Perm()&0022 != 0 {
		return nil, errors.New("state directory must be root-owned and non-writable by other users")
	}
	// Lock the directory itself, so no additional state file is necessary.
	fd, err := unix.Dup(int(dir.Fd()))
	if err != nil {
		return nil, err
	}
	unix.CloseOnExec(fd)
	if err := unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		unix.Close(fd)
		return nil, fmt.Errorf("state is in use: %w", err)
	}
	return func() { unix.Close(fd) }, nil
}

func hostSystemStats() (map[string]any, error) {
	var disk unix.Statfs_t
	var name unix.Utsname
	var sys unix.Sysinfo_t
	if err := errors.Join(unix.Statfs("/", &disk), unix.Uname(&name), unix.Sysinfo(&sys)); err != nil {
		return nil, err
	}
	return map[string]any{
		"root_used_pct":  int(math.Round(float64(disk.Blocks-disk.Bfree) * 100 / float64(disk.Blocks))),
		"root_free_gib":  math.Round(float64(disk.Bavail)*float64(disk.Bsize)*100/(1<<30)) / 100,
		"running_kernel": version(strings.TrimRight(string(name.Release[:]), "\x00")),
		"uptime_seconds": int64(sys.Uptime),
	}, nil
}

func peakRSS() float64 {
	var r unix.Rusage
	if unix.Getrusage(unix.RUSAGE_SELF, &r) != nil {
		return 0
	}
	return float64(r.Maxrss) / 1024
}
