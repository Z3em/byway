package main

import (
	"errors"
	"fmt"
	"strings"

	"golang.org/x/sys/unix"
)

// Only sudo, not the approval binary or config, permits an alternatives
// chain. Its input is a constant, unrelated to the caller's cwd or PATH.
func resolvePersonalSudo() (string, error) {
	root, err := unix.Open("/", unix.O_PATH|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return "", err
	}
	defer unix.Close(root)
	path, expected, err := walkPersonalSudo(root, personalSudo, 0)
	if err != nil {
		return "", err
	}
	// Reopen the resolved name under the ordinary no-symlink trust policy.
	// Invocation uses this absolute path, not the original alternatives link.
	f, err := personalTrustedOpen(path, unix.O_PATH, unix.S_IFREG)
	if err != nil {
		return "", err
	}
	defer f.Close()
	var current unix.Stat_t
	if err := unix.Fstat(int(f.Fd()), &current); err != nil {
		return "", err
	}
	if current.Dev != expected.Dev || current.Ino != expected.Ino {
		return "", errors.New("resolved sudo executable changed during verification")
	}
	if err := checkPersonalSudoComponent(current, 0, true); err != nil {
		return "", err
	}
	return path, nil
}

func checkPersonalSudoComponent(st unix.Stat_t, owner uint32, last bool) error {
	if st.Uid != owner {
		return errors.New("sudo path component is not admin-owned")
	}
	if st.Mode&unix.S_IFMT == unix.S_IFLNK {
		// Unix symlink permission bits are not access controls. Reading the
		// pinned link requires its admin-owned, non-writable parent below.
		return nil
	}
	if st.Mode&0022 != 0 {
		return errors.New("sudo path component is group- or other-writable")
	}
	if last {
		if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Mode&0111 == 0 {
			return errors.New("sudo target is not an executable regular file")
		}
	} else if st.Mode&unix.S_IFMT != unix.S_IFDIR {
		return errors.New("sudo path parent is not a directory")
	}
	return nil
}

// Walk each component with no-follow, checking ownership on the exact
// object opened. Relative links can backtrack only through already checked
// directory descriptors. The owner argument is a test seam; production
// always walks from the real / and requires UID 0.
func walkPersonalSudo(root int, path string, owner uint32) (string, unix.Stat_t, error) {
	const maxLinks, maxSteps, maxPath = 16, 256, 4096
	var empty, rootStat unix.Stat_t
	if err := unix.Fstat(root, &rootStat); err != nil {
		return "", empty, err
	}
	if err := checkPersonalSudoComponent(rootStat, owner, false); err != nil {
		return "", empty, err
	}
	start, ok := strings.CutPrefix(path, "/")
	if !ok || len(path) >= maxPath {
		return "", empty, errors.New("invalid sudo lookup path")
	}
	dirs := []int{root}
	var names []string
	pop := func() {
		_ = unix.Close(dirs[len(dirs)-1])
		dirs = dirs[:len(dirs)-1]
		names = names[:len(names)-1]
	}
	defer func() {
		for len(dirs) > 1 {
			pop()
		}
	}()
	pending := strings.Split(start, "/")
	for steps, links := 0, 0; len(pending) > 0 && steps < maxSteps; steps++ {
		part := pending[0]
		pending = pending[1:]
		if part == "" || part == "." {
			return "", empty, errors.New("ambiguous sudo path component")
		}
		if part == ".." {
			if len(dirs) == 1 || len(pending) == 0 {
				return "", empty, errors.New("sudo path backtracks outside lookup or lacks a target")
			}
			pop()
			continue
		}
		fd, err := unix.Openat(dirs[len(dirs)-1], part, unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if err != nil {
			return "", empty, fmt.Errorf("opening sudo component %q: %w", part, err)
		}
		var st unix.Stat_t
		err = unix.Fstat(fd, &st)
		if err == nil {
			err = checkPersonalSudoComponent(st, owner, len(pending) == 0)
		}
		if err != nil {
			_ = unix.Close(fd)
			return "", empty, fmt.Errorf("verifying sudo component %q: %w", part, err)
		}
		if st.Mode&unix.S_IFMT == unix.S_IFLNK {
			links++
			if links > maxLinks {
				_ = unix.Close(fd)
				return "", empty, errors.New("sudo symlink chain exceeds limit or loops")
			}
			var fs unix.Statfs_t
			var target [maxPath]byte
			err := unix.Fstatfs(fd, &fs)
			if err == nil && fs.Type == unix.PROC_SUPER_MAGIC {
				err = errors.New("procfs links are not allowed in sudo lookup")
			}
			var n int
			if err == nil {
				n, err = unix.Readlinkat(fd, "", target[:])
			}
			_ = unix.Close(fd)
			if err != nil || n <= 0 || n >= len(target) {
				return "", empty, fmt.Errorf("invalid sudo link %q: %v", part, err)
			}
			text := string(target[:n])
			if rel, absolute := strings.CutPrefix(text, "/"); absolute {
				for len(dirs) > 1 {
					pop()
				}
				text = rel
			}
			pending = append(strings.Split(text, "/"), pending...)
		} else if len(pending) == 0 {
			_ = unix.Close(fd)
			resolved := "/" + strings.Join(append(names, part), "/")
			if len(resolved) >= maxPath {
				return "", empty, errors.New("resolved sudo path exceeds limit")
			}
			return resolved, st, nil
		} else {
			dirs = append(dirs, fd)
			names = append(names, part)
		}
	}
	return "", empty, errors.New("sudo path component limit exceeded")
}
