package main

import (
	"fmt"
	"os"

	"golang.org/x/sys/unix"
)

const cgroupRoot = "/sys/fs/cgroup"

// Use the original M1 lock inode so a lock-aware older M1 also conflicts.
// This only fences participants sharing this cgroup root inode; it cannot
// fence old legacy binaries or other uncooperative policy writers.
func lockDaemonCgroupRoot() (func() error, error) {
	fd, err := unix.Open(cgroupRoot, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("opening daemon cgroup root: %w", err)
	}
	root := os.NewFile(uintptr(fd), cgroupRoot)
	var fs unix.Statfs_t
	if err := unix.Fstatfs(fd, &fs); err != nil {
		root.Close()
		return nil, fmt.Errorf("inspecting daemon cgroup root: %w", err)
	}
	if fs.Type != unix.CGROUP2_SUPER_MAGIC {
		root.Close()
		return nil, fmt.Errorf("byway requires cgroup v2 at %s", cgroupRoot)
	}
	return flockDaemonRoot(root)
}

// Takes ownership of root. Close releases this open description's lock.
func flockDaemonRoot(root *os.File) (func() error, error) {
	if err := unix.Flock(int(root.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		root.Close()
		return nil, fmt.Errorf("acquiring byway startup interlock: %w", err)
	}
	return root.Close, nil
}
