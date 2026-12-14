package config

import (
	"debug/elf"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"golang.org/x/sys/unix"
)

func CanonicalPath(path string) bool {
	return path != "/" && filepath.IsAbs(path) && filepath.Clean(path) == path && !strings.ContainsRune(path, 0)
}

func CheckFile(fd int, kind uint32) (unix.Stat_t, error) {
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return st, err
	}
	if st.Mode&unix.S_IFMT != kind || st.Uid != 0 || st.Mode&0022 != 0 {
		name := "regular file"
		if kind == unix.S_IFDIR {
			name = "directory"
		}
		return st, fmt.Errorf("expected a root-owned, non-group/other-writable %s", name)
	}
	return st, nil
}

// Walk by directory descriptors without following symlinks. Probe the leaf
// with O_PATH before opening it for reading, then verify the readable fd.
func OpenTrusted(path string) (int, error) {
	if !CanonicalPath(path) {
		return -1, fmt.Errorf("noncanonical path %q", path)
	}
	fd, err := unix.Open("/", unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, err
	}
	defer func() { unix.Close(fd) }()
	parts := strings.Split(path[1:], "/")
	for _, part := range parts[:len(parts)-1] {
		if _, err := CheckFile(fd, unix.S_IFDIR); err != nil {
			return -1, err
		}
		next, err := unix.Openat(fd, part, unix.O_PATH|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if err != nil {
			return -1, err
		}
		unix.Close(fd)
		fd = next
	}
	if _, err := CheckFile(fd, unix.S_IFDIR); err != nil {
		return -1, err
	}
	leaf := parts[len(parts)-1]
	probe, err := unix.Openat(fd, leaf, unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, err
	}
	defer unix.Close(probe)
	before, err := CheckFile(probe, unix.S_IFREG)
	if err != nil {
		return -1, err
	}
	result, err := unix.Openat(fd, leaf, unix.O_RDONLY|unix.O_NONBLOCK|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, err
	}
	after, err := CheckFile(result, unix.S_IFREG)
	if err != nil || before.Dev != after.Dev || before.Ino != after.Ino {
		unix.Close(result)
		if err == nil {
			err = fmt.Errorf("file changed while opening")
		}
		return -1, err
	}
	return result, nil
}

func ValidateTarget(path string) error {
	fd, err := OpenTrusted(path)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	st, err := CheckFile(fd, unix.S_IFREG)
	if err != nil {
		return err
	}
	if st.Mode&(unix.S_ISUID|unix.S_ISGID) != 0 {
		return fmt.Errorf("set-ID target")
	}
	if err := unix.Faccessat2(fd, "", unix.X_OK, unix.AT_EMPTY_PATH); err != nil {
		return fmt.Errorf("target is not executable by caller: %w", err)
	}
	if _, err := unix.Fgetxattr(fd, "security.capability", nil); err == nil {
		return fmt.Errorf("target has file capabilities")
	} else if !errors.Is(err, unix.ENODATA) && !errors.Is(err, unix.EOPNOTSUPP) {
		return fmt.Errorf("checking file capabilities: %w", err)
	}
	return validateELF(f)
}

func validateELF(r io.ReaderAt) error {
	f, err := elf.NewFile(r)
	if err != nil {
		return fmt.Errorf("expected a native ELF executable: %w", err)
	}
	defer f.Close()
	machine := map[string]elf.Machine{
		"386": elf.EM_386, "amd64": elf.EM_X86_64, "arm": elf.EM_ARM,
		"arm64": elf.EM_AARCH64, "loong64": elf.EM_LOONGARCH,
		"mips": elf.EM_MIPS, "mipsle": elf.EM_MIPS, "mips64": elf.EM_MIPS, "mips64le": elf.EM_MIPS,
		"ppc64": elf.EM_PPC64, "ppc64le": elf.EM_PPC64,
		"riscv64": elf.EM_RISCV, "s390x": elf.EM_S390,
	}[runtime.GOARCH]
	class := elf.ELFCLASS64
	if ^uint(0)>>32 == 0 {
		class = elf.ELFCLASS32
	}
	if machine == elf.EM_NONE || f.Machine != machine || f.Class != class ||
		f.ByteOrder.Uint16([]byte{1, 0}) != binary.NativeEndian.Uint16([]byte{1, 0}) ||
		(f.Type != elf.ET_EXEC && f.Type != elf.ET_DYN) || f.Entry == 0 {
		return fmt.Errorf("expected a native ELF executable")
	}
	for _, p := range f.Progs {
		if p.Type == elf.PT_LOAD && p.Flags&elf.PF_X != 0 && p.Filesz != 0 {
			// A big-endian ppc64 ELFv1 entry can name a function descriptor.
			if runtime.GOARCH == "ppc64" || (f.Entry >= p.Vaddr && f.Entry-p.Vaddr < p.Filesz) {
				return nil
			}
		}
	}
	return fmt.Errorf("ELF has no executable entry point")
}
