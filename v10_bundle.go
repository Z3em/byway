package main

import (
	"bytes"
	"crypto/sha256"
	"debug/elf"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"strings"

	"golang.org/x/sys/unix"
)

const v10GrantPath = "/mnt/launch-preflight.toml"
const v10Grant = "[protected]\nuid = 1000\ngid = 1000\npreset = \"direct\"\n"

// Injected only by the offline image builder. Empty pins refuse.
var v10StubSHA, v10WorkflowSHA string

type v10Bundle struct {
	root, grant, daemon, stub, workflow, client *os.File
}

func (b v10Bundle) close() error {
	var err error
	for _, f := range []*os.File{b.client, b.workflow, b.stub, b.daemon, b.grant, b.root} {
		if f != nil {
			err = errors.Join(err, f.Close())
		}
	}
	return err
}

func v10Object(fd int, mode uint32) error {
	var st unix.Stat_t
	var fs unix.Statfs_t
	if unix.Fstat(fd, &st) != nil || st.Mode != mode || st.Uid != 0 || st.Gid != 0 ||
		unix.Fstatfs(fd, &fs) != nil || fs.Type != unix.ISOFS_SUPER_MAGIC || fs.Flags&unix.ST_RDONLY == 0 {
		return fmt.Errorf("object is not protected on read-only ISO media")
	}
	return nil
}

func (b v10Bundle) open(name string, mode uint32) (*os.File, error) {
	fd, err := unix.Openat2(int(b.root.Fd()), name, &unix.OpenHow{
		Flags:   unix.O_RDONLY | unix.O_CLOEXEC | unix.O_NONBLOCK,
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_XDEV | unix.RESOLVE_NO_SYMLINKS,
	})
	if err != nil {
		return nil, err
	}
	if err := v10Object(fd, mode); err != nil {
		unix.Close(fd)
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	return os.NewFile(uintptr(fd), name), nil
}

func v10Static(f *os.File, pin string) error {
	want, err := hex.DecodeString(pin)
	if err != nil || len(want) != sha256.Size {
		return fmt.Errorf("missing build-time image pin")
	}
	st, err := f.Stat()
	if err != nil || st.Size() <= 0 || st.Size() > 2<<20 {
		return fmt.Errorf("unexpected pinned image size")
	}
	hash := sha256.New()
	if _, err := io.Copy(hash, io.NewSectionReader(f, 0, st.Size())); err != nil || !bytes.Equal(hash.Sum(nil), want) {
		return fmt.Errorf("image digest mismatch: %s", f.Name())
	}
	e, err := elf.NewFile(f)
	if err != nil || e.Machine != elf.EM_X86_64 || e.Type != elf.ET_EXEC || e.Class != elf.ELFCLASS64 || e.Data != elf.ELFDATA2LSB {
		return fmt.Errorf("not a static amd64 executable: %s", f.Name())
	}
	entry := false
	for _, p := range e.Progs {
		if p.Type == elf.PT_INTERP || p.Type == elf.PT_DYNAMIC || p.Type == elf.PT_GNU_STACK && p.Flags&elf.PF_X != 0 {
			return fmt.Errorf("unexpected executable segment: %s", f.Name())
		}
		entry = entry || p.Type == elf.PT_LOAD && p.Flags&elf.PF_X != 0 && e.Entry >= p.Vaddr && e.Entry-p.Vaddr < p.Filesz
	}
	if !entry {
		return fmt.Errorf("missing native entry: %s", f.Name())
	}
	return nil
}

func openV10Bundle() (_ *v10Bundle, err error) {
	return openFixedBundle("launch-preflight.toml", v10Grant, "v10-stub", v10StubSHA, "v10-workflow", v10WorkflowSHA, "", "")
}

func openFixedBundle(grant, content, stub, stubPin, workflow, workflowPin, client, clientPin string) (_ *v10Bundle, err error) {
	u, e, s := unix.Getresuid()
	g, f, h := unix.Getresgid()
	if runtime.GOARCH != "amd64" || u|e|s|g|f|h != 0 || stubPin == "" || workflowPin == "" || client != "" && clientPin == "" {
		return nil, fmt.Errorf("fixed launch requires the pinned root offline amd64 build")
	}
	outer, e1 := os.Readlink("/proc/self/fd/3")
	current, e2 := os.Readlink("/proc/self/ns/net")
	if e1 != nil || e2 != nil || !strings.HasPrefix(outer, "net:[") || outer == current {
		return nil, fmt.Errorf("preflight needs distinct outer netns on fd 3")
	}
	fd, err := unix.Open("/mnt", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	b := &v10Bundle{root: os.NewFile(uintptr(fd), "/mnt")}
	defer func() {
		if err != nil {
			err = errors.Join(err, b.close())
		}
	}()
	if err := v10Object(fd, unix.S_IFDIR|0555); err != nil {
		return nil, err
	}
	if b.grant, err = b.open(grant, unix.S_IFREG|0444); err != nil {
		return nil, err
	}
	if data, err := io.ReadAll(io.LimitReader(b.grant, int64(len(content)+1))); err != nil || string(data) != content {
		return nil, fmt.Errorf("unexpected pinned launch grant")
	}
	if b.daemon, err = b.open("byway", unix.S_IFREG|0555); err != nil {
		return nil, err
	}
	exe, err := os.Stat("/proc/self/exe")
	file, e2 := b.daemon.Stat()
	if err != nil || e2 != nil || !os.SameFile(exe, file) {
		return nil, fmt.Errorf("running daemon is not the opened bundle image")
	}
	if b.stub, err = b.open(stub, unix.S_IFREG|0555); err != nil {
		return nil, err
	}
	if b.workflow, err = b.open(workflow, unix.S_IFREG|0555); err != nil {
		return nil, err
	}
	if err := errors.Join(v10Static(b.stub, stubPin), v10Static(b.workflow, workflowPin)); err != nil {
		return nil, err
	}
	if client != "" {
		b.client, err = b.open(client, unix.S_IFREG|0555)
		if err != nil {
			return nil, err
		}
		if err := v10Static(b.client, clientPin); err != nil {
			return nil, err
		}
	}
	return b, nil
}
