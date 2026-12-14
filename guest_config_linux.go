package main

import (
	"fmt"
	"io"
	"os"
	"unicode/utf8"

	"github.com/BurntSushi/toml"
	"golang.org/x/sys/unix"
)

const guestConfigPath = "/etc/byway/guest.toml"

type guestConfig struct {
	UID, GID uint32
	Policy   directPolicy
}

func loadGuest() (guestConfig, error) {
	fd, err := openTrusted(guestConfigPath)
	if err != nil {
		return guestConfig{}, err
	}
	f := os.NewFile(uintptr(fd), guestConfigPath)
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxConfig+1))
	if err != nil {
		return guestConfig{}, err
	}
	return parseGuest(string(b))
}

func parseGuest(data string) (g guestConfig, err error) {
	if len(data) > maxConfig || !utf8.ValidString(data) {
		return g, fmt.Errorf("invalid guest config size or encoding")
	}
	var m map[string]any
	if _, err := toml.Decode(data, &m); err != nil {
		return g, err
	}
	uid, uok := uintValue(m["uid"])
	gid, gok := uintValue(m["gid"])
	if m["version"] != int64(1) || m["reserved"] != true ||
		!uok || !gok || uid == 0 || gid == 0 || uid == ^uint32(0) || gid == ^uint32(0) {
		return g, fmt.Errorf("guest requires version 1, explicit reservation and non-root uid/gid")
	}
	for _, k := range []string{"version", "reserved", "uid", "gid"} {
		delete(m, k)
	}
	if !hasOnly(row(m), "interface mark table priorities accept") {
		return g, fmt.Errorf("unsupported guest policy setting")
	}
	p, err := parsePolicy(m)
	return guestConfig{uid, gid, p}, err
}

func requireRoot() error {
	u, e, s := unix.Getresuid()
	g, eg, sg := unix.Getresgid()
	if u != 0 || e != 0 || s != 0 || g != 0 || eg != 0 || sg != 0 {
		return fmt.Errorf("administrator command requires UID and GID 0")
	}
	return nil
}
