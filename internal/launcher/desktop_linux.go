package launcher

import (
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/dkartachov/byway/internal/config"
	"golang.org/x/sys/unix"
)

const desktopLimit = 16 << 10
const desktopValueLimit = 4 << 10

var (
	localDisplay = regexp.MustCompile(`^:[0-9]+(\.[0-9]+)?$`)
	localWayland = regexp.MustCompile(`^wayland-[0-9]+$`)
	localUser    = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]*$`)
	localLocale  = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.@-]*$`)
)

func desktopKey(key string) bool {
	switch key {
	case "HOME", "USER", "LOGNAME", "DISPLAY", "XAUTHORITY", "WAYLAND_DISPLAY",
		"XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS", "LANG", "LC_ALL",
		"LC_ADDRESS", "LC_COLLATE", "LC_CTYPE", "LC_IDENTIFICATION", "LC_MEASUREMENT",
		"LC_MESSAGES", "LC_MONETARY", "LC_NAME", "LC_NUMERIC", "LC_PAPER",
		"LC_TELEPHONE", "LC_TIME":
		return true
	}
	return false
}

func desktopValue(key, value string, uid uint32) bool {
	if len(value) == 0 || len(value) > desktopValueLimit || !utf8.ValidString(value) ||
		strings.ContainsFunc(value, unicode.IsControl) {
		return false
	}
	runtime := "/run/user/" + strconv.FormatUint(uint64(uid), 10)
	switch key {
	case "HOME", "XAUTHORITY":
		return config.CanonicalPath(value) && !strings.HasPrefix(value, "//")
	case "USER", "LOGNAME":
		return localUser.MatchString(value)
	case "DISPLAY":
		return localDisplay.MatchString(value)
	case "WAYLAND_DISPLAY":
		return localWayland.MatchString(value)
	case "XDG_RUNTIME_DIR":
		return value == runtime
	case "DBUS_SESSION_BUS_ADDRESS":
		return value == "unix:path="+runtime+"/bus"
	default:
		return desktopKey(key) && localLocale.MatchString(value)
	}
}

// This format is used only on the CLI–gate channel, never on privileged
// control sockets. Version byte followed by NUL-terminated KEY=value entries.
func encodeDesktop(env []string, uid uint32) ([]byte, error) {
	data := []byte{1}
	for _, entry := range env {
		key, _, _ := strings.Cut(entry, "=")
		if !desktopKey(key) {
			continue
		}
		if len(entry)+1 > desktopLimit-len(data) {
			return nil, fmt.Errorf("desktop environment exceeds limit")
		}
		data = append(data, entry...)
		data = append(data, 0)
	}
	if _, err := decodeDesktop(data, uid); err != nil {
		return nil, err
	}
	return data, nil
}

func decodeDesktop(data []byte, uid uint32) ([]string, error) {
	if len(data) == 0 || len(data) > desktopLimit || data[0] != 1 {
		return nil, fmt.Errorf("invalid desktop environment packet")
	}
	env := []string{"PATH=/usr/bin:/bin"}
	seen := map[string]bool{}
	for entries := string(data[1:]); entries != ""; {
		entry, rest, terminated := strings.Cut(entries, "\x00")
		key, value, ok := strings.Cut(entry, "=")
		if !terminated || !ok || seen[key] || !desktopValue(key, value, uid) {
			return nil, fmt.Errorf("invalid desktop environment entry")
		}
		entries, seen[key] = rest, true
		env = append(env, entry)
	}
	return env, nil
}

func receiveDesktop(fd int, uid uint32) ([]string, error) {
	defer unix.Close(fd)
	if _, err := waitFD(fd, unix.POLLIN, time.Now().Add(admitTimeout)); err != nil {
		return nil, err
	}
	b := make([]byte, desktopLimit)
	// With no ancillary buffer Linux discards passed descriptors and sets
	// MSG_CTRUNC, so none are installed in the gate.
	n, _, flags, _, err := unix.Recvmsg(fd, b, nil, unix.MSG_DONTWAIT|unix.MSG_CMSG_CLOEXEC)
	if err != nil || flags&(unix.MSG_TRUNC|unix.MSG_CTRUNC) != 0 {
		return nil, fmt.Errorf("invalid desktop channel payload")
	}
	return decodeDesktop(b[:n], uid)
}

func sendDesktop(fd int) error {
	defer unix.Close(fd)
	b, err := encodeDesktop(os.Environ(), uint32(unix.Getuid()))
	if err != nil {
		return err
	}
	n, err := unix.SendmsgN(fd, b, nil, nil, unix.MSG_DONTWAIT|unix.MSG_NOSIGNAL)
	if err != nil || n != len(b) {
		return fmt.Errorf("sending desktop environment failed")
	}
	return nil
}
