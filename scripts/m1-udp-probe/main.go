// Command m1-udp-probe sends one authenticated, fresh canary datagram.
package main

import (
	"bufio"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strings"
	"time"
)

func run() error {
	remote := flag.String("peer", "", "IPv4 peer and port")
	mode := flag.String("mode", "", "connected or unconnected")
	local := flag.String("source", "0.0.0.0", "optional source IPv4 address")
	output := flag.String("output", "", "path to write the peer-observed address")
	flag.Parse()
	dest, err := netip.ParseAddrPort(*remote)
	if err != nil || !dest.Addr().Is4() || dest.Port() < 1024 {
		return errors.New("invalid IPv4 peer")
	}
	source, err := netip.ParseAddr(*local)
	if err != nil || !source.Is4() || *output == "" || (*mode != "connected" && *mode != "unconnected") {
		return errors.New("invalid source, mode or output")
	}
	// Blocking on stdin lets the harness verify this exact process's cgroup
	// before we create a socket. The token is not passed on the command line.
	token, err := io.ReadAll(io.LimitReader(bufio.NewReader(os.Stdin), 67))
	key := strings.TrimSpace(string(token))
	decoded, decodeErr := hex.DecodeString(key)
	if err != nil || decodeErr != nil || len(decoded) != 32 {
		return errors.New("invalid token")
	}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return err
	}
	tag := hex.EncodeToString(nonce[:])
	msg := []byte("BYWAY1 " + key + " " + tag)
	bind := net.UDPAddrFromAddrPort(netip.AddrPortFrom(source, 0))
	peer := net.UDPAddrFromAddrPort(dest)
	var conn *net.UDPConn
	if *mode == "connected" {
		conn, err = net.DialUDP("udp4", bind, peer)
	} else {
		conn, err = net.ListenUDP("udp4", bind)
	}
	if err != nil {
		return err
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(4 * time.Second)); err != nil {
		return err
	}
	if *mode == "connected" {
		_, err = conn.Write(msg)
	} else {
		_, err = conn.WriteToUDP(msg, peer)
	}
	if err != nil {
		return err
	}
	var response [128]byte
	for {
		n, from, err := conn.ReadFromUDPAddrPort(response[:])
		if err != nil {
			return err
		}
		if from.Addr().Unmap() != dest.Addr() || from.Port() != dest.Port() {
			continue
		}
		fields := strings.Fields(string(response[:n]))
		if len(fields) != 3 || fields[0] != "BYWAY1" || fields[1] != tag {
			continue
		}
		addr, err := netip.ParseAddr(fields[2])
		if err != nil || !addr.Is4() {
			continue
		}
		if err := os.WriteFile(*output, []byte(addr.String()+"\n"), 0600); err != nil {
			return err
		}
		fmt.Println("reply", conn.LocalAddr().(*net.UDPAddr).AddrPort().Addr().Unmap())
		return nil
	}
}

func main() {
	if err := run(); err != nil {
		// Network errors can include the endpoint and local IP; keep the
		// canary's shared output limited to the failure class.
		var netErr net.Error
		if errors.As(err, &netErr) {
			if netErr.Timeout() {
				fmt.Fprintln(os.Stderr, "UDP reply timed out")
			} else {
				fmt.Fprintln(os.Stderr, "UDP socket or peer error")
			}
		} else {
			fmt.Fprintln(os.Stderr, err)
		}
		os.Exit(1)
	}
}
