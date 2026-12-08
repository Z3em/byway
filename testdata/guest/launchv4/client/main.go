package main

import (
	"fmt"
	"os"
	"strings"

	"github.com/dkartachov/byway/testdata/guest/launchv4"
)

func main() {
	args := os.Args[1:]
	timing := len(args) == 2 && args[0] == "--timing"
	if timing {
		args = args[1:]
	}
	if len(args) != 1 || len(args[0]) > 32 {
		fmt.Fprintln(os.Stderr, "usage: v4-launch [--timing] {direct-probe|host-probe|status}")
		os.Exit(2)
	}
	req := args[0]
	if timing {
		req = "timed " + req
	}
	reply, err := launchv4.Request(req)
	if err != nil {
		fmt.Fprintln(os.Stderr, "launch outcome unknown:", err)
		os.Exit(3)
	}
	fmt.Println(reply)
	if strings.Contains(reply, " refused=") {
		os.Exit(1)
	}
}
