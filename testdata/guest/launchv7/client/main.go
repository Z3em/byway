package main

import (
	"fmt"
	"os"
	"strings"

	"github.com/dkartachov/byway/testdata/guest/launchv7"
)

func main() {
	if len(os.Args) != 1 {
		fmt.Fprintln(os.Stderr, "fixed shortcut takes no arguments")
		os.Exit(2)
	}
	msg, err := launchv7.Request()
	if err == nil && msg == "permit" {
		return
	}
	if err == nil && strings.HasPrefix(msg, "refused=") {
		fmt.Fprintln(os.Stderr, msg)
		os.Exit(1)
	}
	fmt.Fprintln(os.Stderr, "launch outcome unknown; do not retry")
	os.Exit(3)
}
