//go:build !linux

// Command borte-notice sends Borte's notices by Telegram or mail. It runs on
// Linux only.
package main

import (
	"fmt"
	"os"

	"github.com/denyfirst/borte/internal/version"
)

func main() {
	if version.Print(os.Stdout, "borte-notice", os.Args[1:]) {
		return
	}
	if _, err := parseConfig(os.Args[1:], os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, "borte-notice:", err)
		os.Exit(2)
	}
	fmt.Fprintln(os.Stderr, "borte-notice runs on Linux only")
	os.Exit(1)
}
