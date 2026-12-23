//go:build !linux

// Command borte-proxy serves web places inside the tunnel. It runs on
// Linux only.
package main

import (
	"fmt"
	"os"

	"github.com/denyfirst/borte/internal/version"
)

func main() {
	if version.Print(os.Stdout, "borte-proxy", os.Args[1:]) {
		return
	}
	if _, err := parseConfig(os.Args[1:], os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, "borte-proxy:", err)
		os.Exit(2)
	}
	fmt.Fprintln(os.Stderr, "borte-proxy runs on Linux only")
	os.Exit(1)
}
