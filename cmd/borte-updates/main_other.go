//go:build !linux

// Command borte-updates asks GitHub which Borte is the newest. It runs on
// Linux only.
package main

import (
	"fmt"
	"os"

	"github.com/denyfirst/borte/internal/version"
)

func main() {
	if version.Print(os.Stdout, "borte-updates", os.Args[1:]) {
		return
	}
	if _, err := parseConfig(os.Args[1:], os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, "borte-updates:", err)
		os.Exit(2)
	}
	fmt.Fprintln(os.Stderr, "borte-updates runs on Linux only")
	os.Exit(1)
}
