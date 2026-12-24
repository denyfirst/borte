//go:build !linux

// Command borted serves Borte's pages inside the tunnel. It runs on Linux
// only.
package main

import (
	"fmt"
	"os"

	"github.com/denyfirst/borte/internal/version"
)

func main() {
	if version.Print(os.Stdout, "borted", os.Args[1:]) {
		return
	}
	if _, err := parseConfig(os.Args[1:], os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, "borted:", err)
		os.Exit(2)
	}
	fmt.Fprintln(os.Stderr, "borted runs on Linux only")
	os.Exit(1)
}
