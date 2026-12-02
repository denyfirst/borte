//go:build !linux

// Command borted serves Borte's pages inside the tunnel. It runs on Linux
// only.
package main

import (
	"fmt"
	"os"
)

func main() {
	if _, err := parseConfig(os.Args[1:], os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, "borted:", err)
		os.Exit(2)
	}
	fmt.Fprintln(os.Stderr, "borted runs on Linux only")
	os.Exit(1)
}
