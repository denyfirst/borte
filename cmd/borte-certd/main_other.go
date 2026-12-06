//go:build !linux

// Command borte-certd gets the pages' certificate from Let's Encrypt by
// DNS-01. It runs on Linux only.
package main

import (
	"fmt"
	"os"
)

func main() {
	if _, err := parseConfig(os.Args[1:], os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, "borte-certd:", err)
		os.Exit(2)
	}
	fmt.Fprintln(os.Stderr, "borte-certd runs on Linux only")
	os.Exit(1)
}
