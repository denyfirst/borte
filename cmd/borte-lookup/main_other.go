//go:build !linux

// Command borte-lookup passes devices' DNS queries from borted to the
// host's resolvers. It runs on Linux only.
package main

import (
	"fmt"
	"os"

	"github.com/denyfirst/borte/internal/version"
)

func main() {
	if version.Print(os.Stdout, "borte-lookup", os.Args[1:]) {
		return
	}
	if _, err := parseConfig(os.Args[1:], os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, "borte-lookup:", err)
		os.Exit(2)
	}
	fmt.Fprintln(os.Stderr, "borte-lookup runs on Linux only")
	os.Exit(1)
}
