//go:build !linux

// Command borte-log sends the copy of the audit log to the organisation's own
// log server. It runs on Linux only.
package main

import (
	"fmt"
	"os"

	"github.com/denyfirst/borte/internal/install"
	"github.com/denyfirst/borte/internal/version"
)

func main() {
	if version.Print(os.Stdout, "borte-log", os.Args[1:]) {
		return
	}
	if _, err := parseConfig(os.Args[1:], os.Getenv(install.LogServerVariable), os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, "borte-log:", err)
		os.Exit(2)
	}
	fmt.Fprintln(os.Stderr, "borte-log runs on Linux only")
	os.Exit(1)
}
