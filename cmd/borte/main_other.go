//go:build !linux

// Command borte is root's command line on a Borte gate. A gate runs Linux.
package main

import (
	"fmt"
	"os"

	"github.com/denyfirst/borte/internal/version"
)

func main() {
	if version.Print(os.Stdout, "borte", os.Args[1:]) {
		return
	}
	fmt.Fprint(os.Stderr, "borte: a Borte gate runs on Linux.\n\n"+usage)
	os.Exit(2)
}
