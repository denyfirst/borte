// Package version names the release a Borte program was built for.
package version

import (
	"fmt"
	"io"
)

// value is the release's tag, which scripts/build.sh links in. A program
// built any other way says development.
var value = "development"

// Release is the release's tag.
func Release() string { return value }

// Print answers a program asked for its version and nothing else, and says
// whether it was asked. It needs no rights and touches nothing.
func Print(out io.Writer, program string, args []string) bool {
	if len(args) != 1 || args[0] != "--version" {
		return false
	}
	fmt.Fprintln(out, program, value)
	return true
}
