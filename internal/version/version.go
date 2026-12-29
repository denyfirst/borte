// Package version names the release a Borte program was built for.
package version

import (
	"fmt"
	"io"
	"regexp"
	"strconv"
)

// Development is what a program says that was not built as a release.
const Development = "development"

// value is the release's tag, which scripts/build.sh links in.
var value = Development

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

// tag is what a release's tag looks like: vX.Y.Z, or vX.Y.Z-rcN for a
// candidate of it.
var tag = regexp.MustCompile(`^v([0-9]{1,9})\.([0-9]{1,9})\.([0-9]{1,9})(?:-rc([0-9]{1,9}))?$`)

// final is a release's tag that is no candidate's, each number written in its
// one way.
var final = regexp.MustCompile(`^v(?:0|[1-9][0-9]{0,8})\.(?:0|[1-9][0-9]{0,8})\.(?:0|[1-9][0-9]{0,8})$`)

// Final says whether s is a release's tag, and not a candidate's.
func Final(s string) bool { return final.MatchString(s) }

// Older says whether release a came before release b. Of a program built any
// other way nobody can say, so it is not older than any.
func Older(a, b string) bool {
	x, y := tag.FindStringSubmatch(a), tag.FindStringSubmatch(b)
	if x == nil || y == nil {
		return false
	}
	for i := 1; i <= 4; i++ {
		if x[i] == y[i] {
			continue
		}
		if x[i] == "" || y[i] == "" {
			return y[i] == "" // a candidate comes before its release
		}
		m, _ := strconv.Atoi(x[i]) // nine digits at most
		n, _ := strconv.Atoi(y[i])
		if m != n {
			return m < n
		}
	}
	return false
}
