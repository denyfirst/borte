//go:build linux

package main

import (
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"golang.org/x/sys/unix"

	"github.com/denyfirst/borte/internal/qrcode"
)

// terminalOf is out, which shows colours when it is a terminal that has them
// and root did not turn them off (no-color.org).
func terminalOf(out *os.File, getenv func(string) string) io.Writer {
	if term := getenv("TERM"); !isTerminal(out) || term == "" || term == "dumb" || getenv("NO_COLOR") != "" {
		return out
	}
	return inked{out}
}

// steps numbers what root goes through, so each screen says how far it is.
type steps struct{ at, of int }

func (s *steps) next() string {
	s.at++
	return fmt.Sprintf("%d of %d. ", s.at, s.of)
}

// codeScreen is a screen with a QR code. What to do with it stands under the
// code: a high one pushes what is over it out of the window, and a new admin
// scans two codes, each with another app.
func codeScreen(w io.Writer, title string, rows [][]bool, under string) string {
	return painted(w, strong, title) + "\n\n" + qrcode.Terminal(rows) + "\n" + under
}

// signInScreen is the screen with the code for the authenticator app, up to
// where the app's own code is asked for. key is the same for typing.
func signInScreen(w io.Writer, title string, rows [][]bool, key string) string {
	return codeScreen(w, title, rows, fmt.Sprintf("%s%s, not with WireGuard: add an\n%saccount there, and choose to scan a code.\n%sOr type this key into it: %s\n"+
		"%sIt is shown once, for %d minutes. Ctrl+C: cancel; nothing changes.\n\n",
		indented, painted(w, strong, "Scan this code with the AUTHENTICATOR app"), indented, indented, painted(w, strong, key), indented, int(typeFor/time.Minute)))
}

// deviceScreen is the screen with a device's code for the WireGuard app. not
// says which app it is not for, and cancel what Ctrl+C does.
func deviceScreen(w io.Writer, title string, rows [][]bool, not, cancel string) string {
	return codeScreen(w, title, rows, fmt.Sprintf("%s%s%s:\n%stap +, then \"Scan from QR code\". It holds the device's key, so it is shown\n%sonce, for %d minutes.\n%s%s\n",
		indented, painted(w, strong, "Scan this code with the WIREGUARD app"), not, indented, indented, int(showFor/time.Minute), indented, question(w, "Enter: it is scanned.   Ctrl+C: "+cancel)))
}

var inks = regexp.MustCompile("\x1b\\[[0-9;]*m")

// sizeOf is how many lines and columns of a window text takes, with the line
// the cursor is left on.
func sizeOf(text string) (lines, columns int) {
	text = inks.ReplaceAllString(text, "")
	for line := range strings.Lines(text) {
		columns = max(columns, utf8.RuneCountInString(strings.TrimSuffix(line, "\n")))
	}
	return strings.Count(text, "\n") + 1, columns
}

// windowSize is how much root's terminal shows at once, or 0, 0 when it does
// not say.
func windowSize() (lines, columns int) {
	size, err := unix.IoctlGetWinsize(int(os.Stdout.Fd()), unix.TIOCGWINSZ) // #nosec G115 -- a descriptor number is small.
	if err != nil {
		return 0, 0
	}
	return int(size.Row), int(size.Col)
}

// tooSmall says that screen, with app's code, does not fit in a window of lines
// and columns, or nothing when it does or the window's size is not known.
func tooSmall(lines, columns int, screen, app string) string {
	high, wide := sizeOf(screen)
	has, needs := "", ""
	switch low, narrow := lines != 0 && lines < high, columns != 0 && columns < wide; {
	case low && narrow:
		has, needs = fmt.Sprintf("has %d lines of %d letters", lines, columns), fmt.Sprintf("%d lines of %d", high, wide)
	case low:
		has, needs = fmt.Sprintf("has %d lines", lines), fmt.Sprint(high)
	case narrow:
		has, needs = fmt.Sprintf("is %d letters wide", columns), fmt.Sprint(wide)
	default:
		return ""
	}
	return "This window " + has + ", and the code for the " + app + " app needs " + needs + ". Make the window larger, or its letters smaller: Ctrl and the minus key."
}

// room has root make room for screen, with app's code, when the window is too
// small for it. It is asked before anything is made, so root can stop there.
func (c *console) room(w io.Writer, size func() (lines, columns int), screen, app string) error {
	lines, columns := size()
	why := tooSmall(lines, columns, screen, app)
	if why == "" {
		return nil
	}
	fmt.Fprint(w, "\n"+marked(w, look, why)+question(w, "Enter: go on.   Ctrl+C: cancel; nothing changes. "))
	if _, got := c.line(typeFor); got != waitScanned {
		fmt.Fprintln(w)
		return stopped(got)
	}
	return nil
}
