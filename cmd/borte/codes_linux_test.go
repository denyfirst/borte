//go:build linux

package main

import (
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/denyfirst/borte/internal/factor"
	"github.com/denyfirst/borte/internal/install"
	"github.com/denyfirst/borte/internal/qrcode"
)

// aTerminal opens a new terminal and returns root's end of it.
func aTerminal(t *testing.T) *os.File {
	t.Helper()
	far, err := os.OpenFile("/dev/ptmx", os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = far.Close() })
	if err := unix.IoctlSetPointerInt(int(far.Fd()), unix.TIOCSPTLCK, 0); err != nil {
		t.Fatal(err)
	}
	n, err := unix.IoctlGetUint32(int(far.Fd()), unix.TIOCGPTN)
	if err != nil {
		t.Fatal(err)
	}
	near, err := os.OpenFile("/dev/pts/"+strconv.Itoa(int(n)), os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = near.Close() })
	return near
}

// Colours go to a terminal that has them, unless root turned them off.
func TestOnlyATerminalGetsColours(t *testing.T) {
	file, err := os.Create(filepath.Join(t.TempDir(), "out"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = file.Close() }()
	screen := aTerminal(t)
	for _, tc := range []struct {
		out  *os.File
		env  map[string]string
		want bool
	}{
		{screen, map[string]string{"TERM": "xterm-256color"}, true},
		{screen, map[string]string{"TERM": "linux", "NO_COLOR": ""}, true},
		{screen, map[string]string{"TERM": "xterm", "NO_COLOR": "1"}, false},
		{screen, map[string]string{"TERM": "dumb"}, false},
		{screen, nil, false},
		{file, map[string]string{"TERM": "xterm"}, false},
	} {
		w := terminalOf(tc.out, func(name string) string { return tc.env[name] })
		if _, got := w.(inked); got != tc.want {
			t.Errorf("%s with %v: colours %v", tc.out.Name(), tc.env, got)
		}
		if !tc.want && w != tc.out {
			t.Errorf("%s with %v is not written to as it is", tc.out.Name(), tc.env)
		}
	}
}

// aGate is a gate whose devices reach one network.
func aGate() install.Settings {
	return install.Settings{Endpoint: "203.0.113.7", Name: "gate.example.org", Port: 51820, Block: netip.MustParsePrefix("10.77.0.0/24"),
		Pages: netip.MustParseAddr("10.77.0.1"), Admin: netip.MustParseAddr("10.77.0.2"), Places: netip.MustParseAddr("10.77.0.3"),
		AllowedIPs: []netip.Prefix{netip.MustParsePrefix("10.77.0.0/24"), netip.MustParsePrefix("10.20.0.0/16")}}
}

// TestEachCodeSaysWhichAppItIsFor holds the approved screens word for word. The
// app stands under the code, so a window as high as the code still shows it.
func TestEachCodeSaysWhichAppItIsFor(t *testing.T) {
	var w strings.Builder
	device, err := standIn(aGate(), netip.MustParseAddr("10.77.0.10"))
	if err != nil {
		t.Fatal(err)
	}
	signIn, err := qrcode.Encode([]byte(factor.URI(factor.Seed{}, "Leyla Aliyeva@gate.example.org")), qrcode.L)
	if err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		screen, title, under string
		lines, columns       int
	}{
		"the authenticator": {signInScreen(&w, "2 of 4. The authenticator app", signIn, "ABCD EFGH"), "2 of 4. The authenticator app", `
   Scan this code with the AUTHENTICATOR app, not with WireGuard: add an
   account there, and choose to scan a code.
   Or type this key into it: ABCD EFGH
   It is shown once, for 2 minutes. Ctrl+C: cancel; nothing changes.

`, 32, 72},
		"WireGuard": {adminDeviceScreen(&w, "3 of 4. The WireGuard app", device), "3 of 4. The WireGuard app", `
   Scan this code with the WIREGUARD app, not with the authenticator:
   tap +, then "Scan from QR code". It holds the device's key, so it is shown
   once, for 2 minutes.
   Enter: it is scanned.   Ctrl+C: cancel; the admin and the device are removed.
`, 45, 80},
	} {
		title, rest, _ := strings.Cut(tc.screen, "\n\n")
		last := strings.LastIndex(rest, "\x1b[0m\n") + len("\x1b[0m\n")
		if title != tc.title || rest[last:] != tc.under {
			t.Errorf("%s: the title is %q, and under the code stands\n%s", name, title, rest[last:])
		}
		if _, err := qrcode.ReadTerminal(tc.screen); err != nil {
			t.Errorf("%s: a phone does not read it: %v", name, err)
		}
		if lines, columns := sizeOf(tc.screen); lines != tc.lines || columns != tc.columns {
			t.Errorf("%s: %d lines of %d", name, lines, columns)
		}
	}
	coloured := adminDeviceScreen(inked{&w}, "T", device)
	if lines, columns := sizeOf(coloured); lines != 45 || columns != 80 || !strings.Contains(coloured, "\x1b[1mScan this code with the WIREGUARD app\x1b[0m") {
		t.Errorf("with colours: %d lines of %d", lines, columns)
	}
	if got := deviceScreen(&w, "T", device, "", "cancel and remove the device."); !strings.Contains(got, "with the WIREGUARD app:\n") || strings.Contains(got, "authenticator") {
		t.Errorf("a device alone:\n%s", got[strings.LastIndex(got, "\x1b"):])
	}
}

// Root makes room for a code before anything is made, and can stop there.
func TestAWindowTooSmallForACodeIsSaid(t *testing.T) {
	screen := "a title\n" + strings.Repeat("0123456789\n", 9) // ten lines and the cursor's
	for _, tc := range []struct {
		lines, columns int
		want           string
	}{
		{11, 10, ""}, {60, 200, ""}, {0, 0, ""},
		{10, 10, "This window has 10 lines, and the code for the WireGuard app needs 11."},
		{11, 9, "This window is 9 letters wide, and the code for the WireGuard app needs 10."},
		{5, 5, "This window has 5 lines of 5 letters, and the code for the WireGuard app needs 11 lines of 10."},
	} {
		if got := tooSmall(tc.lines, tc.columns, screen, "WireGuard"); !strings.HasPrefix(got, tc.want) || (got == "") != (tc.want == "") {
			t.Errorf("%d, %d: %q", tc.lines, tc.columns, got)
		}
	}
	small := func() (int, int) { return 10, 80 }
	in, out := person(t, types(""))
	if err := in.room(out, small, screen, "WireGuard"); err != nil || !strings.Contains(out.String(), "  look   This window has 10 lines,") || !strings.HasSuffix(out.String(), "Enter: go on.   Ctrl+C: cancel; nothing changes. ") {
		t.Errorf("%v\n%s", err, out.String())
	}
	in, out = person(t)
	if err := in.room(out, func() (int, int) { return 11, 10 }, screen, "WireGuard"); err != nil || out.Len() != 0 {
		t.Errorf("with room enough: %v, %q", err, out.String())
	}
	in, out = person(t)
	in.stop <- os.Interrupt
	if err := in.room(out, small, screen, "WireGuard"); !errors.Is(err, errCancelled) {
		t.Errorf("Ctrl+C: %v", err)
	}
	if lines, columns := windowSize(); lines < 0 || columns < 0 {
		t.Errorf("the window is %d, %d", lines, columns)
	}
}
