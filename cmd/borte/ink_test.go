package main

import (
	"regexp"
	"strings"
	"testing"
)

var anyInk = regexp.MustCompile("\x1b\\[[0-9;]*m")

// Only a terminal that shows colours gets them, and what they stand out in is
// what root is asked and what Enter takes.
func TestWhatEnterTakesStandsOut(t *testing.T) {
	var w strings.Builder
	for prompt, takes := range map[string]string{
		"Enter: 203.0.113.7, which this server has. Or type another:":           "203.0.113.7",
		"Enter: that one. Or type others, or a single server's address:":        "that one",
		"Enter: 10.20.0.0/16, as before. Or type others:":                       "10.20.0.0/16",
		"Enter: 22 80-90 443, as before. Or type the ports:":                    "22 80-90 443",
		"Enter: set it up.   Type no to answer again: ":                         "set it up",
		"Waiting for it. Enter: go on without waiting.":                         "go on without waiting",
		"Enter: go on to the recovery codes. ":                                  "go on to the recovery codes",
		"The name:":                                                             "",
		"Enter: vpn.example.org, as before. Or type another:":                   "vpn.example.org",
		"Enter: go on.   Ctrl+C: later, with sudo borte admin add ":             "go on",
		"Enter: all of these. Or type only the ports you want, such as 22 443:": "all of these",
	} {
		if got := question(&w, prompt); got != prompt {
			t.Errorf("away from a terminal %q is %q", prompt, got)
		}
		got := question(inked{&w}, prompt)
		if anyInk.ReplaceAllString(got, "") != prompt || !strings.HasPrefix(got, "\x1b[36m") || !strings.HasSuffix(got, "\x1b[0m") {
			t.Errorf("%q is %q", prompt, got)
		}
		_, bold, _ := strings.Cut(got, "\x1b[1m")
		if bold, _, _ = strings.Cut(bold, "\x1b[22m"); bold != takes {
			t.Errorf("in %q %q stands out", prompt, bold)
		}
	}
	for mark, want := range map[string]string{fine: "\x1b[32mfine\x1b[0m", look: "\x1b[1;33mlook\x1b[0m", also: "\x1b[2malso\x1b[0m"} {
		text := "What to " + mark + " at is " + mark + "."
		if got := marked(inked{&w}, mark, text); got != "  "+want+"   "+text+"\n" {
			t.Errorf("%q", got)
		}
		if got := marked(&w, mark, text); got != broken(mark, text) {
			t.Errorf("away from a terminal: %q", got)
		}
	}
	long := strings.Repeat("10.20.0.0/16 ", 9)
	if got := valued(inked{&w}, "  Devices   ", long); anyInk.ReplaceAllString(got, "") != wrapped("  Devices   ", long) ||
		strings.Count(got, "\n            \x1b[1m10.20.0.0/16 ") != 1 || !strings.HasPrefix(got, "  Devices   \x1b[1m10.20.0.0/16 ") {
		t.Errorf("%q", got)
	}
}

// TestColoursSayNothingAlone: install's screen has the same words with colours
// and without, and none is left on at a line's end, where it would paint what
// root types.
func TestColoursSayNothingAlone(t *testing.T) {
	screen := func(coloured bool) string {
		var w strings.Builder
		a := questioner{w: &w, here: serverHere()}
		if coloured {
			a.w = inked{&w}
		}
		lines := []string{"", "x", "gate.example.org", "", "ssh", "", "no", "", "", "", "", ""}
		a.line = func() (string, error) {
			typed := lines[0]
			lines = lines[1:]
			w.WriteString(typed + "⏎\n")
			return typed, nil
		}
		c, err := parse([]string{"install"})
		if err != nil {
			t.Fatal(err)
		}
		if err := a.install(&c); err != nil {
			t.Fatal(err)
		}
		return w.String()
	}
	plain, coloured := screen(false), screen(true)
	if strings.Contains(plain, "\x1b") {
		t.Errorf("away from a terminal it has inks: %q", plain)
	}
	if got := anyInk.ReplaceAllString(coloured, ""); got != plain {
		t.Errorf("without its inks it is\n%s\nand should be\n%s", got, plain)
	}
	for line := range strings.Lines(coloured) {
		if used := anyInk.FindAllString(line, -1); len(used) != 0 && used[len(used)-1] != "\x1b[0m" {
			t.Errorf("an ink stays on: %q", line)
		}
		asked, _, typed := strings.Cut(line, "⏎")
		if typed && !strings.Contains(asked, "\x1b[36m") {
			t.Errorf("the line root answers on does not stand out: %q", line)
		}
	}
	for _, want := range []string{"\x1b[1mWhere do devices find this server?\x1b[0m", "\x1b[1mAnd which services there?\x1b[0m", "\x1b[1m203.0.113.7, UDP port 51820\x1b[0m"} {
		if !strings.Contains(coloured, want) {
			t.Errorf("%q is not there", want)
		}
	}
}
