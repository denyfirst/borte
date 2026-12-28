package qrcode

import (
	"strings"
	"testing"
	"unicode/utf8"
)

// TestTerminalDrawsEveryModuleOnce reads the half blocks back into modules
// and compares them, quiet zone included, with the code.
func TestTerminalDrawsEveryModuleOnce(t *testing.T) {
	for _, input := range []string{"a", strings.Repeat("borte ", 60)} {
		rows, err := Encode([]byte(input), L)
		if err != nil {
			t.Fatal(err)
		}
		n := len(rows) + 2*quietZone
		out := Terminal(rows)
		if read, err := ReadTerminal("Scan this:\n\n" + strings.ReplaceAll(out, "\n", "\r\n") + "\nThen go on.\n"); err != nil || string(read) != input {
			t.Errorf("read off the screen: %q, %v", read, err)
		}
		lines := strings.Split(strings.TrimSuffix(out, "\n"), "\n")
		if len(lines) != (n+1)/2 {
			t.Fatalf("%d lines for %d modules", len(lines), n)
		}
		for i, line := range lines {
			if !strings.HasPrefix(line, "\x1b[30;107m") || !strings.HasSuffix(line, "\x1b[0m") {
				t.Fatalf("line %d does not set and reset its colours", i)
			}
			body := strings.TrimSuffix(strings.TrimPrefix(line, "\x1b[30;107m"), "\x1b[0m")
			if utf8.RuneCountInString(body) != n {
				t.Fatalf("line %d is %d wide, want %d", i, utf8.RuneCountInString(body), n)
			}
			for x, r := range []rune(body) {
				top, bottom := r == '█' || r == '▀', r == '█' || r == '▄'
				if r != ' ' && !top && !bottom {
					t.Fatalf("unexpected %q", r)
				}
				for dy, dark := range []bool{top, bottom} {
					y := 2*i + dy - quietZone
					mx := x - quietZone
					want := y >= 0 && y < len(rows) && mx >= 0 && mx < len(rows) && rows[y][mx]
					if 2*i+dy < n && dark != want {
						t.Fatalf("module (%d,%d) drawn %v, want %v", mx, y, dark, want)
					}
				}
			}
		}
	}
}

func TestOnlyADrawnCodeIsReadOffTheScreen(t *testing.T) {
	rows, err := Encode([]byte("a"), L)
	if err != nil {
		t.Fatal(err)
	}
	drawn := Terminal(rows)
	lines := strings.SplitAfter(drawn, "\n")
	for name, text := range map[string]string{
		"nothing":           "",
		"words":             "waiting\n",
		"one line of it":    lines[0],
		"half of it":        strings.Join(lines[:len(lines)/2], ""),
		"with a line short": strings.Replace(drawn, "█", "", 1),
		"with a wrong dot":  strings.Replace(drawn, "█", " ", 1),
	} {
		if read, err := ReadTerminal(text); err == nil {
			t.Errorf("%s: read as %q", name, read)
		}
	}
}
