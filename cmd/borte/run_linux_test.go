package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestAProgramTheTerminalCutShortIsStartedAgain: Ctrl+C, or a terminal that
// goes away, can end a program of the host's in the moment before it begins.
// borte remove stopped half way for it. Any other end is the program's own,
// and it is not run a second time.
func TestAProgramTheTerminalCutShortIsStartedAgain(t *testing.T) {
	for name, tc := range map[string]struct {
		script string // what each run does, with $n which run it is
		runs   int
		says   string // what the last one printed, or "" when it fails
	}{
		"Ctrl+C, twice":            {`[ $n -ge 3 ] || kill -INT $$; echo it ran`, 3, "it ran\n"},
		"the terminal goes away":   {`[ $n -ge 2 ] || { echo half; kill -HUP $$; }; echo it ran`, 2, "it ran\n"},
		"Ctrl+C without end":       {`kill -INT $$`, startTries, ""},
		"it runs":                  {`echo it ran`, 1, "it ran\n"},
		"it fails":                 {`exit 130`, 1, ""},
		"somebody else stopped it": {`kill -TERM $$`, 1, ""},
	} {
		t.Run(name, func(t *testing.T) {
			list := filepath.Join(t.TempDir(), "runs")
			says, err := output(20*time.Second, "/bin/sh", "-c", `echo x >>"$0"; n=$(grep -c x "$0"); `+tc.script, list)
			if says != tc.says || (err == nil) != (tc.says != "") {
				t.Errorf("it says %q, %v", says, err)
			}
			b, err := os.ReadFile(list)
			if n := strings.Count(string(b), "x"); err != nil || n != tc.runs {
				t.Errorf("it ran %d times, %v", n, err)
			}
		})
	}
}
