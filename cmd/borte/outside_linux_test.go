//go:build linux

package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/denyfirst/borte/internal/desec/desectest"
)

// childAt writes a program that stands for borte's child into a folder that
// every user can run it from, and only root can change.
func childAt(t *testing.T, name, script string, mode os.FileMode) string {
	t.Helper()
	dir, err := os.MkdirTemp("/usr", "borte-outside-*") // below a folder where only root writes, also on CI
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	if err := os.Chmod(dir, 0o755); err != nil { // #nosec G302 -- another user runs what lies in it.
		t.Fatal(err)
	}
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte("#!/bin/sh\n"+script), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, mode); err != nil {
		t.Fatal(err)
	}
	return p
}

// TestKernelTheTokenGoesOnlyToAReadyChildWithNoPrivilege: the process that asks
// deSEC is another user's, gets the token on a pipe alone, and only once it said
// that nothing can look into it.
func TestKernelTheTokenGoesOnlyToAReadyChildWithNoPrivilege(t *testing.T) {
	if os.Getenv("BORTE_KERNEL_TESTS") != "1" || os.Geteuid() != 0 {
		t.Skip("only root starts another user's process")
	}
	uid, gid, err := lookupUser("nobody")
	if err != nil {
		t.Fatal(err)
	}
	q := outsideAsked{Do: askToken, Name: deskRecord, Token: deskToken}
	seen := filepath.Join(t.TempDir(), "seen")
	if err := os.WriteFile(seen, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(os.Chmod(filepath.Dir(seen), 0o755), os.Chmod(filepath.Dir(filepath.Dir(seen)), 0o755), os.Chown(seen, int(uid), int(gid))); err != nil { // #nosec G302 -- another user writes there.
		t.Fatal(err)
	}
	good := childAt(t, "good", `printf 'ready\n'; ask=$(cat)
{ id -u; id -g; id -G; pwd; echo "$@"; env | grep -v '^PWD=\|^SHLVL=\|^_=' | wc -l; grep CapEff /proc/self/status; tr '\0' ' ' < /proc/$$/cmdline; echo; echo "$ask"; } > `+seen+`
echo '{"zone":"example.org"}'`+"\n", 0o755)
	a, err := askOutsideWith(good, "nobody", q, nil)
	if err != nil || a.Zone != "example.org" {
		t.Fatalf("%+v, %v", a, err)
	}
	b, err := os.ReadFile(seen) // #nosec G304 -- the test's own file.
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(string(b), "\n")
	u, g := strconv.Itoa(int(uid)), strconv.Itoa(int(gid))
	for i, want := range []string{u, g, g, "/", outsideCommand, "0", "CapEff:\t0000000000000000"} {
		if i >= len(lines) || strings.TrimSpace(lines[i]) != want {
			t.Errorf("the child is not as it has to be, line %d is not %q:\n%s", i+1, want, b)
		}
	}
	if len(lines) < 9 || strings.Contains(lines[7], deskToken) || !strings.Contains(lines[8], deskToken) {
		t.Errorf("the token goes another way than the pipe:\n%s", b)
	}

	// A child that is not ready is told nothing.
	for name, script := range map[string]string{
		"says nothing":        "exec cat > " + seen + "\n",
		"says something else": "printf 'steady'; cat > " + seen + "\n",
		"ends at once":        "exit 0\n",
	} {
		if err := os.Truncate(seen, 0); err != nil {
			t.Fatal(err)
		}
		stop := make(chan os.Signal, 1)
		if name == "says nothing" {
			time.AfterFunc(500*time.Millisecond, func() { stop <- syscall.SIGINT })
		}
		if a, err := askOutsideWith(childAt(t, "child", script, 0o755), "nobody", q, stop); err == nil {
			t.Errorf("a child that %s is believed: %+v", name, a)
		}
		if b, err := os.ReadFile(seen); err != nil || len(b) != 0 { // #nosec G304 -- the test's own file.
			t.Errorf("a child that %s was told %q (%v)", name, b, err)
		}
	}
	for name, exe := range map[string]string{
		"says too much":    childAt(t, "much", "printf 'ready\\n'; cat > /dev/null; printf '%70000s' ''\n", 0o755),
		"ends badly":       childAt(t, "ends", "printf 'ready\\n'; cat > /dev/null; echo '{\"zone\":\"example.org\"}'; exit 3\n", 0o755),
		"is anybody's":     childAt(t, "open", "printf 'ready\\n'; cat > /dev/null; echo '{\"zone\":\"example.org\"}'\n", 0o777),
		"answers nonsense": childAt(t, "nonsense", "printf 'ready\\n'; cat > /dev/null; echo '{\"zone\":\"example.net\"}'\n", 0o755),
	} {
		if a, err := askOutsideWith(exe, "nobody", q, nil); err == nil {
			t.Errorf("a child that %s is believed: %+v", name, a)
		}
	}
	// Ctrl+C ends the child, whatever it waits for.
	stop := make(chan os.Signal, 1)
	time.AfterFunc(300*time.Millisecond, func() { stop <- syscall.SIGINT })
	began := time.Now()
	if _, err := askOutsideWith(childAt(t, "slow", "printf 'ready\\n'; cat > /dev/null; exec sleep 60\n", 0o755), "nobody", q, stop); !errors.Is(err, errCancelled) || time.Since(began) > 10*time.Second {
		t.Errorf("after Ctrl+C: %v, in %v", err, time.Since(began))
	}
}

// TestTheChildAsksNothingAsRoot: root's own process never reads what the
// network says; the child does, and refuses to run as root.
func TestTheChildAsksNothingAsRoot(t *testing.T) {
	var out, why bytes.Buffer
	const ask = `{"do":"token","name":"` + deskRecord + `","api":"https://127.0.0.1:1/api/v1/","token":"` + deskToken + `"}`
	code := answerOutside(strings.NewReader(ask), &out, &why)
	if os.Geteuid() == 0 {
		if code != 1 || out.Len() != 0 || why.Len() == 0 {
			t.Errorf("it asked as root: %d, %s", code, out.String())
		}
		return
	}
	if got := out.String(); code != 0 || got != outsideReady+`{"why":"down"}`+"\n" {
		t.Errorf("%d, %s, %s", code, got, why.String())
	}
	// Once it says that it is ready, no other process of its user can look into
	// it, and it can gain nothing.
	if err := unix.Prctl(unix.PR_SET_DUMPABLE, 1, 0, 0, 0); err != nil {
		t.Fatal(err)
	}
	ready := false
	answerOutside(strings.NewReader(ask), writerFunc(func(p []byte) (int, error) {
		if string(p) == outsideReady {
			dumps, err := unix.PrctlRetInt(unix.PR_GET_DUMPABLE, 0, 0, 0, 0)
			gains, err2 := unix.PrctlRetInt(unix.PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0)
			if ready = true; err != nil || err2 != nil || dumps != 0 || gains != 1 {
				t.Errorf("ready with dumpable %d, no new privileges %d (%v, %v)", dumps, gains, err, err2)
			}
		}
		return len(p), nil
	}), &why)
	if !ready {
		t.Error("it never said that it is ready")
	}
	for _, bad := range []string{``, `{}`, `{"do":"else"}`, `{"do":"token","name":"x.example.org","api":"http://127.0.0.1:1/","token":"a"}`,
		`{"do":"token","api":"https://127.0.0.1:1/","token":"a b"}`, `{"do":"token","api":"https://127.0.0.1:1/","token":"a","id":"b"}`,
		`{"do":"token","api":"https://127.0.0.1:1/","token":"a","roots":"/nowhere"}`, `{"do":"look","name":"gate.example.org"}`, `{"do":"token","api":"https://127.0.0.1:1/","token":"a","more":1}`} {
		out.Reset()
		why.Reset()
		if code := answerOutside(strings.NewReader(bad), &out, &why); code != 1 || out.String() != outsideReady {
			t.Errorf("%s: %d, %s", bad, code, out.String())
		}
	}
}

// TestNothingPastedShowsOnTheTerminal: the secret, and whatever is pasted where
// it belongs or in its place, is read with the terminal's echo off.
func TestNothingPastedShowsOnTheTerminal(t *testing.T) {
	term, person := pty(t)
	was := os.Stdin
	os.Stdin = term
	t.Cleanup(func() { os.Stdin = was })
	in := newConsole()
	defer in.close()
	d := newDesk(t)
	d.guide.look = *d.look.Look
	prompts := make(chan string, 16)
	d.guide.w = writerFunc(func(p []byte) (int, error) {
		if s := string(p); strings.Contains(s, "Paste ") {
			prompts <- s
		}
		return len(p), nil
	})
	d.guide.hidden = func(prompt string) (string, error) { return in.hidden(d.guide.w, prompt) }
	done := make(chan error, 1)
	go func() {
		id, token, err := d.guide.token()
		if err == nil && (id != deskID || token != deskToken) {
			err = fmt.Errorf("it took %q", id)
		}
		done <- err
	}()
	policies := func() { d.desec.SetPolicies(nil) }
	for i, typed := range []string{deskPage, deskToken, deskToken, deskPage} {
		select {
		case <-prompts:
		case <-time.After(5 * time.Second):
			t.Fatalf("no prompt %d", i)
		}
		if i == 3 {
			policies = func() {
				d.desec.SetPolicies(desectest.Narrow("example.org", "_acme-challenge.gate"))
			}
		}
		policies()
		if _, err := person.WriteString(typed + "\n"); err != nil {
			t.Fatal(err)
		}
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("it did not end")
	}
	if err := person.SetReadDeadline(time.Now().Add(300 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	shown, _ := io.ReadAll(person)
	if s := string(shown); strings.Contains(s, deskToken[:6]) || strings.Contains(s, deskID[:8]) {
		t.Errorf("the terminal showed %q", s)
	}
}
