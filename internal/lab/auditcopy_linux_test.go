package lab

import (
	"errors"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"testing"
)

// copyIsWhole takes a copy of the audit log from its page and has a user who
// is not root check it, as somebody on the log server does: it is whole, and
// ends with the hash the page shows. With one word changed it is not, and the
// command ends with 1.
func copyIsWhole(t *testing.T, admin *phone) {
	t.Helper()
	r, err := http.NewRequest(http.MethodGet, "https://"+gateName+"/audit/download", nil)
	if err != nil {
		t.Fatal(err)
	}
	r.Header.Set("Sec-Fetch-Site", "same-origin")
	status, log := admin.send(t, r)
	if status != http.StatusOK || strings.Count(log, "\n") < 5 {
		t.Fatalf("the audit log's copy: %d\n%s", status, log)
	}
	check := func(log string) (string, int) {
		dir, err := os.MkdirTemp("/var/tmp", "borte-copy-")
		if err != nil {
			t.Fatal(err)
		}
		defer os.RemoveAll(dir)
		file := filepath.Join(dir, "borte.log")
		if err := errors.Join(os.Chmod(dir, 0o755), os.WriteFile(file, []byte(log), 0o644)); err != nil { // #nosec G302 G306 -- another user reads it.
			t.Fatal(err)
		}
		cmd := exec.Command(program, "audit", "--check", file) // #nosec G204 -- the gate's own program.
		cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 65534, Gid: 65534}}
		said, err := cmd.CombinedOutput()
		if err != nil && cmd.ProcessState == nil {
			t.Fatal(err)
		}
		return string(said), cmd.ProcessState.ExitCode()
	}
	said, code := check(log)
	last := regexp.MustCompile(`\nRecord [0-9,]+ is ([0-9a-f ]+ … [0-9a-f]+)\. `).FindStringSubmatch(said)
	if code != 0 || !strings.Contains(said, " are all there and whole, from ") || last == nil {
		t.Fatalf("borte audit --check ends with %d for a whole copy:\n%s", code, said)
	}
	admin.find(t, "/audit", "("+regexp.QuoteMeta(last[1])+")")
	if said, code := check(strings.Replace(log, `"actor":"root"`, `"actor":"Rauf"`, 1)); code != 1 || !strings.Contains(said, " was changed after it was written. It is line ") {
		t.Errorf("borte audit --check ends with %d for a changed copy:\n%s", code, said)
	}
}
