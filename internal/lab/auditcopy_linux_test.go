package lab

import (
	"bufio"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/denyfirst/borte/internal/appcert"
	"github.com/denyfirst/borte/internal/audit"
	"github.com/denyfirst/borte/internal/auditsend"
	"github.com/denyfirst/borte/internal/install"
	"github.com/denyfirst/borte/internal/logserver"
)

// theLog is a copy of the audit log, from its page.
func theLog(t *testing.T, admin *phone) string {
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
	return log
}

// checked has a user who is not root check a copy of the audit log, as
// somebody on the log server does: what borte says, and how it ends.
func checked(t *testing.T, log string) (string, int) {
	t.Helper()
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

// copyIsWhole checks a copy of the audit log from its page: it is whole, and
// ends with the hash the page shows. With one word changed it is not, and the
// command ends with 1.
func copyIsWhole(t *testing.T, admin *phone) {
	t.Helper()
	log := theLog(t, admin)
	said, code := checked(t, log)
	last := regexp.MustCompile(`\nRecord [0-9,]+ is ([0-9a-f ]+ … [0-9a-f]+)\. `).FindStringSubmatch(said)
	if code != 0 || !strings.Contains(said, " are all there and whole, from ") || last == nil {
		t.Fatalf("borte audit --check ends with %d for a whole copy:\n%s", code, said)
	}
	admin.find(t, "/audit", "("+regexp.QuoteMeta(last[1])+")")
	if said, code := checked(t, strings.Replace(log, `"actor":"root"`, `"actor":"Rauf"`, 1)); code != 1 || !strings.Contains(said, " was changed after it was written. It is line ") {
		t.Errorf("borte audit --check ends with %d for a changed copy:\n%s", code, said)
	}
}

// off holds service to not running, and each of its units to not running and
// not starting at a boot: root turns those on, and nobody else.
func off(t *testing.T, service string, sockets ...string) {
	t.Helper()
	is := func(what, unit string) bool {
		return exec.Command("systemctl", what, "--quiet", unit).Run() == nil // #nosec G204 -- Borte's own units.
	}
	for _, unit := range append(sockets, service+".service") {
		if is("is-active", unit) {
			t.Errorf("%s runs, and nobody asked for it", unit)
		}
	}
	for _, unit := range sockets {
		if is("is-enabled", unit) {
			t.Errorf("%s starts at a boot, and nobody asked for it", unit)
		}
	}
}

// logServer is a log server in the office, held to its certificate's SHA-256
// as root would who said yes to it. What a gate sent comes through the
// channel, one line for each message, once the gate ended the connection.
func (s *site) logServer(t *testing.T) (logserver.Server, <-chan []string) {
	t.Helper()
	_, files := certificates(t, "logs.example.org")
	pair, err := tls.LoadX509KeyPair(files[0][0], files[0][1])
	if err != nil {
		t.Fatal(err)
	}
	text, err := os.ReadFile(files[0][0])
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(text)
	where := logserver.Server{At: netip.AddrPortFrom(host1, logserver.Port), Name: "logs.example.org",
		Cert: appcert.Cert{SHA256: sha256.Sum256(block.Bytes), Until: time.Now().AddDate(0, 0, 60).Unix()}}
	var l net.Listener
	if err := s.office.in(func() (err error) { l, err = net.Listen("tcp4", where.At.String()); return err }); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	got := make(chan []string, 16)
	take := func(c net.Conn) (lines []string) {
		defer c.Close() // which ends TLS
		_ = c.SetDeadline(time.Now().Add(20 * time.Second))
		in := bufio.NewReader(c)
		for {
			size, err := in.ReadString(' ')
			n, bad := strconv.Atoi(strings.TrimSuffix(size, " "))
			if err != nil || bad != nil || n > 2048 {
				return lines
			}
			b := make([]byte, n)
			if _, err := io.ReadFull(in, b); err != nil {
				return lines
			}
			lines = append(lines, string(b)+"\n")
		}
	}
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			got <- take(tls.Server(c, &tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS13}))
		}
	}()
	return where, got
}

// copyIsSent has borte-log send this gate's audit log to a log server in the
// office ([ADR 0018]), as borted asks for it, and leaves it on. borte-log and
// systemd are the gate's own; the test writes root's file, and asks as borted.
//
// [ADR 0018]: https://github.com/denyfirst/borte/blob/main/docs/adr/0018-a-copy-of-the-audit-log.md
func (s *site) copyIsSent(t *testing.T, admin *phone) {
	t.Helper()
	const service, socket = "borte-log.service", "borte-log.socket"
	systemctl := func(args ...string) error {
		if said, err := exec.Command("systemctl", args...).CombinedOutput(); err != nil { // #nosec G204 -- the test's own words.
			return errors.New(strings.Join(args, " ") + ": " + strings.TrimSpace(string(said)))
		}
		return nil
	}
	show := func(property string) string {
		out, err := exec.Command("systemctl", "show", "--value", "-p", property, service).Output() // #nosec G204 -- as above.
		if err != nil {
			t.Fatal(err)
		}
		return strings.TrimSpace(string(out))
	}

	// A gate that was restored sends nowhere until root says where. Started
	// all the same, borte-log ends at once, and systemd leaves it at that.
	off(t, "borte-log", socket)
	if err := systemctl("start", service); err == nil {
		t.Error("borte-log runs without a log server")
	}
	if n, status := show("NRestarts"), show("ExecMainStatus"); n != "0" || status != "2" {
		t.Errorf("without a log server borte-log ended with %s, and was started again %s times", status, n)
	}

	where, got := s.logServer(t)
	names := func(server logserver.Server, reach string) {
		t.Helper()
		f, err := install.LogTo(server)
		if err != nil {
			t.Fatal(err)
		}
		text := strings.Replace(f.Content, "\nIPAddressAllow="+server.At.Addr().String()+"\n", "\nIPAddressAllow="+reach+"\n", 1)
		if err := errors.Join(os.MkdirAll(filepath.Dir(f.Path), 0o755), os.WriteFile(f.Path, []byte(text), 0o644), // #nosec G301 G306 -- as systemd's others are.
			systemctl("daemon-reload"), systemctl("stop", service), systemctl("enable", "--now", socket)); err != nil {
			t.Fatal(err)
		}
	}
	borted, err := user.Lookup("borted")
	if err != nil {
		t.Fatal(err)
	}
	uid, err1 := strconv.ParseUint(borted.Uid, 10, 32)
	gid, err2 := strconv.ParseUint(borted.Gid, 10, 32)
	if err := errors.Join(err1, err2); err != nil {
		t.Fatal(err)
	}
	asBorted := func(ask func(*auditsend.Client) error) error {
		return onThread(func() error {
			// The bare calls change this thread, which ends with the ask.
			// Those of package unix would change the whole test.
			for _, c := range [][2]uintptr{{unix.SYS_SETRESGID, uintptr(gid)}, {unix.SYS_SETRESUID, uintptr(uid)}} {
				if _, _, errno := unix.RawSyscall(c[0], c[1], c[1], c[1]); errno != 0 {
					return errno
				}
			}
			return ask(auditsend.NewClient(install.LogSocket, 0))
		})
	}
	var records []audit.Record
	for line := range strings.Lines(theLog(t, admin)) {
		if r, err := audit.ReadLine([]byte(line)); err == nil {
			records = append(records, r)
		}
	}
	slices.SortFunc(records, func(a, b audit.Record) int { return int(a.Seq) - int(b.Seq) }) // #nosec G115 -- a small log.
	records = records[:min(len(records), auditsend.MaxRecords)]
	last := records[len(records)-1]
	send := func(want logserver.Result) {
		t.Helper()
		if err := asBorted(func(c *auditsend.Client) error {
			r, err := c.Send(context.Background(), records)
			if err == nil && r != want {
				err = errors.New("it ended so: " + r.String())
			}
			return err
		}); err != nil {
			journal, _ := exec.Command("journalctl", "-u", "borte-log", "-n", "20", "--no-pager").Output()
			t.Errorf("sending %d records: %v, not: %s\n%s", len(records), err, want, journal)
		}
	}

	// systemd lets borte-log reach one address. Named another one there, it
	// does not get to the log server, which is there.
	names(where, "192.0.2.9")
	send(logserver.Unreachable)
	names(where, where.At.Addr().String())
	send(logserver.Arrived)
	select {
	case lines := <-got:
		if said, code := checked(t, strings.Join(lines, "")); len(lines) != len(records) || code != 0 || !strings.Contains(said, " are all there and whole, from ") {
			t.Errorf("of %d records %d came, and borte audit --check ends with %d:\n%s", len(records), len(lines), code, said)
		}
	case <-time.After(patience):
		t.Error("the log server got nothing")
	}
	if err := asBorted(func(c *auditsend.Client) error {
		s, err := c.Where(context.Background())
		if err == nil && s != where {
			err = errors.New("it sends to " + s.String())
		}
		r, err2 := c.SendLast(context.Background(), last.Seq, last.Hash)
		if err2 == nil && r != logserver.Arrived {
			err2 = errors.New("the last record's number: " + r.String())
		}
		return errors.Join(err, err2)
	}); err != nil {
		t.Error(err)
	}
	select {
	case lines := <-got:
		if len(lines) != 1 || !strings.Contains(lines[0], string(audit.LastLine(last.Seq, last.Hash))) {
			t.Errorf("the log server got %q for the last record's number", lines)
		}
	case <-time.After(patience):
		t.Error("the log server did not get the last record's number")
	}
	// Nobody else has a record sent, not even root.
	if r, err := auditsend.NewClient(install.LogSocket, 0).Send(context.Background(), records[:1]); err == nil {
		t.Errorf("root had a record sent: %s", r)
	}

	// It runs as a user of its own that no file names, with no capability.
	pid := show("MainPID")
	status, err := os.ReadFile("/proc/" + pid + "/status")
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range []string{"CapEff:\t0000000000000000", "CapBnd:\t0000000000000000", "NoNewPrivs:\t1", "Seccomp:\t2"} {
		if !strings.Contains(string(status), "\n"+line+"\n") {
			t.Errorf("borte-log's process does not have %q:\n%s", line, status)
		}
	}
	runs := strings.Fields(match(t, string(status), `(?m)^Uid:\t(.*)$`))
	passwd, err := os.ReadFile("/etc/passwd")
	if err != nil || slices.Contains(runs, "0") || slices.Contains(runs, borted.Uid) || len(slices.Compact(runs)) != 1 || strings.Contains(string(passwd), "borte-log") {
		t.Errorf("borte-log runs as %v (%v)", runs, err)
	}
}
