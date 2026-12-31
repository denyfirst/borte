package lab

import (
	"bufio"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"errors"
	"io"
	"io/fs"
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
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/denyfirst/borte/internal/appcert"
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

const logsName = "logs.example.org"

// logs is a log server in the office.
type logs struct {
	where logserver.Server // held to its certificate's SHA-256, as root said yes to it

	mu  sync.Mutex
	got strings.Builder // one line for each message, as rsyslog's file has them
}

func (l *logs) file() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.got.String()
}

// logServer puts a log server in the office, where the gate finds it by its
// name until the test ends.
func (s *site) logServer(t *testing.T) *logs {
	t.Helper()
	_, files := certificates(t, logsName)
	pair, err := tls.LoadX509KeyPair(files[0][0], files[0][1])
	if err != nil {
		t.Fatal(err)
	}
	l := &logs{where: logserver.Server{At: netip.AddrPortFrom(host1, logserver.Port), Name: logsName,
		Cert: appcert.Cert{SHA256: sha256.Sum256(pair.Certificate[0]), Until: pair.Leaf.NotAfter.Unix()}}}
	var in net.Listener
	if err := s.office.in(func() (err error) { in, err = net.Listen("tcp4", l.where.At.String()); return err }); err != nil {
		t.Fatal(err)
	}
	hosts, err := os.ReadFile("/etc/hosts")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := errors.Join(in.Close(), os.WriteFile("/etc/hosts", hosts, 0o644)); err != nil { // #nosec G306 -- everybody reads it.
			t.Error(err)
		}
	})
	if err := os.WriteFile("/etc/hosts", []byte(string(hosts)+"\n"+host1.String()+" "+logsName+"\n"), 0o644); err != nil { // #nosec G306 -- as above.
		t.Fatal(err)
	}
	take := func(c net.Conn) {
		defer c.Close() // which ends TLS
		_ = c.SetDeadline(time.Now().Add(20 * time.Second))
		b := bufio.NewReader(c)
		for {
			size, err := b.ReadString(' ')
			n, bad := strconv.Atoi(strings.TrimSuffix(size, " "))
			if err != nil || bad != nil || n > 2048 {
				return
			}
			m := make([]byte, n)
			if _, err := io.ReadFull(b, m); err != nil {
				return
			}
			l.mu.Lock()
			l.got.WriteString(string(m) + "\n")
			l.mu.Unlock()
		}
	}
	go func() {
		for {
			c, err := in.Accept()
			if err != nil {
				return
			}
			take(tls.Server(c, &tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS13}))
		}
	}()
	return l
}

// whole waits until borte audit says that the log server has every record, and
// holds the server's own file to it. It returns the last record's number.
func (l *logs) whole(t *testing.T, when string) string {
	t.Helper()
	last := match(t, copyStands(t, when, "It has every record, up to "), `, up to ([0-9,]+)\. The last one arrived `)
	said, code := checked(t, l.file())
	if code != 0 || !strings.Contains(said, "Records 1 to ") || !strings.Contains(said, " are all there and whole, from ") || !strings.Contains(said, "\nRecord "+last+" is ") {
		t.Errorf("%s: the gate says that every record arrived, up to %s, and borte audit --check on the log server ends with %d:\n%s", when, last, code, said)
	}
	return last
}

// copyStands waits until borte audit says want, wherever its lines end.
func copyStands(t *testing.T, when, want string) (said string) {
	t.Helper()
	for deadline := time.Now().Add(time.Minute); time.Now().Before(deadline); time.Sleep(300 * time.Millisecond) {
		if said = strings.Join(strings.Fields(borte(t, "audit")), " "); strings.Contains(said, want) {
			return said
		}
	}
	journal, _ := exec.Command("journalctl", "-u", "borte-log", "-u", "borted", "-n", "20", "--no-pager").Output()
	t.Fatalf("%s: borte audit does not come to say %q:\n%s\n%s", when, want, said, journal)
	return ""
}

// copyShows waits until the audit log's page draws the log's copy as draw and
// says want of it, and holds the menu to marking the log only while nothing
// arrives.
func (p *phone) copyShows(t *testing.T, when, draw, want string) {
	t.Helper()
	page := ""
	for deadline := time.Now().Add(time.Minute); time.Now().Before(deadline); time.Sleep(300 * time.Millisecond) {
		var status int
		if status, page = p.open(t, "https://"+gateName+"/audit"); status != http.StatusOK {
			t.Fatalf("%s: the audit log's page: %d", when, status)
		}
		if strings.Contains(page, `<section class="card log-ends" data-copy="`+draw+`" aria-label=`) && strings.Contains(page, want) {
			if strings.Contains(page, ">: the audit log's copy does not arrive</span>") != (draw == "stopped") {
				t.Errorf("%s: the menu marks the log, or does not", when)
			}
			return
		}
	}
	t.Fatalf("%s: the audit log's page does not come to say %q:\n%s", when, want, tail(page))
}

func systemctl(args ...string) error {
	if said, err := exec.Command("systemctl", args...).CombinedOutput(); err != nil { // #nosec G204 -- the test's own words.
		return errors.New(strings.Join(args, " ") + ": " + strings.TrimSpace(string(said)))
	}
	return nil
}

// leads has root's file name l, as root's command writes it, with reach for
// the one address that systemd lets borte-log reach.
func (l *logs) leads(t *testing.T, reach string) {
	t.Helper()
	f, err := install.LogTo(l.where)
	if err != nil {
		t.Fatal(err)
	}
	text := strings.Replace(f.Content, "\nIPAddressAllow="+l.where.At.Addr().String()+"\n", "\nIPAddressAllow="+reach+"\n", 1)
	if err := errors.Join(os.MkdirAll(filepath.Dir(f.Path), 0o755), os.WriteFile(f.Path, []byte(text), 0o644), // #nosec G301 G306 -- as systemd's others are.
		systemctl("daemon-reload"), systemctl("enable", "--now", "borte-log.socket"), systemctl("restart", "borte-log.service")); err != nil {
		t.Fatal(err)
	}
}

// copyIsSent is root at the gate's terminal, who has the audit log go to a log
// server in the office ([ADR 0018]), ends that, and turns it on again. It goes
// on being sent.
//
// [ADR 0018]: https://github.com/denyfirst/borte/blob/main/docs/adr/0018-a-copy-of-the-audit-log.md
func (s *site) copyIsSent(t *testing.T, admin *phone) {
	t.Helper()
	const service, socket = "borte-log.service", "borte-log.socket"
	show := func(properties ...string) string {
		out, err := exec.Command("systemctl", "show", "-p", strings.Join(properties, ","), service).Output() // #nosec G204 -- one of three.
		if err != nil {
			t.Fatal(err)
		}
		return string(out)
	}

	// A gate that was restored sends nowhere until root says where. Started
	// all the same, borte-log ends at once, and systemd leaves it at that.
	off(t, "borte-log", socket)
	if said := borte(t, "audit"); !strings.HasPrefix(said, "There is no copy of the audit log on another machine.") {
		t.Errorf("without a copy borte audit says: %s", said)
	}
	admin.copyShows(t, "before", "none", `<h2 class="end-name">No copy elsewhere</h2>`)
	if err := systemctl("start", service); err == nil {
		t.Error("borte-log runs without a log server")
	}
	// Starting it opened its socket too. When borted asks there just now, systemd
	// starts borte-log for that once more, and that ends the same way.
	ended := ""
	for range 50 {
		if ended = show("ActiveState", "NRestarts", "ExecMainStatus"); strings.Contains(ended, "ActiveState=failed\n") {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	for _, want := range []string{"ActiveState=failed\n", "NRestarts=0\n", "ExecMainStatus=2\n"} {
		if !strings.Contains(ended, want) {
			t.Errorf("without a log server borte-log ended so: %s", ended)
		}
	}
	if err := systemctl("stop", socket); err != nil {
		t.Error(err)
	}
	_ = systemctl("reset-failed", service) // systemd may have forgotten it with its socket

	l := s.logServer(t)
	on := func(answer string) *terminal {
		t.Helper()
		c := types(t, "audit", "--to", logsName)
		shown := c.until("Type yes if they are the same: ")
		if sum := l.where.Cert.Fingerprint(); !strings.Contains(shown, logsName+" is "+host1.String()+". On port 6514 it shows this certificate:") ||
			!strings.Contains(shown, "    SHA-256   "+sum[:48]+"\n") || !strings.Contains(shown, "\n              "+sum[48:]+"\n") {
			t.Errorf("the terminal shows another certificate than the log server's, %s:\n%s", sum, shown)
		}
		c.answer(answer)
		return c
	}
	no := on("no")
	no.until("you did not type yes: nothing changed")
	<-no.over
	off(t, "borte-log", socket)
	yes := on("yes")
	yes.until(" records arrived")
	yes.until("The copy is on.")
	yes.done()
	l.whole(t, "turned on")
	admin.copyShows(t, "turned on", "on", `<h2 class="end-name">`+logsName+`</h2><p class="end-say">Has every record. The last one arrived <time `)
	admin.find(t, "/audit", `(<strong>Root</strong> turned on the audit log&#39;s copy, to `+regexp.QuoteMeta(logsName)+", "+regexp.QuoteMeta(host1.String())+` port 6514,)`)

	// systemd lets borte-log reach one address. With another one there it does
	// not get to the log server, which is there. What happens meanwhile waits,
	// and goes by itself once it can.
	before := l.file()
	l.leads(t, "192.0.2.9")
	theLog(t, admin) // which the audit log has, too
	copyStands(t, "with another address let through", logsName+" does not answer. Nothing is lost: ")
	admin.copyShows(t, "with another address let through", "stopped", `<p><strong>`+logsName+` does not answer.</strong> Nothing is lost: `)
	if l.file() != before {
		t.Error("borte-log reached an address that systemd does not let it reach")
	}
	l.leads(t, host1.String())
	last := l.whole(t, "with its address let through again")
	admin.copyShows(t, "with its address let through again", "on", `Has every record. The last one arrived <time `)
	if !strings.Contains(l.file(), `"action":"audit-download"`) {
		t.Errorf("up to record %s the log server has, and no download is among them", last)
	}

	// Nobody but borted has a record sent, not even root.
	if r, err := auditsend.NewClient(install.LogSocket, 0).SendLast(context.Background(), 1, [32]byte{1}); err == nil {
		t.Errorf("root had something sent: %s", r)
	}
	// It runs as a user of its own that no file names, with no capability.
	pid := match(t, show("MainPID"), `MainPID=(\d+)`)
	status, err := os.ReadFile("/proc/" + pid + "/status")
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range []string{"CapEff:\t0000000000000000", "CapBnd:\t0000000000000000", "NoNewPrivs:\t1", "Seccomp:\t2"} {
		if !strings.Contains(string(status), "\n"+line+"\n") {
			t.Errorf("borte-log's process does not have %q:\n%s", line, status)
		}
	}
	borted, err := user.Lookup("borted")
	if err != nil {
		t.Fatal(err)
	}
	runs := strings.Fields(match(t, string(status), `(?m)^Uid:\t(.*)$`))
	passwd, err := os.ReadFile("/etc/passwd")
	if err != nil || slices.Contains(runs, "0") || slices.Contains(runs, borted.Uid) || len(slices.Compact(runs)) != 1 || strings.Contains(string(passwd), "borte-log") {
		t.Errorf("borte-log runs as %v (%v)", runs, err)
	}

	// Root ends it, and nothing is left of it. Then it goes there again, whole.
	borte(t, "audit", "--off")
	off(t, "borte-log", socket)
	if _, err := os.Lstat(filepath.Dir(install.LogDropIn)); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("the folder of root's file stays: %v", err)
	}
	admin.find(t, "/audit", `(<strong>Root</strong> turned off the audit log&#39;s copy, which went to `+regexp.QuoteMeta(logsName)+`\.)`)
	admin.copyShows(t, "turned off", "none", `<h2 class="end-name">No copy elsewhere</h2>`)
	yes = on("yes")
	yes.until("The copy is on.")
	yes.done()
	l.whole(t, "turned on again")
}
