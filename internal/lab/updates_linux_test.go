//go:build linux

package lab

import (
	"context"
	"crypto/ed25519"
	"net/http"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/denyfirst/borte/internal/install"
	"github.com/denyfirst/borte/internal/sshsig/sshsigtest"
	"github.com/denyfirst/borte/internal/updates"
)

// The names of GitHub's that borte-updates may ask.
const (
	gitHubName = "github.com"
	storeName  = "release-assets.githubusercontent.com"
	releasesAt = gitHubName + "/denyfirst/borte/releases/"
)

const updatesService = "borte-updates.service"

// hub is GitHub on the lab's internet. Until pages are put there it has no
// release of Borte's.
type hub struct {
	mu    sync.Mutex
	pages map[string]string // by name and path; one that begins with https:// is where whoever asks is sent
	asked []string
}

func (h *hub) ServeHTTP(out http.ResponseWriter, r *http.Request) {
	h.mu.Lock()
	page, there := h.pages[r.Host+r.URL.Path]
	h.asked = append(h.asked, r.Method+" "+r.Host+r.URL.Path)
	h.mu.Unlock()
	switch {
	case !there:
		http.NotFound(out, r)
	case strings.HasPrefix(page, "https://"):
		http.Redirect(out, r, page, http.StatusFound)
	default:
		_, _ = out.Write([]byte(page))
	}
}

func (h *hub) put(pages map[string]string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.pages = pages
}

// heard is what GitHub was asked since heard was asked last.
func (h *hub) heard() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := h.asked
	h.asked = nil
	return out
}

// isAsked has root look for a newer release on the gate ([ADR 0019]): systemd
// starts borte-updates for it, as its own user in its sandbox, GitHub is asked
// once however often root asks, and a list that denyfirst did not sign is no
// release. What a signed one gives is held by the unit tests of packages
// github and updates, and what root's command makes of it by cmd/borte's: no
// lab can sign with denyfirst's key. The gate runs release runs, which this
// GitHub never had.
//
// [ADR 0019]: https://github.com/denyfirst/borte/blob/main/docs/adr/0019-a-newer-release.md
func (h *hub) isAsked(t *testing.T, runs string) {
	t.Helper()
	asks := func(want updates.Answer, times int) {
		t.Helper()
		for range times {
			got, err := updates.NewClient(install.UpdatesSocket, 0).Newest(context.Background())
			if err != nil || got != want {
				journal, _ := exec.Command("journalctl", "-u", "borte-updates", "-n", "20", "--no-pager").Output()
				t.Fatalf("root hears %q %s (%v), not %q\n%s", got.Result, got.Release, err, want.Result, journal)
			}
		}
	}
	// rootReads has root type the command, which fails when root has to look.
	rootReads := func(want string) {
		t.Helper()
		out, err := exec.Command(program, "updates").CombinedOutput()
		if err == nil || string(out) != "   Asking GitHub\n\nborte: "+want+"\n" {
			t.Errorf("borte updates (%v):\n%s\nnot\n%s", err, out, want)
		}
	}
	if said, err := exec.Command("stat", "-c", "%U:%G %a", install.UpdatesSocket).Output(); err != nil || strings.TrimSpace(string(said)) != "root:borted 660" {
		t.Errorf("borte-updates' socket is %s (%v)", said, err)
	}
	h.heard()
	h.forgets(t) // the upgrade tried it, and nobody asked it since

	asks(updates.Answer{Result: updates.NoRelease}, 3)
	rootReads("GitHub has no release of Borte, and this gate runs " + runs + ". Either that one was taken back, or somebody keeps the newest from this gate. See the releases: https://github.com/denyfirst/borte/releases")
	h.heardOne(t)
	pid, err := exec.Command("systemctl", "show", "-P", "MainPID", updatesService).Output()
	if err != nil {
		t.Fatal(err)
	}
	status, err := os.ReadFile("/proc/" + strings.TrimSpace(string(pid)) + "/status") // #nosec G304 -- the kernel's.
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range []string{"CapEff:\t0000000000000000", "CapBnd:\t0000000000000000", "NoNewPrivs:\t1", "Seccomp:\t2"} {
		if !strings.Contains(string(status), "\n"+line+"\n") {
			t.Errorf("borte-updates' process does not have %q:\n%s", line, status)
		}
	}
	if said, err := exec.Command("ps", "-o", "user:20=", "-C", "borte-updates").Output(); err != nil || strings.TrimSpace(string(said)) != "borte-updates" {
		t.Errorf("borte-updates runs as %s (%v)", said, err)
	}

	// A release that somebody else signed.
	_, stranger, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	list := strings.Repeat("0", 64) + "  borte_v99.0.0_linux_amd64.tar.gz\n"
	h.put(map[string]string{
		releasesAt + "latest/download/SHA256SUMS":      "https://" + releasesAt + "download/v99.0.0/SHA256SUMS",
		releasesAt + "download/v99.0.0/SHA256SUMS":     "https://" + storeName + "/list",
		releasesAt + "download/v99.0.0/SHA256SUMS.sig": "https://" + storeName + "/signature",
		storeName + "/list":                            list,
		storeName + "/signature":                       string(sshsigtest.Sign(stranger, updates.Namespace, []byte(list))),
	})
	asks(updates.Answer{Result: updates.NoRelease}, 1) // within the minute
	if got := h.heard(); len(got) != 0 {
		t.Errorf("GitHub was asked again within a minute: %q", got)
	}
	h.forgets(t)
	asks(updates.Answer{Result: updates.NotSigned}, 2)
	rootReads("denyfirst did not sign what GitHub gave. Do not upgrade now: somebody may have changed the release there")
	h.heardOne(t, "GET "+releasesAt+"download/v99.0.0/SHA256SUMS", "GET "+storeName+"/list",
		"GET "+releasesAt+"download/v99.0.0/SHA256SUMS.sig", "GET "+storeName+"/signature")
	h.forgets(t) // nothing of the lab's is left in it
}

// forgets ends the borte-updates that runs, as the minutes without a question
// do. The next one knows of no look.
func (h *hub) forgets(t *testing.T) {
	t.Helper()
	if said, err := exec.Command("systemctl", "stop", updatesService).CombinedOutput(); err != nil {
		t.Fatalf("borte-updates does not stop: %v, %s", err, said)
	}
}

// heardOne says that GitHub was asked for one look since it was asked last:
// for its newest list, and then for what it was sent on to.
func (h *hub) heardOne(t *testing.T, more ...string) {
	t.Helper()
	if got, want := h.heard(), append([]string{"GET " + releasesAt + "latest/download/SHA256SUMS"}, more...); !slices.Equal(got, want) {
		t.Errorf("GitHub was asked %q, not %q", got, want)
	}
}

// isAskedFromThePage has the admin look for a newer release on the gate's page,
// after isAsked put a list there that denyfirst did not sign: Check now is one
// look by borted, and the switch another that comes back every day. The page
// follows both, the menu marks what they found, and only the switch stands in
// the audit log. Between them the gate, which runs release runs, is left as it
// was: it looks no more.
func (h *hub) isAskedFromThePage(t *testing.T, laptop *phone, runs string) {
	t.Helper()
	// shows waits until the look that was asked for has ended, and says that the
	// card is headed title, and the menu's mark, if one is expected, says mark.
	shows := func(title, mark string) {
		t.Helper()
		for deadline := time.Now().Add(patience); ; time.Sleep(200 * time.Millisecond) {
			_, page := laptop.open(t, "https://"+gateName+"/gate")
			if strings.Contains(page, "Borte is asking GitHub now.") && time.Now().Before(deadline) {
				continue
			}
			if !strings.Contains(page, "<h3>"+title) || !strings.Contains(page, `title="`+mark) {
				_, card, _ := strings.Cut(page, `id="updates"`)
				t.Fatalf("the page does not say %q and %q:\n%.3000s", title, mark, card)
			}
			return
		}
	}
	turns := func(to, now string) {
		t.Helper()
		laptop.must(t, "/api/updates/daily", map[string]string{"daily": to}, nil)
		if got := laptop.find(t, "/gate", `role="switch" aria-checked="([a-z]+)"`); got != now {
			t.Errorf("turned %s, the switch says %s", to, got)
		}
	}
	if got := laptop.find(t, "/gate", `Runs</dt><dd><span class="mono">([^<]+)<`); got != runs {
		t.Errorf("the page says that %s runs, not %s", got, runs)
	}
	shows("Nobody has looked for a newer Borte", "")
	h.heard()

	laptop.must(t, "/api/updates/look", map[string]string{}, nil)
	shows("Do not upgrade now", "Do not upgrade Borte now")
	h.heardOne(t, "GET "+releasesAt+"download/v99.0.0/SHA256SUMS", "GET "+storeName+"/list",
		"GET "+releasesAt+"download/v99.0.0/SHA256SUMS.sig", "GET "+storeName+"/signature")

	h.forgets(t)
	h.put(nil)
	turns("on", "true")
	shows(runs+" is no longer the newest on GitHub", "The updates need a look")
	h.heardOne(t)
	turns("off", "false")
	h.forgets(t)

	_, log := laptop.open(t, "https://"+gateName+"/audit")
	for what, want := range map[string]int{"had the gate look for a newer Borte every day.": 1, "ended the gate's daily look for a newer Borte.": 1} {
		if got := strings.Count(strings.ReplaceAll(log, "&#39;", "'"), what); got != want {
			t.Errorf("the audit log says %d times that somebody %s", got, what)
		}
	}
}
