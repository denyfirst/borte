package github

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/denyfirst/borte/internal/outside"
	"github.com/denyfirst/borte/internal/pages/pagestest"
	"github.com/denyfirst/borte/internal/sshsig"
	"github.com/denyfirst/borte/internal/sshsig/sshsigtest"
	"github.com/denyfirst/borte/internal/updates"
)

// A proxy in the environment would carry every request elsewhere. Nothing
// here goes to it.
func TestMain(m *testing.M) {
	for _, name := range []string{"HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "ALL_PROXY"} {
		_ = os.Setenv(name, "http://proxy.example.org:3128")
	}
	os.Exit(m.Run())
}

const (
	store  = "release-assets.githubusercontent.com"
	older  = "objects.githubusercontent.com"
	folder = "/denyfirst/borte/releases/"
	latest = folder + "latest/download/SHA256SUMS"
	listAt = folder + "download/v0.2.0/SHA256SUMS"
	sigAt  = folder + "download/v0.2.0/SHA256SUMS.sig"
)

func listOf(v string) string {
	hash := strings.Repeat("0a", 32)
	return hash + "  BUILD\n" + hash + "  borte_" + v + "_linux_amd64.tar.gz\n" + hash + "  borte_" + v + "_linux_arm64.tar.gz\n"
}

// hub is a GitHub of the tests' own: one server that has a certificate for
// each of the names, and answers by the name and path it is asked for.
type hub struct {
	at     string
	public ed25519.PublicKey

	mu     sync.Mutex
	pages  map[string]http.HandlerFunc
	asked  []string
	odd    []string // what was in a request that has no place there
	dialed []string
}

// sends answers with another address, and gives a file.
func sends(to string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Location", to)
		w.WriteHeader(http.StatusFound)
	}
}

func gives(body string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, body) }
}

func says(code int) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(code) }
}

// newHub has v0.2.0 as its newest release, signed by a key of its own.
func newHub(t *testing.T) *hub {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	list := listOf("v0.2.0")
	h := &hub{public: public, pages: map[string]http.HandlerFunc{
		host + latest:       sends("https://github.com" + listAt),
		host + listAt:       sends("https://" + store + "/one?sig=a%2Fb&se=2026"),
		host + sigAt:        sends("https://" + store + "/two?sig=c"),
		store + "/one":      gives(list),
		store + "/two":      gives(string(sshsigtest.Sign(private, updates.Namespace, []byte(list)))),
		"evil.example/one":  gives(list),
		"evil.example/sigs": gives(string(sshsigtest.Sign(private, updates.Namespace, []byte(list)))),
	}}
	h.at = h.listen(t, tls.VersionTLS13, host, store, older, "evil.example")
	return h
}

func (h *hub) listen(t *testing.T, most uint16, names ...string) string {
	t.Helper()
	certs := map[string]*tls.Certificate{}
	for _, name := range names {
		chain, key, _ := pagestest.Issue(t, name)
		c, err := tls.X509KeyPair(chain, key)
		if err != nil {
			t.Fatal(err)
		}
		certs[name] = &c
	}
	s := httptest.NewUnstartedServer(http.HandlerFunc(h.answer))
	s.EnableHTTP2 = true
	s.TLS = &tls.Config{MinVersion: tls.VersionTLS12, MaxVersion: most, GetCertificate: func(i *tls.ClientHelloInfo) (*tls.Certificate, error) {
		if c := certs[i.ServerName]; c != nil {
			return c, nil
		}
		return certs[names[0]], nil
	}}
	s.Config.ErrorLog = log.New(io.Discard, "", 0) // some tests want a handshake refused
	s.StartTLS()
	t.Cleanup(s.Close)
	return s.Listener.Addr().String()
}

func (h *hub) answer(w http.ResponseWriter, r *http.Request) {
	h.mu.Lock()
	h.asked = append(h.asked, r.Method+" "+r.Host+r.URL.String())
	if n, err := io.Copy(io.Discard, r.Body); n != 0 || err != nil {
		h.odd = append(h.odd, "a body")
	}
	for name, value := range r.Header {
		if name != "User-Agent" || !reflect.DeepEqual(value, []string{"borte"}) {
			h.odd = append(h.odd, fmt.Sprintf("%s: %s", name, value))
		}
	}
	if r.TLS == nil || r.TLS.Version != tls.VersionTLS13 {
		h.odd = append(h.odd, "no TLS 1.3")
	}
	page := h.pages[r.Host+r.URL.Path]
	h.mu.Unlock()
	if page == nil {
		page = says(http.StatusNotFound)
	}
	page(w, r)
}

func (h *hub) put(at string, page http.HandlerFunc) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.pages[at] = page
}

func (h *hub) seen() (asked, odd, dialed []string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return slices.Clone(h.asked), slices.Clone(h.odd), slices.Clone(h.dialed)
}

// asker reaches the hub for every name.
func (h *hub) asker() *Asker {
	return &Asker{roots: pagestest.Roots(), wait: lookWait,
		read: func(release string, list, signature []byte) updates.Answer {
			return updates.ReadBy(h.public, release, list, signature)
		},
		dial: func(ctx context.Context, name string, port uint16, most int) (net.Conn, error) {
			h.mu.Lock()
			h.dialed = append(h.dialed, fmt.Sprintf("%s:%d", name, port))
			h.mu.Unlock()
			var d net.Dialer
			c, err := d.DialContext(ctx, "tcp", h.at)
			if err != nil {
				return nil, err
			}
			return outside.Bound(c, most), nil
		}}
}

var found = updates.Answer{Result: updates.Found, Release: "v0.2.0"}

// GitHub hears which files are wanted, and nothing of the gate: not its
// release, not its name, no cookie, not even which address sent it on.
func TestTheNewestReleaseIsFoundAndNothingIsSaid(t *testing.T) {
	h := newHub(t)
	if got := h.asker().Newest(t.Context()); got != found {
		t.Fatalf("%+v", got)
	}
	asked, odd, dialed := h.seen()
	want := []string{
		"GET github.com" + latest, "GET github.com" + listAt, "GET " + store + "/one?sig=a%2Fb&se=2026",
		"GET github.com" + sigAt, "GET " + store + "/two?sig=c",
	}
	if !slices.Equal(asked, want) {
		t.Errorf("it asked\n%s", strings.Join(asked, "\n"))
	}
	if len(odd) != 0 {
		t.Errorf("a request holds %q", odd)
	}
	slices.Sort(dialed)
	if dialed = slices.Compact(dialed); !slices.Equal(dialed, []string{"github.com:443", store + ":443"}) {
		t.Errorf("it connected to %q", dialed)
	}
	// The files may be with GitHub itself, or in its older store.
	list, sig := h.pages[store+"/one"], h.pages[store+"/two"]
	h.put(host+listAt, list)
	h.put(host+sigAt, sends("https://"+older+"/three"))
	h.put(older+"/three", sig)
	if got := h.asker().Newest(t.Context()); got != found {
		t.Errorf("from elsewhere at GitHub: %+v", got)
	}
}

func TestWhatGitHubAnswersInstead(t *testing.T) {
	big := strings.Repeat("x", updates.MaxList+1)
	for name, c := range map[string]struct {
		at   string
		page http.HandlerFunc
		want updates.Result
	}{
		"no release":              {host + latest, says(404), updates.NoRelease},
		"out of order":            {host + latest, says(500), updates.Unreachable},
		"away for a while":        {host + latest, says(503), updates.Unreachable},
		"asked too often":         {host + latest, says(429), updates.Unreachable},
		"forbidden":               {host + latest, says(403), updates.Odd},
		"a file at once":          {host + latest, gives(listOf("v0.2.0")), updates.Odd},
		"sent on to nowhere":      {host + latest, says(302), updates.Odd},
		"a candidate":             {host + latest, sends("https://github.com" + folder + "download/v0.3.0-rc1/SHA256SUMS"), updates.Odd},
		"no release's name":       {host + latest, sends("https://github.com" + folder + "download/latest/SHA256SUMS"), updates.Odd},
		"a longer name":           {host + latest, sends("https://github.com" + folder + "download/v0.2.0/x/SHA256SUMS"), updates.Odd},
		"a name with an end":      {host + latest, sends("https://github.com" + folder + "download/v0.2.0%0a/SHA256SUMS"), updates.Odd},
		"another product":         {host + latest, sends("https://github.com/denyfirst/porch/releases/download/v0.2.0/SHA256SUMS"), updates.Odd},
		"another file":            {host + latest, sends("https://github.com" + sigAt), updates.Odd},
		"with something after it": {host + latest, sends("https://github.com" + listAt + "?x=y"), updates.Odd},
		"a release's folder":      {host + latest, sends("https://github.com" + folder + "download/v0.2.0"), updates.Odd},
		"an address and a file": {host + latest, func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Location", "https://github.com"+listAt)
			_, _ = io.WriteString(w, listOf("v0.2.0"))
		}, updates.Odd},
		"a release elsewhere":              {host + latest, sends("https://evil.example" + listAt), updates.Odd},
		"a release without TLS":            {host + latest, sends("http://github.com" + listAt), updates.Odd},
		"a release at another port":        {host + latest, sends("https://github.com:8443" + listAt), updates.Odd},
		"a list elsewhere":                 {host + listAt, sends("https://evil.example/one"), updates.Odd},
		"a list without TLS":               {host + listAt, sends("http://" + store + "/one"), updates.Odd},
		"a list at another port":           {host + listAt, sends("https://" + store + ":8443/one"), updates.Odd},
		"a list with a user":               {host + listAt, sends("https://a:b@" + store + "/one"), updates.Odd},
		"a list back at GitHub":            {host + listAt, sends("https://github.com" + latest), updates.Odd},
		"a store that sends on":            {store + "/one", sends("https://" + store + "/one"), updates.Odd},
		"a store that is away":             {store + "/one", says(503), updates.Unreachable},
		"a release without a list":         {host + listAt, says(404), updates.NotSigned},
		"a list the store lost":            {store + "/one", says(404), updates.NotSigned},
		"a release without a signature":    {host + sigAt, says(404), updates.NotSigned},
		"a signature elsewhere":            {host + sigAt, sends("https://evil.example/sigs"), updates.Odd},
		"another list":                     {store + "/one", gives(listOf("v0.3.0")), updates.NotSigned},
		"another signature":                {store + "/two", gives("-----BEGIN SSH SIGNATURE-----\n-----END SSH SIGNATURE-----\n"), updates.NotSigned},
		"an empty list":                    {store + "/one", gives(""), updates.NotSigned},
		"a list without end":               {store + "/one", gives(big), updates.Odd},
		"a signature without end":          {store + "/two", gives(big[:sshsig.MaxArmored+1]), updates.Odd},
		"the same list as another release": {host + latest, sends("https://github.com" + folder + "download/v0.3.0/SHA256SUMS"), updates.NotSigned},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := newHub(t)
			h.put(host+folder+"download/v0.3.0/SHA256SUMS", h.pages[host+listAt])
			h.put(host+folder+"download/v0.3.0/SHA256SUMS.sig", h.pages[host+sigAt])
			h.put(c.at, c.page)
			if got := h.asker().Newest(t.Context()); got != (updates.Answer{Result: c.want}) {
				t.Errorf("%+v, not %d", got, c.want)
			}
			_, _, dialed := h.seen()
			for _, d := range dialed {
				if d != "github.com:443" && d != store+":443" {
					t.Errorf("it connected to %s", d)
				}
			}
		})
	}
}

// The way out is to three names on one port, whatever an address says.
func TestNothingElseIsConnectedTo(t *testing.T) {
	h := newHub(t)
	a := h.asker()
	for _, at := range []string{"evil.example:443", "github.com:80", "github.com:8443", "github.com.evil.example:443", "www.github.com:443", "github.com", ":443", "127.0.0.1:443", ""} {
		if c, err := a.connect(t.Context(), "tcp", at); err != errElsewhere {
			t.Errorf("%q: %v, %v", at, c, err)
		}
	}
	for _, at := range []string{"github.com:443", store + ":443", older + ":443"} {
		c, err := a.connect(t.Context(), "tcp", at)
		if err != nil {
			t.Errorf("%s: %v", at, err)
			continue
		}
		c.Close()
	}
	// And the real one goes to the internet alone.
	if _, err := New().dial(t.Context(), "localhost", 443, 1); !errors.Is(err, outside.ErrInside) {
		t.Errorf("a name that leads inside: %v", err)
	}
}

func TestWhatAnswersHasToBeGitHub(t *testing.T) {
	h := newHub(t)
	h.at = h.listen(t, tls.VersionTLS13, "evil.example")
	if got := h.asker().Newest(t.Context()); got.Result != updates.Untrusted {
		t.Errorf("another name's certificate: %+v", got)
	}
	h = newHub(t)
	a := h.asker()
	a.roots = nil // the system's, which do not know the tests' authority
	if got := a.Newest(t.Context()); got.Result != updates.Untrusted {
		t.Errorf("an unknown authority's certificate: %+v", got)
	}
	h.at = h.listen(t, tls.VersionTLS12, host)
	if got := h.asker().Newest(t.Context()); got.Result != updates.Unreachable {
		t.Errorf("TLS 1.2: %+v", got)
	}
	if asked, _, _ := h.seen(); len(asked) != 0 {
		t.Errorf("it was asked %q", asked)
	}
}

func TestWhyGitHubIsNotReached(t *testing.T) {
	for why, want := range map[error]updates.Result{
		&net.DNSError{Name: host, IsNotFound: true}: updates.NoName,
		&net.DNSError{Name: host, IsTimeout: true}:  updates.NoName,
		&net.OpError{Err: outside.ErrInside}:        updates.Inside,
		&net.OpError{Err: errors.New("refused")}:    updates.Unreachable,
		context.DeadlineExceeded:                    updates.Unreachable,
	} {
		a := New()
		a.dial = func(context.Context, string, uint16, int) (net.Conn, error) { return nil, why }
		if got := a.Newest(t.Context()); got != (updates.Answer{Result: want}) {
			t.Errorf("%v: %+v", why, got)
		}
	}
}

// Somebody in GitHub's place can neither fill the memory nor hold the look.
func TestAnAnswerWithoutEndIsCutOff(t *testing.T) {
	line := strings.Repeat("x", 1<<10)
	on := func(each func(w http.ResponseWriter)) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			for r.Context().Err() == nil {
				each(w)
			}
		}
	}
	for name, c := range map[string]struct {
		at   string
		page http.HandlerFunc
		want []updates.Result
	}{
		"a list": {store + "/one", on(func(w http.ResponseWriter) { _, _ = io.WriteString(w, line) }), []updates.Result{updates.Odd}},
		"headers": {host + latest, func(w http.ResponseWriter, _ *http.Request) {
			for i := range 100 { // more than headers may take, and less than a connection
				w.Header().Set(fmt.Sprintf("X-%d", i), line)
			}
			w.WriteHeader(404)
		}, []updates.Result{updates.Unreachable}},
		"a list, drop by drop": {store + "/one", on(func(w http.ResponseWriter) {
			_, _ = io.WriteString(w, "x")
			_ = http.NewResponseController(w).Flush()
			time.Sleep(20 * time.Millisecond)
		}), []updates.Result{updates.Unreachable}},
		"nothing": {host + latest, func(_ http.ResponseWriter, r *http.Request) { <-r.Context().Done() }, []updates.Result{updates.Unreachable}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := newHub(t)
			h.put(c.at, c.page)
			a := h.asker()
			a.wait = 2 * time.Second
			began := time.Now()
			if got := a.Newest(t.Context()); got.Release != "" || !slices.Contains(c.want, got.Result) {
				t.Errorf("%+v", got)
			}
			if took := time.Since(began); took > 10*time.Second {
				t.Errorf("it took %v", took)
			}
		})
	}
}

// The bound on a connection holds for all that comes over it, not only for
// the files that are read.
func TestAConnectionIsHeardToABound(t *testing.T) {
	h := newHub(t)
	most := map[string]int{}
	a := h.asker()
	dial := a.dial
	a.dial = func(ctx context.Context, name string, port uint16, bound int) (net.Conn, error) {
		h.mu.Lock()
		most[name] = bound
		h.mu.Unlock()
		return dial(ctx, name, port, 1<<10) // less than a handshake
	}
	if got := a.Newest(t.Context()); got.Result != updates.Odd {
		t.Errorf("%+v", got)
	}
	if !maps.Equal(most, map[string]int{host: maxHeard}) {
		t.Errorf("the bounds were %v", most)
	}
}
