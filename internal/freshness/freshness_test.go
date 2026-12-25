package freshness

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"testing/fstest"
)

func TestPinsFromTheRepository(t *testing.T) {
	pins, err := Pins(os.DirFS("../.."))
	if err != nil {
		t.Fatal(err)
	}
	found := map[string]Pin{}
	for _, p := range pins {
		check := plainVersion
		if p.Source == GoModule && p.File == goModFile {
			check = moduleVersion // untagged modules such as wgctrl pin pseudo-versions
		}
		if _, err := check(p.Version); err != nil {
			t.Fatalf("%s: %v", p.Name, err)
		}
		found[p.Name] = p
	}
	for _, name := range []string{"Go", "staticcheck", "gosec", "govulncheck", "actionlint", "pebble", "pebble-challtestsrv"} {
		if _, ok := found[name]; !ok {
			t.Errorf("the check no longer watches %s", name)
		}
	}
	if got := found["staticcheck"].Key; got != "honnef.co/go/tools" {
		t.Errorf("staticcheck is looked up as %q, want its module", got)
	}
	// The certificate lab's CA and DNS server are one module.
	for _, name := range []string{"pebble", "pebble-challtestsrv"} {
		if got := found[name].Key; got != "github.com/letsencrypt/pebble/v2" {
			t.Errorf("%s is looked up as %q, want its module", name, got)
		}
	}
}

func repo() fstest.MapFS {
	return fstest.MapFS{
		"go.mod": {Data: []byte("module example\n\ngo 1.27.4\n\nrequire golang.org/x/sys v0.50.0\n\nrequire (\n" +
			"\tgolang.org/x/crypto v0.59.0\n\n\t// a comment\n\tgolang.org/x/text v0.44.0 // indirect\n)\n\n" +
			"exclude golang.org/x/net v0.1.0\n")},
		".github/workflows/ci.yml": {Data: []byte("          # `go install tool@version` reads the tool's go.mod\n" +
			"          go install honnef.co/go/tools/cmd/staticcheck@v0.8.2\n" +
			"          go install golang.org/x/vuln/cmd/govulncheck@v1.9.0\n")},
		".github/workflows/security-watch.yml": {Data: []byte("          go install golang.org/x/vuln/cmd/govulncheck@v1.9.0\n")},
	}
}

func TestPinsRefuseAFileWhoseFormatChanged(t *testing.T) {
	pins, err := Pins(repo())
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, p := range pins {
		names = append(names, p.Name+"@"+p.Version)
	}
	if got := strings.Join(names, " "); got != "Go@1.27.4 golang.org/x/sys@0.50.0 golang.org/x/crypto@0.59.0 staticcheck@0.8.2 govulncheck@1.9.0" {
		t.Fatalf("pins: %s", got)
	}
	for name, change := range map[string]func(fstest.MapFS){
		"no go line": func(f fstest.MapFS) {
			f["go.mod"].Data = bytes.Replace(f["go.mod"].Data, []byte("go 1.27.4\n"), nil, 1)
		},
		"two go lines": func(f fstest.MapFS) {
			f["go.mod"].Data = append(f["go.mod"].Data, "go 1.27.5\n"...)
		},
		"pre-release requirement": func(f fstest.MapFS) {
			f["go.mod"].Data = bytes.Replace(f["go.mod"].Data, []byte("v0.59.0"), []byte("v0.60.0-rc.1"), 1)
		},
		"unreadable requirement": func(f fstest.MapFS) {
			f["go.mod"].Data = bytes.Replace(f["go.mod"].Data, []byte("\tgolang.org/x/crypto v0.59.0"), []byte("\tgolang.org/x/crypto"), 1)
		},
		"ci workflow gone": func(f fstest.MapFS) { delete(f, ".github/workflows/ci.yml") },
		"no tool in ci": func(f fstest.MapFS) {
			f[".github/workflows/ci.yml"].Data = []byte("          # go install nothing@v1.0.0\n")
		},
		"a tool pinned twice differently": func(f fstest.MapFS) {
			f[".github/workflows/security-watch.yml"].Data = []byte("          go install golang.org/x/vuln/cmd/govulncheck@v1.8.0\n")
		},
		"the release build's tool pinned differently": func(f fstest.MapFS) {
			f[".github/workflows/build-release.yml"] = &fstest.MapFile{Data: []byte("          go install golang.org/x/vuln/cmd/govulncheck@v1.8.0\n")}
		},
		"a tool pinned differently in a workflow added later": func(f fstest.MapFS) {
			f[".github/workflows/later.yml"] = &fstest.MapFile{Data: []byte("          go install golang.org/x/vuln/cmd/govulncheck@v1.8.0\n")}
		},
		"pre-release tool": func(f fstest.MapFS) {
			f[".github/workflows/ci.yml"].Data = bytes.Replace(f[".github/workflows/ci.yml"].Data, []byte("@v0.8.2"), []byte("@v0.9.0-rc.1"), 1)
		},
	} {
		f := repo()
		change(f)
		if _, err := Pins(f); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestOlderComparesNumbersNotText(t *testing.T) {
	for _, c := range []struct {
		a, b  string
		older bool
	}{
		{"1.9", "1.10", true}, {"1.10", "1.9", false}, {"1.27.4", "1.27.4", false},
		{"3.33", "3.33.1", true}, {"3.33.1", "3.33", false}, {"3.33.0", "3.33", false},
		{"0.8.2", "0.59.0", true}, {"2.30.0", "2.28.0", false},
	} {
		if got := Older(c.a, c.b); got != c.older {
			t.Errorf("Older(%s, %s) = %v", c.a, c.b, got)
		}
	}
}

func TestOlderOrdersPseudoVersions(t *testing.T) {
	const (
		dec24 = "0.0.0-20241231184526-a9ab2273dd10"
		jan25 = "0.0.0-20250101000000-bbbbbbbbbbbb"
		after = "1.2.4-0.20240101000000-abcdefabcdef" // a commit after v1.2.3
	)
	for _, c := range []struct {
		a, b  string
		older bool
	}{
		{dec24, jan25, true}, {jan25, dec24, false}, {dec24, dec24, false},
		{dec24, "0.1.0", true}, {"0.1.0", dec24, false}, // a first tag is newer than any untagged commit
		{after, "1.2.4", true}, {"1.2.4", after, false}, // the release comes after its pseudo-versions
		{"1.2.3", after, true}, {after, "1.2.3", false}, // and the pseudo-version after the tag it follows
	} {
		if got := Older(c.a, c.b); got != c.older {
			t.Errorf("Older(%s, %s) = %v", c.a, c.b, got)
		}
	}
}

func TestModuleVersionAcceptsOnlyPlainOrPseudoVersions(t *testing.T) {
	for raw, want := range map[string]string{
		"v0.59.0":                              "0.59.0",
		"v0.0.0-20241231184526-a9ab2273dd10":   "0.0.0-20241231184526-a9ab2273dd10",
		"v1.2.4-0.20240101000000-abcdefabcd":   "", // 10 hex digits: refused
		"v1.2.4-0.20240101000000-abcdefabcdef": "1.2.4-0.20240101000000-abcdefabcdef",
	} {
		got, err := moduleVersion(raw)
		if want == "" {
			if err == nil {
				t.Errorf("%q accepted as %q", raw, got)
			}
			continue
		}
		if err != nil || got != want {
			t.Errorf("%q: %q, %v; want %q", raw, got, err, want)
		}
	}
	for _, bad := range []string{
		"v1.2.3-rc.1", "v1.2.3-pre.0.20240101000000-abcdefabcdef", "v0.0.0-2024123118452-a9ab2273dd10",
		"v0.0.0-20241231184526-A9AB2273DD10", "v0.1.0-20241231184526-a9ab2273dd10", "v0.0.0-20241231184526-a9ab2273dd10+incompatible",
		"v0.0.0-20241231184526-a9ab2273dd10\n| x |", "v0.0.0-20241231184526-a9ab2273dd1](https://e.example)",
	} {
		if got, err := moduleVersion(bad); err == nil {
			t.Errorf("%q accepted as %q", bad, got)
		}
	}
	// The toolchain and tool pins stay on tags.
	if _, err := plainVersion("v0.0.0-20241231184526-a9ab2273dd10"); err == nil {
		t.Fatal("plainVersion accepted a pseudo-version")
	}
}

func TestPlainVersionRefusesEverythingElse(t *testing.T) {
	for _, ok := range []string{"go1.27.4", "v0.59.0", "3.33.1", "1.6", "v26.13.1"} {
		if _, err := plainVersion(ok); err != nil {
			t.Errorf("%q refused: %v", ok, err)
		}
	}
	for _, bad := range []string{"", "1", "v", "1.2.3-rc.1", "1.2.3+build", "1.2.3.4.5", "1.2.3\n| x |",
		"1.2.3](https://example.com)", "<script>", "1. 2", "１.２", "1234567.1"} {
		if _, err := plainVersion(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestEscapeModuleUsesTheProxyCaseEncoding(t *testing.T) {
	if got := escapeModule("github.com/BurntSushi/toml"); got != "github.com/!burnt!sushi/toml" {
		t.Fatal(got)
	}
}

func fakeUpstream(t *testing.T, answers map[string]string) Upstream {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, ok := answers[r.URL.EscapedPath()]
		if !ok {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	return Upstream{Client: srv.Client(), GoDL: srv.URL + "/dl", Proxy: srv.URL + "/proxy"}
}

func TestCheckAgainstAFakeUpstream(t *testing.T) {
	u := fakeUpstream(t, map[string]string{
		"/dl": `[{"version":"go1.28rc1","stable":false},{"version":"go1.26.12","stable":true},{"version":"go1.27.5","stable":true}]`,
		"/proxy/github.com/!burnt!sushi/toml/@latest":      `{"Version":"v1.6.0"}`,
		"/proxy/honnef.co/go/tools/@latest":                `{"Version":"v0.9.0"}`,
		"/proxy/golang.zx2c4.com/wireguard/wgctrl/@latest": `{"Version":"v0.0.0-20260301000000-cccccccccccc"}`,
	})
	pins := []Pin{
		{Name: "Go", Version: "1.27.4", Source: GoToolchain},
		{Name: "toml", Version: "1.6.0", Source: GoModule, Key: "github.com/BurntSushi/toml"},
		{Name: "staticcheck", Version: "0.8.2", Source: GoModule, Key: "honnef.co/go/tools"},
		{Name: "wgctrl", Version: "0.0.0-20241231184526-a9ab2273dd10", Source: GoModule, Key: "golang.zx2c4.com/wireguard/wgctrl"},
	}
	want := map[string]struct {
		newest string
		behind bool
	}{
		"Go": {"1.27.5", true}, "toml": {"1.6.0", false}, "staticcheck": {"0.9.0", true},
		"wgctrl": {"0.0.0-20260301000000-cccccccccccc", true},
	}
	for _, r := range Check(context.Background(), u, pins) {
		if r.Err != nil {
			t.Fatalf("%s: %v", r.Name, r.Err)
		}
		if w := want[r.Name]; r.Newest != w.newest || r.Behind() != w.behind {
			t.Errorf("%s: newest %s behind %v, want %s %v", r.Name, r.Newest, r.Behind(), w.newest, w.behind)
		}
	}
}

func TestUpstreamAnswersAreOnlyPlainVersions(t *testing.T) {
	hostile := []string{`"v1.2.3](https://example.com)"`, `"v1.2.3\n| injected |"`, `"<img src=x>"`, `""`, `null`, `42`}
	for _, answer := range hostile {
		u := fakeUpstream(t, map[string]string{"/proxy/example.com/tool/@latest": `{"Version":` + answer + `}`})
		results := Check(context.Background(), u, []Pin{{Name: "tool", File: "x", Version: "1.0.0", Source: GoModule, Key: "example.com/tool"}})
		if results[0].Err == nil {
			t.Errorf("%s accepted as %q", answer, results[0].Newest)
		}
		var report strings.Builder
		if err := Report(&report, results); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(report.String(), "example.com)") || strings.Contains(report.String(), "injected") ||
			strings.Contains(report.String(), "<img") || !strings.Contains(report.String(), "lookup failed") {
			t.Errorf("%s reached the report:\n%s", answer, report.String())
		}
	}
}

func TestUpstreamRefusesErrorsAndOversizedAnswers(t *testing.T) {
	// Each answer below is valid JSON with a plain version, so only the
	// status or size rule can refuse it. The oversized one is a complete
	// object padded with spaces: cut at the limit, it would still parse.
	answer := `{"Version":"v1.2.3"}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/proxy/big/@latest":
			_, _ = w.Write([]byte(answer + strings.Repeat(" ", maxAnswer)))
		case "/proxy/fits/@latest":
			_, _ = w.Write([]byte(answer + strings.Repeat(" ", maxAnswer-len(answer))))
		case "/proxy/error/@latest":
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(answer))
		case "/proxy/moved/@latest":
			w.WriteHeader(http.StatusNonAuthoritativeInfo)
			_, _ = w.Write([]byte(answer))
		}
	}))
	t.Cleanup(srv.Close)
	u := Upstream{Client: srv.Client(), Proxy: srv.URL + "/proxy"}
	for _, key := range []string{"big", "error", "moved"} {
		if v, err := u.Newest(context.Background(), Pin{Source: GoModule, Key: key}); err == nil {
			t.Errorf("%s: accepted %q", key, v)
		}
	}
	if v, err := u.Newest(context.Background(), Pin{Source: GoModule, Key: "fits"}); err != nil || v != "1.2.3" {
		t.Errorf("an answer of exactly the limit: %q, %v", v, err)
	}
}

func TestReportMarksOnlyBehindPins(t *testing.T) {
	var out strings.Builder
	err := Report(&out, []Result{
		{Pin: Pin{Name: "a", File: "f", Version: "1.2.3"}, Newest: "1.2.3"},
		{Pin: Pin{Name: "b", File: "f", Version: "1.2.3"}, Newest: "1.3.0"},
		{Pin: Pin{Name: "c", File: "f", Version: "1.2.3"}, Newest: "1.2.0"},
		{Pin: Pin{Name: "d", File: "f", Version: "1.2.3"}, Err: context.DeadlineExceeded},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range []string{
		"| a | `f` | 1.2.3 | 1.2.3 | current |",
		"| b | `f` | 1.2.3 | 1.3.0 | **behind** |",
		"| c | `f` | 1.2.3 | 1.2.0 | newer than upstream |",
		"| d | `f` | 1.2.3 | ? | lookup failed |",
	} {
		if !strings.Contains(out.String(), line+"\n") {
			t.Errorf("missing %q in\n%s", line, out.String())
		}
	}
	if strings.Contains(out.String(), "deadline") {
		t.Error("error text reached the report")
	}
}
