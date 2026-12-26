// Package freshness compares the versions Borte pins with the newest
// upstream releases, so a maintainer learns when a pin falls behind.
//
// Pins are read from the repository's own files; the newest releases come
// from fixed upstream endpoints. Only plain dotted version numbers are
// accepted from either side, and anything else fails the check instead of
// reaching the report, which a scheduled job may post as an issue. Nothing
// fetched is executed or stored.
package freshness

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Source says where the newest release of a pin is looked up.
type Source string

const (
	GoToolchain Source = "go.dev"
	GoModule    Source = "Go module proxy"
)

// Pin is one version the repository fixes.
type Pin struct {
	Name    string // shown in the report
	File    string // the repository file that pins it
	Version string // plain dotted numbers, without a "v" or "go" prefix
	Source  Source
	Key     string // the module path, for GoModule
}

var versionPattern = regexp.MustCompile(`^[0-9]{1,6}(\.[0-9]{1,6}){1,3}$`)

// plainVersion strips a "go" or "v" prefix and refuses anything that is not
// two to four dotted numbers: pre-releases, build tags, Markdown, newlines.
func plainVersion(raw string) (string, error) {
	v := strings.TrimPrefix(strings.TrimPrefix(raw, "go"), "v")
	if !versionPattern.MatchString(v) {
		if len(raw) > 40 {
			raw = raw[:40]
		}
		return "", fmt.Errorf("not a plain version: %q", raw)
	}
	return v, nil
}

// Go's two pseudo-version forms for a module without a tag, or for a commit
// after one: vX.0.0-yyyymmddhhmmss-commit and vX.Y.Z-0.yyyymmddhhmmss-commit,
// where vX.Y.Z is one past the last tag. Nothing else in a pre-release
// position is accepted.
var (
	pseudoUntagged = regexp.MustCompile(`^([0-9]{1,6})\.0\.0-([0-9]{14})-([0-9a-f]{12})$`)
	pseudoAfterTag = regexp.MustCompile(`^([0-9]{1,6})\.([0-9]{1,6})\.([0-9]{1,6})-0\.([0-9]{14})-([0-9a-f]{12})$`)
)

// moduleVersion is plainVersion that also accepts a Go pseudo-version, for
// modules that publish no tags (such as WireGuard's wgctrl). Tools and the
// Go toolchain stay on plainVersion: they are pinned to tags.
func moduleVersion(raw string) (string, error) {
	if v, err := plainVersion(raw); err == nil {
		return v, nil
	}
	v := strings.TrimPrefix(raw, "v")
	if pseudoUntagged.MatchString(v) || pseudoAfterTag.MatchString(v) {
		return v, nil
	}
	if len(raw) > 40 {
		raw = raw[:40]
	}
	return "", fmt.Errorf("not a plain or pseudo-version: %q", raw)
}

// parsedVersion is a version's numbers and, for a pseudo-version, the
// commit time that orders it before the numbers' own release.
type parsedVersion struct {
	parts  []string
	pseudo bool
	stamp  string
}

func parseVersion(v string) parsedVersion {
	if m := pseudoUntagged.FindStringSubmatch(v); m != nil {
		return parsedVersion{parts: []string{m[1], "0", "0"}, pseudo: true, stamp: m[2]}
	}
	if m := pseudoAfterTag.FindStringSubmatch(v); m != nil {
		return parsedVersion{parts: []string{m[1], m[2], m[3]}, pseudo: true, stamp: m[4]}
	}
	return parsedVersion{parts: strings.Split(v, ".")}
}

// Older reports whether version a is older than version b. Numbers are
// compared, not text, and a missing part counts as zero. A pseudo-version
// comes before the release its numbers name, and two pseudo-versions with
// the same numbers are ordered by commit time.
func Older(a, b string) bool {
	pa, pb := parseVersion(a), parseVersion(b)
	for i := range max(len(pa.parts), len(pb.parts)) {
		if x, y := versionPart(pa.parts, i), versionPart(pb.parts, i); x != y {
			return x < y
		}
	}
	switch {
	case pa.pseudo && pb.pseudo:
		return pa.stamp < pb.stamp // fixed-width digits: text order is time order
	case pa.pseudo != pb.pseudo:
		return pa.pseudo
	}
	return false
}

func versionPart(parts []string, i int) int {
	if i >= len(parts) {
		return 0
	}
	n, _ := strconv.Atoi(parts[i]) // plainVersion allows digits only
	return n
}

// The files whose pins are watched: go.mod and every workflow, so that one
// added later is watched too. CI's must exist and install at least one tool.
const (
	goModFile     = "go.mod"
	ciWorkflow    = ".github/workflows/ci.yml"
	workflowFiles = ".github/workflows/*"
)

var (
	goLine      = regexp.MustCompile(`(?m)^go (\S+)$`)
	requireLine = regexp.MustCompile(`^(\S+) (v\S+)$`)
	goInstall   = regexp.MustCompile(`(?m)^[ \t]*go install (\S+)@(v\S+)[ \t]*$`) // commands, not comments
)

// Pins reads every pinned version from the repository at root. A pin that
// disappears, or appears with two different versions, is an error, so the
// check cannot silently stop watching it.
func Pins(root fs.FS) ([]Pin, error) {
	var pins []Pin
	read := func(name string) (string, error) {
		b, err := fs.ReadFile(root, name)
		return string(b), err
	}

	mod, err := read(goModFile)
	if err != nil {
		return nil, err
	}
	goLines := goLine.FindAllStringSubmatch(mod, -1)
	if len(goLines) != 1 {
		return nil, fmt.Errorf("%s: want exactly one go line, found %d", goModFile, len(goLines))
	}
	goVersion, err := plainVersion(goLines[0][1])
	if err != nil {
		return nil, fmt.Errorf("%s: Go: %w", goModFile, err)
	}
	pins = append(pins, Pin{Name: "Go", File: goModFile, Version: goVersion, Source: GoToolchain, Key: "go"})

	// Direct requirements only: an indirect one follows whatever requires it,
	// and exclude or replace lines are not pins.
	inRequire := false
	for _, line := range strings.Split(mod, "\n") {
		line = strings.TrimRight(line, "\r")
		var entry string
		switch {
		case line == "require (":
			inRequire = true
			continue
		case inRequire && line == ")":
			inRequire = false
			continue
		case inRequire:
			entry = strings.TrimPrefix(line, "\t")
		case strings.HasPrefix(line, "require "):
			entry = strings.TrimPrefix(line, "require ")
		default:
			continue
		}
		entry = strings.TrimSpace(entry)
		if entry == "" || strings.HasPrefix(entry, "//") || strings.HasSuffix(entry, "// indirect") {
			continue
		}
		m := requireLine.FindStringSubmatch(entry)
		if m == nil {
			return nil, fmt.Errorf("%s: unreadable requirement %q", goModFile, entry)
		}
		v, err := moduleVersion(m[2])
		if err != nil {
			return nil, fmt.Errorf("%s: %s: %w", goModFile, m[1], err)
		}
		pins = append(pins, Pin{Name: m[1], File: goModFile, Version: v, Source: GoModule, Key: m[1]})
	}

	// CI's first: a tool pinned in a few files is listed under the first.
	files := []string{ciWorkflow}
	all, err := fs.Glob(root, workflowFiles)
	if err != nil {
		return nil, err
	}
	for _, file := range all {
		if file != ciWorkflow {
			files = append(files, file)
		}
	}
	tools := map[string]Pin{}
	for _, file := range files {
		text, err := read(file)
		if err != nil {
			return nil, err
		}
		installs := goInstall.FindAllStringSubmatch(text, -1)
		if file == ciWorkflow && len(installs) == 0 {
			return nil, fmt.Errorf("%s: no go install pin found; update the freshness check with the file", file)
		}
		for _, m := range installs {
			module := m[1]
			if i := strings.Index(module, "/cmd/"); i >= 0 {
				module = module[:i]
			}
			v, err := plainVersion(m[2])
			if err != nil {
				return nil, fmt.Errorf("%s: %s: %w", file, m[1], err)
			}
			name := path.Base(m[1])
			if seen, ok := tools[name]; ok {
				if seen.Version != v {
					return nil, fmt.Errorf("%s is pinned to %s in %s and %s in %s", name, seen.Version, seen.File, v, file)
				}
				continue
			}
			pin := Pin{Name: name, File: file, Version: v, Source: GoModule, Key: module}
			tools[name] = pin
			pins = append(pins, pin)
		}
	}
	return pins, nil
}

// Upstream holds the endpoints the check asks. DefaultUpstream gives the real
// ones; tests point them at a local server.
type Upstream struct {
	Client *http.Client
	GoDL   string // Go's list of current releases
	Proxy  string // Go module proxy
}

func DefaultUpstream() Upstream {
	return Upstream{
		Client: &http.Client{Timeout: 30 * time.Second},
		GoDL:   "https://go.dev/dl/?mode=json",
		Proxy:  "https://proxy.golang.org",
	}
}

// maxAnswer bounds every upstream answer.
const maxAnswer = 8 << 20

func (u Upstream) getJSON(ctx context.Context, address string, into any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := u.Client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s answered %d", req.URL.Host, resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxAnswer+1))
	if err != nil {
		return err
	}
	if len(body) > maxAnswer {
		return fmt.Errorf("%s answered more than %d bytes", req.URL.Host, maxAnswer)
	}
	return json.Unmarshal(body, into)
}

// escapeModule applies the module proxy's case encoding: an upper-case
// letter becomes "!" and its lower-case form.
func escapeModule(module string) string {
	var b strings.Builder
	for _, r := range module {
		if r >= 'A' && r <= 'Z' {
			b.WriteByte('!')
			r += 'a' - 'A'
		}
		b.WriteRune(r)
	}
	return b.String()
}

// highest returns the newest plain version among candidates, skipping any
// that are not plain versions (release candidates, odd tags).
func highest(candidates []string) (string, error) {
	newest := ""
	for _, c := range candidates {
		v, err := plainVersion(c)
		if err != nil {
			continue
		}
		if newest == "" || Older(newest, v) {
			newest = v
		}
	}
	if newest == "" {
		return "", errors.New("no plain version among the answers")
	}
	return newest, nil
}

// Newest asks the pin's upstream for its newest release.
func (u Upstream) Newest(ctx context.Context, pin Pin) (string, error) {
	switch pin.Source {
	case GoToolchain:
		var releases []struct {
			Version string `json:"version"`
			Stable  bool   `json:"stable"`
		}
		if err := u.getJSON(ctx, u.GoDL, &releases); err != nil {
			return "", err
		}
		var stable []string
		for _, r := range releases {
			if r.Stable {
				stable = append(stable, r.Version)
			}
		}
		return highest(stable)
	case GoModule:
		var info struct {
			Version string `json:"Version"`
		}
		if err := u.getJSON(ctx, u.Proxy+"/"+escapeModule(pin.Key)+"/@latest", &info); err != nil {
			return "", err
		}
		return moduleVersion(info.Version)
	}
	return "", fmt.Errorf("unknown source %q", pin.Source)
}

// Result is one pin with its newest upstream release, or why that is unknown.
type Result struct {
	Pin
	Newest string
	Err    error
}

// Behind reports whether a newer upstream release exists.
func (r Result) Behind() bool { return r.Err == nil && Older(r.Version, r.Newest) }

// Check looks up every pin in turn.
func Check(ctx context.Context, u Upstream, pins []Pin) []Result {
	results := make([]Result, 0, len(pins))
	for _, pin := range pins {
		newest, err := u.Newest(ctx, pin)
		results = append(results, Result{Pin: pin, Newest: newest, Err: err})
	}
	return results
}

// Report writes the results as a Markdown table. Every cell is fixed text,
// a repository name or a checked plain version, and lookup errors are
// summarised without their text, so the table is safe to post as an issue.
func Report(w io.Writer, results []Result) error {
	var b strings.Builder
	b.WriteString("| Pin | File | Pinned | Newest | State |\n|---|---|---|---|---|\n")
	for _, r := range results {
		newest, state := r.Newest, "current"
		switch {
		case r.Err != nil:
			newest, state = "?", "lookup failed"
		case r.Behind():
			state = "**behind**"
		case Older(r.Newest, r.Version):
			state = "newer than upstream"
		}
		fmt.Fprintf(&b, "| %s | `%s` | %s | %s | %s |\n", r.Name, r.File, r.Version, newest, state)
	}
	_, err := io.WriteString(w, b.String())
	return err
}
