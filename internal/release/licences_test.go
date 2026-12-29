package release

import (
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"maps"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// texts is the folder whose files a release carries as
// THIRD-PARTY-LICENSES.txt.
const texts = "docs/third-party/licences"

// compiled is one package inside the programs of a release.
type compiled struct {
	Dir      string
	Standard bool
	Module   *struct {
		Path, Version, Dir string
		Main               bool
	}
	GoFiles, SFiles, HFiles, SysoFiles []string
}

// goTool runs go as scripts/build.sh does: for Linux, and with nothing from
// this machine's own settings that would choose other files.
func goTool(t *testing.T, arch string, args ...string) string {
	t.Helper()
	cmd := exec.Command("go", args...)
	cmd.Dir = root
	cmd.Env = append(os.Environ(), "GOOS=linux", "GOARCH="+arch, "CGO_ENABLED=0", "GOFLAGS=-mod=readonly", "GOWORK=off")
	var said strings.Builder
	cmd.Stderr = &said
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("go %s: %v: %s", args[0], err, said.String())
	}
	return string(out)
}

// packages lists what go puts into the eight programs, on both processors.
func packages(t *testing.T) []compiled {
	t.Helper()
	programs := regexp.MustCompile(`\./cmd/[a-z-]+`).FindAllString(code(file(t, "scripts/build.sh")), -1)
	if len(programs) != 8 {
		t.Fatalf("scripts/build.sh builds %q", programs)
	}
	var all []compiled
	for _, arch := range []string{"amd64", "arm64"} {
		args := append([]string{"list", "-deps", "-json=Dir,Standard,Module,GoFiles,SFiles,HFiles,SysoFiles"}, programs...)
		for list := json.NewDecoder(strings.NewReader(goTool(t, arch, args...))); ; {
			var p compiled
			if err := list.Decode(&p); errors.Is(err, io.EOF) {
				break
			} else if err != nil {
				t.Fatal(err)
			}
			all = append(all, p)
		}
	}
	return all
}

var legal = regexp.MustCompile(`(?i)^(licen[cs]e|unlicen[cs]e|copying|copyright|notice|patents)`)

// legals reads the files of one folder that say what its code may be used for.
func legals(t *testing.T, dir string) map[string]string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	found := map[string]string{}
	for _, e := range entries {
		if !e.IsDir() && legal.MatchString(e.Name()) && filepath.Ext(e.Name()) != ".go" {
			found[e.Name()] = plain(t, filepath.Join(dir, e.Name()))
		}
	}
	return found
}

// plain reads a text from anywhere, with plain line ends.
func plain(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return strings.ReplaceAll(string(b), "\r\n", "\n")
}

// marks are words only that licence's text holds. A module under another
// licence is for a person to read, and to see that it goes with the AGPL.
var marks = map[string]string{
	"MIT":          "Permission is hereby granted, free of charge, to any person obtaining a copy",
	"BSD-2-Clause": "Redistributions in binary form must reproduce the above copyright notice",
	"BSD-3-Clause": "Neither the name of",
	"Apache-2.0":   "Apache License Version 2.0, January 2004",
}

// Each module inside the programs, and Go itself, has its own licence texts in
// a release, word for word, and its row in docs/third-party/README.md says the
// version and the licence. Nothing is there of a module that is not inside.
func TestAReleaseCarriesEveryLicence(t *testing.T) {
	goroot := strings.TrimSpace(goTool(t, "amd64", "env", "GOROOT"))
	ours := legals(t, goroot)
	if len(ours) != 2 {
		t.Errorf("Go comes with %d texts", len(ours))
	}
	want := map[string]string{"schibsted-grotesk/LICENSE": file(t, texts+"/schibsted-grotesk/LICENSE"), "go/NOTICES": file(t, texts+"/go/NOTICES")}
	for name, holds := range ours {
		want["go/"+name] = holds
	}
	versions, licences := map[string]string{}, map[string]string{}
	// Go's own words there: it is for BoringSSL's object files, and the check
	// below says that no program contains an object file.
	seen := map[string]bool{filepath.Join(goroot, "src/crypto/internal/boring"): true}
	for _, p := range packages(t) {
		if len(p.SysoFiles) != 0 {
			t.Errorf("%s puts object files into a program, which nobody can read: %q", p.Dir, p.SysoFiles)
		}
		top := filepath.Join(goroot, "src")
		if m := p.Module; m != nil && !m.Main {
			top = m.Dir
			if versions[m.Path] == "" {
				own := legals(t, m.Dir)
				if len(own) == 0 {
					t.Errorf("%s says nothing of its licence", m.Path)
				}
				for name, holds := range own {
					want[path.Join(m.Path, name)] = holds
					licences[m.Path] += strings.Join(strings.Fields(holds), " ")
				}
				versions[m.Path] = m.Version
			}
		} else if !p.Standard {
			continue
		}
		// Code taken into Go or into a module can bring a licence of its own.
		for dir := p.Dir; dir != top && !seen[dir]; dir = filepath.Dir(dir) {
			seen[dir] = true
			if len(dir) <= len(top) {
				t.Fatalf("%s is not in %s", p.Dir, top)
			}
			for name, holds := range legals(t, dir) {
				if !p.Standard || holds != ours[name] {
					t.Errorf("%s has a licence of its own: read it, and put it in %s", filepath.Join(dir, name), texts)
				}
			}
		}
	}

	have := map[string]string{}
	err := filepath.WalkDir(filepath.Join(root, texts), func(at string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		name, err := filepath.Rel(filepath.Join(root, texts), at)
		have[filepath.ToSlash(name)] = plain(t, at)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	for name, holds := range want {
		if have[name] != holds {
			t.Errorf("%s/%s is not the text it comes with: read that one, and copy it", texts, name)
		}
	}
	for name := range have {
		if _, ok := want[name]; !ok {
			t.Errorf("%s/%s belongs to nothing in the programs", texts, name)
		}
	}

	listed := map[string]string{}
	for _, row := range regexp.MustCompile("(?m)^\\| `([^`]+)` \\| (v[^ ]+) \\| ([^ ]+) \\|").FindAllStringSubmatch(file(t, "docs/third-party/README.md"), -1) {
		module, licence := row[1], row[3]
		if listed[module] != "" {
			t.Errorf("docs/third-party/README.md lists %s twice", module)
		}
		listed[module] = row[2]
		mark := marks[licence]
		if mark == "" || !strings.Contains(licences[module], mark) ||
			licence == "BSD-2-Clause" && strings.Contains(licences[module], marks["BSD-3-Clause"]) {
			t.Errorf("docs/third-party/README.md says %s is under %s, and its text is not that", module, licence)
		}
	}
	if !maps.Equal(listed, versions) {
		t.Errorf("docs/third-party/README.md lists %v, and the programs hold %v", listed, versions)
	}
}

// words leaves out a comment's marks and where its lines break.
func words(text string) string {
	var all []string
	for line := range strings.SplitSeq(text, "\n") {
		all = append(all, strings.Fields(strings.TrimPrefix(strings.TrimSpace(line), "//"))...)
	}
	return strings.Join(all, " ")
}

var copyright = regexp.MustCompile(`(?i)\bcopyright (©|\(c\)|[0-9]).*`)

// Some of the files Go compiles were written by others and carry a notice of
// their own, which its LICENSE does not repeat. A release holds each, word for
// word, and none that is not in such a file.
func TestAReleaseCarriesTheNoticesInsideGo(t *testing.T) {
	notices := strings.Split(file(t, texts+"/go/NOTICES"), "\n"+strings.Repeat("-", 76)+"\n")[1:]
	used := make([]bool, len(notices))
	seen := map[string]bool{}
	for _, p := range packages(t) {
		if p.Module != nil && p.Module.Main {
			continue
		}
		for _, name := range slices.Concat(p.GoFiles, p.SFiles, p.HFiles) {
			at := filepath.Join(p.Dir, name)
			if seen[at] {
				continue
			}
			seen[at] = true
			text := plain(t, at)
			for _, line := range copyright.FindAllString(text, -1) {
				// The Go Authors' own code, and nftables', names the LICENSE
				// it came with, which a release holds.
				if strings.Contains(line, "The Go Authors") ||
					strings.Contains(line, "Google LLC") && p.Module != nil && p.Module.Path == "github.com/google/nftables" {
					continue
				}
				found := false
				for i, notice := range notices {
					if n := words(notice); strings.Contains(n, words(line)) && strings.Contains(words(text), n) {
						found, used[i] = true, true
					}
				}
				if !found {
					t.Errorf("%s: %q: read its notice, and copy it into %s/go/NOTICES", at, line, texts)
				}
			}
		}
	}
	if len(seen) < 1000 {
		t.Errorf("only %d files were read", len(seen))
	}
	for i, notice := range notices {
		if !used[i] {
			t.Errorf("no compiled file holds this notice:\n%s", notice)
		}
	}
}
