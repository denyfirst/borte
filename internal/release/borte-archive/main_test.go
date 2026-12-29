package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// folder makes what scripts/build.sh hands over: the programs, a licence and
// the licences of others.
func folder(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	files := map[string]string{
		"LICENSE":                         "the licence\r\nof Borte\n",
		"others/example.org/b/LICENSE.md": "The licence of b.\r\n\r\nKeep it.\r\n",
		"others/example.org/b/PATENTS":    "its patents",
		"others/example.org/a/v2/LICENSE": "\n   The licence of a.\n\n",
		"others/typeface/LICENSE":         "The typeface's licence, © its makers.\n",
	}
	for _, name := range programs {
		files["programs/"+name] = "the program " + name
	}
	for name, holds := range files {
		path := filepath.Join(dir, filepath.FromSlash(name))
		if err := errors.Join(os.MkdirAll(filepath.Dir(path), 0o700), os.WriteFile(path, []byte(holds), 0o600)); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func pack(out io.Writer, dir string) error {
	return write(out, filepath.Join(dir, "programs"), filepath.Join(dir, "LICENSE"), filepath.Join(dir, "others"))
}

// Unpacked by root in /usr/local, the archive puts eight programs in bin and the
// licences beside the documents, each root's, and touches nothing else. Every
// text of the others is there whole, under the name of what it belongs to.
func TestAnArchiveHoldsTheProgramsAndTheLicences(t *testing.T) {
	var out bytes.Buffer
	if err := pack(&out, folder(t)); err != nil {
		t.Fatal(err)
	}
	compressed, err := gzip.NewReader(&out)
	if err != nil {
		t.Fatal(err)
	}
	if !compressed.ModTime.IsZero() || compressed.Name != "" {
		t.Errorf("the compressed file names %v and %q", compressed.ModTime, compressed.Name)
	}
	var got []string
	for archive := tar.NewReader(compressed); ; {
		h, err := archive.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		b, err := io.ReadAll(archive)
		if err != nil {
			t.Fatal(err)
		}
		if h.Typeflag != tar.TypeReg || h.Uid != 0 || h.Gid != 0 || h.Uname != "" || h.Gname != "" || !h.ModTime.Equal(made) {
			t.Errorf("%s is not a plain file of root's with the fixed time: %+v", h.Name, h)
		}
		got = append(got, fmt.Sprintf("%o %s %q", h.Mode, h.Name, b))
	}
	var want []string
	for _, name := range programs {
		want = append(want, fmt.Sprintf("755 bin/%s %q", name, "the program "+name))
	}
	want = append(want, `644 share/doc/borte/LICENSE "the licence\nof Borte\n"`)
	line := strings.Repeat("=", 78)
	others := `Borte's own licence is the file LICENSE beside this one. Its programs also
contain what is listed here, each under its own licence: Go's standard
library, Go modules, and the typeface of Borte's pages.

` + line + `
example.org/a/v2/LICENSE
` + line + `


   The licence of a.

` + line + `
example.org/b/LICENSE.md
` + line + `

The licence of b.

Keep it.

` + line + `
example.org/b/PATENTS
` + line + `

its patents

` + line + `
typeface/LICENSE
` + line + `

The typeface's licence, © its makers.
`
	want = append(want, fmt.Sprintf("644 share/doc/borte/THIRD-PARTY-LICENSES.txt %q", others))
	if !slices.Equal(got, want) {
		t.Errorf("the archive holds\n%s\nnot\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// The same files make the same bytes, whatever their times and modes, and one
// changed byte makes others.
func TestAnArchiveFollowsFromItsFilesAlone(t *testing.T) {
	after := func(change func(dir string) error) []byte {
		t.Helper()
		dir := folder(t)
		if err := change(dir); err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		if err := pack(&out, dir); err != nil {
			t.Fatal(err)
		}
		return out.Bytes()
	}
	first := after(func(string) error { return nil })
	again := after(func(dir string) error {
		old := time.Date(2001, time.February, 3, 4, 5, 6, 0, time.Local)
		return errors.Join(
			os.Chtimes(filepath.Join(dir, "programs/borted"), old, old), os.Chmod(filepath.Join(dir, "programs/borte"), 0o400),
			os.Chtimes(filepath.Join(dir, "others/typeface/LICENSE"), old, old), os.Chmod(filepath.Join(dir, "others/typeface/LICENSE"), 0o400))
	})
	if !bytes.Equal(first, again) {
		t.Error("the same files made two archives")
	}
	for _, name := range []string{"programs/borted", "LICENSE", "others/typeface/LICENSE"} {
		other := after(func(dir string) error { return os.WriteFile(filepath.Join(dir, name), []byte("another"), 0o600) })
		if bytes.Equal(first, other) {
			t.Errorf("another %s made the same archive", name)
		}
	}
}

func TestAnArchiveOfAnythingElseIsRefused(t *testing.T) {
	for what, change := range map[string]func(dir string) error{
		"a program missing": func(dir string) error { return os.Remove(filepath.Join(dir, "programs/borte-proxy")) },
		"a file more":       func(dir string) error { return os.WriteFile(filepath.Join(dir, "programs/notes"), []byte("x"), 0o600) },
		"an empty program":  func(dir string) error { return os.Truncate(filepath.Join(dir, "programs/borted"), 0) },
		"a folder in a program's place": func(dir string) error {
			path := filepath.Join(dir, "programs/borted")
			return errors.Join(os.Remove(path), os.Mkdir(path, 0o700))
		},
		"no licence":                 func(dir string) error { return os.Remove(filepath.Join(dir, "LICENSE")) },
		"an empty licence":           func(dir string) error { return os.Truncate(filepath.Join(dir, "LICENSE"), 0) },
		"an empty text of another's": func(dir string) error { return os.Truncate(filepath.Join(dir, "others/example.org/b/PATENTS"), 0) },
		"no folder of the others":    func(dir string) error { return os.RemoveAll(filepath.Join(dir, "others")) },
		"no text in that folder": func(dir string) error {
			return errors.Join(os.RemoveAll(filepath.Join(dir, "others/example.org")), os.Remove(filepath.Join(dir, "others/typeface/LICENSE")))
		},
	} {
		dir := folder(t)
		if err := change(dir); err != nil {
			t.Fatal(err)
		}
		if err := pack(io.Discard, dir); err == nil {
			t.Errorf("%s: it was packed", what)
		}
	}
}

// A link among the texts would put a file from anywhere on the building
// machine into the release.
func TestAnArchiveFollowsNoLink(t *testing.T) {
	dir := folder(t)
	away := filepath.Join(t.TempDir(), "away")
	if err := os.WriteFile(away, []byte("not a licence"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(away, filepath.Join(dir, "others/typeface/NOTICE")); err != nil {
		t.Skipf("this machine makes no links: %v", err)
	}
	if err := pack(io.Discard, dir); err == nil {
		t.Error("it was packed")
	}
}

// A folder that cannot be read stops the build, and does not quietly leave its
// texts out.
func TestAnArchiveMissesNoFolderOfTexts(t *testing.T) {
	dir := folder(t)
	closed := filepath.Join(dir, "others/example.org/b")
	if err := os.Chmod(closed, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(closed, 0o700) })
	if _, err := os.ReadDir(closed); err == nil {
		t.Skip("this machine reads it all the same: Windows, or root")
	}
	if err := pack(io.Discard, dir); err == nil {
		t.Error("it was packed")
	}
}

// An archive that is there already is left as it is.
func TestAnArchiveIsNeverWrittenOver(t *testing.T) {
	dir := folder(t)
	from, licence, others := filepath.Join(dir, "programs"), filepath.Join(dir, "LICENSE"), filepath.Join(dir, "others")
	out := filepath.Join(t.TempDir(), "borte.tar.gz")
	if err := run(from, licence, others, out, nil); err != nil {
		t.Fatal(err)
	}
	first, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	if err := run(from, licence, others, out, nil); err == nil {
		t.Error("it wrote over an archive")
	}
	if after, err := os.ReadFile(out); err != nil || !bytes.Equal(first, after) {
		t.Errorf("the archive changed: %v", err)
	}
	if err := run(from, licence, others, out+"2", []string{"more"}); err == nil {
		t.Error("it took an argument it does not know")
	}
	if err := run(from, licence, "", out+"2", nil); err == nil {
		t.Error("it packed without the others' licences")
	}
	if _, err := os.Stat(out + "2"); err == nil {
		t.Error("it began an archive it was wrongly asked for")
	}
}

// What a release holds is what the repository builds for a gate.
func TestAnArchiveHoldsEveryProgramOfAGate(t *testing.T) {
	entries, err := os.ReadDir("../../../cmd")
	if err != nil {
		t.Fatal(err)
	}
	var gate []string
	for _, e := range entries {
		// borte-freshness watches the repository's own pins.
		if e.Name() != "borte-freshness" {
			gate = append(gate, e.Name())
		}
	}
	if !slices.Equal(gate, programs) {
		t.Errorf("cmd holds %q, the archive %q", gate, programs)
	}
}
