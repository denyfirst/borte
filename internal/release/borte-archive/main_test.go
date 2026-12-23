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

// folder makes what scripts/build.sh hands over: the programs and a licence.
func folder(t *testing.T, names []string) (from, licence string) {
	t.Helper()
	dir := t.TempDir()
	from, licence = filepath.Join(dir, "programs"), filepath.Join(dir, "LICENSE")
	if err := os.Mkdir(from, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, name := range names {
		if err := os.WriteFile(filepath.Join(from, name), []byte("the program "+name), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(licence, []byte("the licence\r\nof Borte\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return from, licence
}

// Unpacked by root in /usr/local, the archive puts six programs in bin and the
// licence beside the documents, each root's, and touches nothing else.
func TestAnArchiveHoldsTheProgramsAndTheLicence(t *testing.T) {
	from, licence := folder(t, programs)
	var out bytes.Buffer
	if err := write(&out, from, licence); err != nil {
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
	if !slices.Equal(got, want) {
		t.Errorf("the archive holds\n%s\nnot\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// The same files make the same bytes, whatever their times and modes, and one
// changed byte makes others.
func TestAnArchiveFollowsFromItsFilesAlone(t *testing.T) {
	pack := func(change func(from string)) []byte {
		t.Helper()
		from, licence := folder(t, programs)
		change(from)
		var out bytes.Buffer
		if err := write(&out, from, licence); err != nil {
			t.Fatal(err)
		}
		return out.Bytes()
	}
	first := pack(func(string) {})
	again := pack(func(from string) {
		old := time.Date(2001, time.February, 3, 4, 5, 6, 0, time.Local)
		if err := errors.Join(os.Chtimes(filepath.Join(from, "borted"), old, old), os.Chmod(filepath.Join(from, "borte"), 0o400)); err != nil {
			t.Fatal(err)
		}
	})
	if !bytes.Equal(first, again) {
		t.Error("the same files made two archives")
	}
	other := pack(func(from string) {
		if err := os.WriteFile(filepath.Join(from, "borted"), []byte("the program borteD"), 0o600); err != nil {
			t.Fatal(err)
		}
	})
	if bytes.Equal(first, other) {
		t.Error("another program made the same archive")
	}
}

func TestAnArchiveOfAnythingElseIsRefused(t *testing.T) {
	for what, change := range map[string]func(from, licence string) error{
		"a program missing": func(from, _ string) error { return os.Remove(filepath.Join(from, "borte-proxy")) },
		"a file more":       func(from, _ string) error { return os.WriteFile(filepath.Join(from, "notes"), []byte("x"), 0o600) },
		"an empty program":  func(from, _ string) error { return os.Truncate(filepath.Join(from, "borted"), 0) },
		"a folder in a program's place": func(from, _ string) error {
			path := filepath.Join(from, "borted")
			return errors.Join(os.Remove(path), os.Mkdir(path, 0o700))
		},
		"no licence": func(_, licence string) error { return os.Remove(licence) },
	} {
		from, licence := folder(t, programs)
		if err := change(from, licence); err != nil {
			t.Fatal(err)
		}
		if err := write(io.Discard, from, licence); err == nil {
			t.Errorf("%s: it was packed", what)
		}
	}
}

// An archive that is there already is left as it is.
func TestAnArchiveIsNeverWrittenOver(t *testing.T) {
	from, licence := folder(t, programs)
	out := filepath.Join(t.TempDir(), "borte.tar.gz")
	if err := run(from, licence, out, nil); err != nil {
		t.Fatal(err)
	}
	first, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	if err := run(from, licence, out, nil); err == nil {
		t.Error("it wrote over an archive")
	}
	if after, err := os.ReadFile(out); err != nil || !bytes.Equal(first, after) {
		t.Errorf("the archive changed: %v", err)
	}
	if err := run(from, licence, out+"2", []string{"more"}); err == nil {
		t.Error("it took an argument it does not know")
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
