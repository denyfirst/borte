// Command borte-archive packs what a release holds for one processor: Borte's
// nine programs, its licence, and the licence texts of everything the programs
// contain besides, laid out to be unpacked in /usr/local.
//
// scripts/build.sh runs it, on whichever machine builds. The archive is
// written here rather than by tar and gzip, whose output differs from one
// version to the next, so that every machine makes the same bytes.
package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"time"
)

// programs is what a gate runs, and the archive holds nothing else to run.
var programs = []string{"borte", "borte-certd", "borte-log", "borte-lookup", "borte-netd", "borte-notice", "borte-proxy", "borte-updates", "borted"}

// made is the time every file in every archive carries: one fixed for good,
// and one tar does not warn about, as it does for 1970.
var made = time.Date(2026, time.January, 1, 0, 0, 0, 0, time.UTC)

func main() {
	from := flag.String("programs", "", "the folder that holds the nine programs and nothing else")
	licence := flag.String("licence", "", "Borte's licence")
	others := flag.String("others", "", "the folder that holds the licence texts of everything else in the programs")
	out := flag.String("out", "", "the archive to write; it may not be there yet")
	flag.Parse()
	if err := run(*from, *licence, *others, *out, flag.Args()); err != nil {
		fmt.Fprintln(os.Stderr, "borte-archive:", err)
		os.Exit(1)
	}
}

func run(from, licence, others, out string, rest []string) error {
	if from == "" || licence == "" || others == "" || out == "" || len(rest) != 0 {
		return fmt.Errorf("usage: borte-archive -programs FOLDER -licence FILE -others FOLDER -out ARCHIVE")
	}
	f, err := os.OpenFile(filepath.Clean(out), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	err = write(f, from, licence, others)
	if closed := f.Close(); err == nil {
		err = closed
	}
	return err
}

// write packs the folder's nine programs and the licences. The bytes follow
// from what the files hold and from nothing else: not their times, their
// modes, their owner or the machine.
func write(out io.Writer, from, licence, others string) error {
	entries, err := os.ReadDir(from)
	if err != nil {
		return err
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	if !slices.Equal(names, programs) {
		return fmt.Errorf("%s holds %q, not the nine programs", from, names)
	}
	compressed, err := gzip.NewWriterLevel(out, gzip.BestCompression)
	if err != nil {
		return err
	}
	archive := tar.NewWriter(compressed)
	for _, name := range programs {
		program, err := read(filepath.Join(from, name))
		if err != nil {
			return err
		}
		if err := add(archive, "bin/"+name, program, 0o755); err != nil {
			return err
		}
	}
	own, err := text(licence)
	if err != nil {
		return err
	}
	if err := add(archive, "share/doc/borte/LICENSE", own, 0o644); err != nil {
		return err
	}
	rest, err := together(others)
	if err != nil {
		return err
	}
	if err := add(archive, "share/doc/borte/THIRD-PARTY-LICENSES.txt", rest, 0o644); err != nil {
		return err
	}
	if err := archive.Close(); err != nil {
		return err
	}
	return compressed.Close()
}

// together makes one file of every text in the folder, each under its path
// there, which names what it belongs to. One file, and not a folder of them,
// so that an update leaves no text behind of something Borte no longer holds.
func together(folder string) ([]byte, error) {
	line := bytes.Repeat([]byte("="), 78)
	var all bytes.Buffer
	all.WriteString("Borte's own licence is the file LICENSE beside this one. Its programs also\n" +
		"contain what is listed here, each under its own licence: Go's standard\n" +
		"library, Go modules, and the typeface of Borte's pages.\n")
	found := false
	err := filepath.WalkDir(folder, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		if !d.Type().IsRegular() {
			return fmt.Errorf("%s is not a plain file", path)
		}
		name, err := filepath.Rel(folder, path)
		if err != nil {
			return err
		}
		b, err := text(path)
		if err != nil {
			return err
		}
		found = true
		fmt.Fprintf(&all, "\n%s\n%s\n%s\n\n%s\n", line, filepath.ToSlash(name), line, bytes.TrimRight(b, "\n"))
		return nil
	})
	if err == nil && !found {
		err = fmt.Errorf("%s holds no licence texts", folder)
	}
	return all.Bytes(), err
}

// read returns a file that holds something.
func read(path string) ([]byte, error) {
	b, err := os.ReadFile(filepath.Clean(path))
	if err == nil && len(b) == 0 {
		err = fmt.Errorf("%s is empty", path)
	}
	return b, err
}

// text reads a text. A checkout on Windows may end its lines another way.
func text(path string) ([]byte, error) {
	b, err := read(path)
	return bytes.ReplaceAll(b, []byte("\r\n"), []byte("\n")), err
}

// add writes one file. No entry names a folder: unpacked by root, one would
// set the mode of the server's own /usr/local/bin.
func add(archive *tar.Writer, name string, b []byte, mode int64) error {
	if err := archive.WriteHeader(&tar.Header{
		Typeflag: tar.TypeReg, Name: name, Size: int64(len(b)), Mode: mode, ModTime: made, Format: tar.FormatUSTAR,
	}); err != nil {
		return err
	}
	_, err := archive.Write(b)
	return err
}
