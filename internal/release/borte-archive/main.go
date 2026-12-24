// Command borte-archive packs what a release holds for one processor: Borte's
// six programs and its licence, laid out to be unpacked in /usr/local.
//
// scripts/build.sh runs it, on whichever machine builds. The archive is
// written here rather than by tar and gzip, whose output differs from one
// version to the next, so that every machine makes the same bytes.
package main

import (
	"archive/tar"
	"compress/gzip"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// programs is what a gate runs, and the archive holds nothing else to run.
var programs = []string{"borte", "borte-certd", "borte-lookup", "borte-netd", "borte-proxy", "borted"}

// made is the time every file in every archive carries: one fixed for good,
// and one tar does not warn about, as it does for 1970.
var made = time.Date(2026, time.January, 1, 0, 0, 0, 0, time.UTC)

func main() {
	from := flag.String("programs", "", "the folder that holds the six programs and nothing else")
	licence := flag.String("licence", "", "Borte's licence")
	out := flag.String("out", "", "the archive to write; it may not be there yet")
	flag.Parse()
	if err := run(*from, *licence, *out, flag.Args()); err != nil {
		fmt.Fprintln(os.Stderr, "borte-archive:", err)
		os.Exit(1)
	}
}

func run(from, licence, out string, rest []string) error {
	if from == "" || licence == "" || out == "" || len(rest) != 0 {
		return fmt.Errorf("usage: borte-archive -programs FOLDER -licence FILE -out ARCHIVE")
	}
	f, err := os.OpenFile(filepath.Clean(out), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	err = write(f, from, licence)
	if closed := f.Close(); err == nil {
		err = closed
	}
	return err
}

// write packs the folder's six programs and the licence. The bytes follow
// from what the files hold and from nothing else: not their times, their
// modes, their owner or the machine.
func write(out io.Writer, from, licence string) error {
	entries, err := os.ReadDir(from)
	if err != nil {
		return err
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	if !slices.Equal(names, programs) {
		return fmt.Errorf("%s holds %q, not the six programs", from, names)
	}
	compressed, err := gzip.NewWriterLevel(out, gzip.BestCompression)
	if err != nil {
		return err
	}
	archive := tar.NewWriter(compressed)
	for _, name := range programs {
		if err := add(archive, "bin/"+name, filepath.Join(from, name), 0o755); err != nil {
			return err
		}
	}
	if err := add(archive, "share/doc/borte/LICENSE", licence, 0o644); err != nil {
		return err
	}
	if err := archive.Close(); err != nil {
		return err
	}
	return compressed.Close()
}

// add writes one file. No entry names a folder: unpacked by root, one would
// set the mode of the server's own /usr/local/bin.
func add(archive *tar.Writer, name, path string, mode int64) error {
	b, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return err
	}
	if len(b) == 0 {
		return fmt.Errorf("%s is empty", path)
	}
	if strings.HasSuffix(name, "LICENSE") {
		// A checkout on Windows may end its lines another way.
		b = []byte(strings.ReplaceAll(string(b), "\r\n", "\n"))
	}
	if err := archive.WriteHeader(&tar.Header{
		Typeflag: tar.TypeReg, Name: name, Size: int64(len(b)), Mode: mode, ModTime: made, Format: tar.FormatUSTAR,
	}); err != nil {
		return err
	}
	_, err = archive.Write(b)
	return err
}
