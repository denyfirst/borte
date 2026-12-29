package main

import (
	"bytes"
	"compress/gzip"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	bolt "go.etcd.io/bbolt"

	"github.com/denyfirst/borte/internal/audit"
	"github.com/denyfirst/borte/internal/store"
	"github.com/denyfirst/borte/internal/store/storetest"
)

// borte audit --check reads the files as a log server leaves them, the older
// ones packed.
func TestACopyIsReadFromItsFiles(t *testing.T) {
	s, err := store.Open(storetest.Dir(t))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	var lines []string
	if err := s.Update(func(tx *bolt.Tx) error {
		for i := range int64(6) {
			r, err := audit.Append(tx, audit.Record{Time: 1798534800 + i, Actor: "Leyla Aliyeva", Action: "sign-in", Outcome: audit.Done, Say: "Leyla Aliyeva signed in."})
			if err != nil {
				return err
			}
			lines = append(lines, "Dec 29 09:00:00 gate.example.org borte: "+string(r.Line())+"\n")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	write := func(name string, b []byte) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, b, 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	var packed bytes.Buffer
	z := gzip.NewWriter(&packed)
	_, _ = z.Write([]byte(strings.Join(lines[:4], "")))
	_ = z.Close()
	older, newer := write("borte.log.1.gz", packed.Bytes()), write("borte.log", []byte(strings.Join(lines[4:], "")))
	changed := write("changed.log", []byte(strings.Replace(strings.Join(lines[4:], ""), "signed in", "signed out", 1)))
	cut := write("cut.log.1.gz", packed.Bytes()[:packed.Len()/2])

	run := func(files ...string) (string, error) {
		c, err := parse(append([]string{"audit", "--check"}, files...))
		if err != nil {
			t.Fatal(err)
		}
		var b strings.Builder
		err = runAuditCheck(c, &b)
		return strings.Join(strings.Fields(b.String()), " "), err // the files' names decide where a line breaks
	}
	if said, err := run(newer, older); err != nil || !strings.Contains(said, "Records 1 to 6 are all there and whole, from 29 December 2026. Record 6 is ") {
		t.Errorf("a whole copy: %v\n%s", err, said)
	}
	if said, err := run(older, changed); err != errSaid || !strings.Contains(said, "Records 1 to 4 are there and whole. Record 5 was changed after it was written. It is line 1 of "+changed) {
		t.Errorf("a changed record: %v\n%s", err, said)
	}
	for name, files := range map[string][]string{"a file that is not there": {newer, dir + "/none"}, "a folder": {dir}, "a packed file cut short": {newer, cut}} {
		if said, err := run(files...); err == nil || errors.Is(err, errSaid) || !strings.Contains(err.Error(), files[len(files)-1]) || said != "" {
			t.Errorf("%s: %v\n%s", name, err, said)
		}
	}
}
