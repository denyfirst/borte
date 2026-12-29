package main

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/denyfirst/borte/internal/auditcheck"
)

func TestAuditTakesTheFilesOfACopy(t *testing.T) {
	c, err := parse([]string{"audit", "--check", "borte.log", "/var/log/borte.log.1.gz"})
	if err != nil || c.name != cmdAuditCheck || !slices.Equal(c.files, []string{"borte.log", "/var/log/borte.log.1.gz"}) {
		t.Fatalf("parsed %+v, %v", c, err)
	}
	for name, args := range map[string][]string{
		"files alone":        {"borte.log"},
		"no file":            {"--check"},
		"an empty name":      {"--check", "borte.log", ""},
		"check behind files": {"borte.log", "--check"},
		"an unknown flag":    {"--check", "--fix", "borte.log"},
		"to and off":         {"--to", "logs.example.org", "--off"},
		"to and check":       {"--to", "logs.example.org", "--check", "borte.log"},
		"off and check":      {"--off", "--check", "borte.log"},
		"off, and a file":    {"--off", "borte.log"},
		"to two":             {"--to", "logs.example.org", "old.example.org"},
		"to nowhere":         {"--to"},
		"to an empty name":   {"--to", ""},
		"to a short name":    {"--to", "logs"},
		"to a page":          {"--to", "https://logs.example.org"},
		"to port zero":       {"--to", "logs.example.org:0"},
		"to a port too high": {"--to", "logs.example.org:65536"},
		"to a port of words": {"--to", "logs.example.org:syslog"},
		"to no port":         {"--to", "logs.example.org:"},
		"to everywhere":      {"--to", "0.0.0.0"},
		"to a crowd":         {"--to", "224.0.0.1"},
		"to a zone":          {"--to", "fe80::1%eth0"},
		"to a mapped one":    {"--to", "::ffff:10.20.1.50"},
		"to a line's end":    {"--to", "logs.example.org\nx"},
	} {
		if c, err := parse(append([]string{"audit"}, args...)); !errors.Is(err, errUsage) || err == errUsage {
			t.Errorf("%s: parsed %+v, %v", name, c, err)
		}
	}
}

func TestAuditTakesOneLogServer(t *testing.T) {
	for to, want := range map[string]command{
		"logs.example.org":       {host: "logs.example.org", port: 6514},
		"Logs.Example.org.":      {host: "logs.example.org", port: 6514},
		"logs.example.org:1514":  {host: "logs.example.org", port: 1514},
		"logs.example.org.:1514": {host: "logs.example.org", port: 1514},
		"10.20.1.50":             {host: "10.20.1.50", port: 6514},
		"10.20.1.50:1514":        {host: "10.20.1.50", port: 1514},
		"2001:DB8::50":           {host: "2001:db8::50", port: 6514},
		"[2001:db8:0::50]:1514":  {host: "2001:db8::50", port: 1514},
	} {
		want.name = cmdAudit
		if c, err := parse([]string{"audit", "--to", to}); err != nil || c.name != want.name || c.host != want.host || c.port != want.port || c.off {
			t.Errorf("%s: %+v, %v", to, c, err)
		}
	}
	if c, err := parse([]string{"audit"}); err != nil || c.name != cmdAudit || c.host != "" || c.off {
		t.Errorf("borte audit: %+v, %v", c, err)
	}
	if c, err := parse([]string{"audit", "--off"}); err != nil || c.name != cmdAudit || c.host != "" || !c.off {
		t.Errorf("borte audit --off: %+v, %v", c, err)
	}
}

// Each answer whole: what is there, what is wrong, and where to look. Only a
// whole copy ends well.
func TestWhatIsSaidOfACopy(t *testing.T) {
	const second, third, restored = 1764666000, 1798534800, 1798562400 // 2 December 2025, 29 December 2026 at 09:00, and at 16:40
	mark := func(n uint64, at int64) auditcheck.Mark {
		m := auditcheck.Mark{Seq: n, Time: at}
		copy(m.Hash[:], "\x9f\x2c\x41\xd0")
		m.Hash[30], m.Hash[31] = 0x7b, 0xe3
		return m
	}
	const compare = "\nRecord 1,284 is 9f2c 41d0 … 7be3. The audit log's page has to show the same\nbeside it. If it does not, the log on the gate was written anew.\n"
	first, last := mark(1, second), mark(1284, third)
	at := auditcheck.Place{File: "borte.log", Line: 1285}
	for name, c := range map[string]struct {
		r     auditcheck.Report
		files int
		want  string
	}{
		"whole": {auditcheck.Report{First: first, Last: last}, 1,
			"\nRecords 1 to 1,284 are all there and whole, from 2 December 2025 to 29 December\n2026.\n" + compare},
		"whole, in one year": {auditcheck.Report{First: mark(1, third-86400*27), Last: last}, 1,
			"\nRecords 1 to 1,284 are all there and whole, from 2 December to 29 December 2026.\n" + compare},
		"whole, of one day": {auditcheck.Report{First: mark(1, third-60), Last: last}, 1,
			"\nRecords 1 to 1,284 are all there and whole, from 29 December 2026.\n" + compare},
		"one record": {auditcheck.Report{First: last, Last: last}, 1,
			"\nRecord 1,284 is there and whole, from 29 December 2026.\n\nWhat came before record 1,284 is not in this file.\n" + compare},
		"its older files gone": {auditcheck.Report{First: mark(1100, third), Last: last}, 2,
			"\nRecords 1,100 to 1,284 are all there and whole, from 29 December 2026.\n\nWhat came before record 1,100 is not in these files.\n" + compare},
		"no record": {auditcheck.Report{}, 1, "\nThere is no record of a gate's audit log in this file.\n"},
		"one is missing": {auditcheck.Report{First: first, Last: last, Problem: auditcheck.Missing, At: 1285, To: 1285}, 1,
			"\nRecords 1 to 1,284 are there and whole.\n\nRecord 1,285 is missing.\n"},
		"some are missing": {auditcheck.Report{First: first, Last: first, Problem: auditcheck.Missing, At: 2, To: 1284}, 1,
			"\nRecord 1 is there and whole.\n\nRecords 2 to 1,284 are missing.\n"},
		"the first was changed": {auditcheck.Report{Problem: auditcheck.Changed, At: 1, Place: auditcheck.Place{File: "borte.log", Line: 3}}, 1,
			"\nRecord 1 was changed after it was written. It is line 3 of borte.log.\n"},
		"written anew": {auditcheck.Report{First: first, Last: last, Problem: auditcheck.Anew, At: 1285, Place: at}, 1,
			"\nRecords 1 to 1,284 are there and whole.\n\nRecord 1,285, line 1,285 of borte.log, does not continue record 1,284. The log\non the gate was written anew after that one, or record 1,284 was changed here\nand given a new hash.\n"},
		"two of one number": {auditcheck.Report{First: first, Last: last, Problem: auditcheck.Two, At: 1285, Place: at}, 1,
			"\nRecords 1 to 1,284 are there and whole.\n\nThere are two different records 1,285. The second is line 1,285 of borte.log.\nThe log on the gate was written anew from there on, or somebody else wrote one\nof the two.\n"},
		"its end cut off": {auditcheck.Report{First: first, Last: last, Problem: auditcheck.Cut, At: 1285, To: 1297}, 1,
			"\nRecords 1 to 1,284 are there and whole.\n\nThe gate had written up to record 1,297, so what came after record 1,284 is\nmissing.\n"},
		"only a quiet hour": {auditcheck.Report{Problem: auditcheck.Cut, At: 1, To: 1284}, 1,
			"\nThere is no record in this file, only a line that says how far the gate's log\nis: up to record 1,284. Give the files from before it too.\n"},
		"another end once": {auditcheck.Report{First: first, Last: last, Problem: auditcheck.Other, At: 912, To: 912}, 1,
			"\nRecords 1 to 1,284 are there and whole.\n\nThe gate once said that its last record was another record 912 than the one\nhere. Its log was written anew since then.\n"},
		"brought back": {auditcheck.Report{First: first, Last: last, Restored: []auditcheck.Restored{{At: 1271, Time: restored, Old: 1297}}}, 1,
			"\nRecords 1 to 1,284 are all there and whole, from 2 December 2025 to 29 December\n2026.\n" +
				"\nThere are two logs from record 1,271 on: the gate was brought back from a backup\non 29 December 2026, 16:40 UTC. The log before that goes up to record 1,297.\n" +
				"\nIf root did that, put this file away as it is, and let the log server begin a\nnew one. If nobody did, the log on the gate was written anew.\n" + compare},
		"one that is not part of it": {auditcheck.Report{First: first, Last: last, Strays: 1, Stray: at, StrayAt: 912}, 1,
			"\nRecords 1 to 1,284 are all there and whole, from 2 December 2025 to 29 December\n2026.\n" +
				"\nBeside this log there is a record that is not part of it: somebody else wrote\nit, or changed it. It says it is record 912, in line 1,285 of borte.log.\n" + compare},
		"some without a number": {auditcheck.Report{Strays: 1200, Stray: at}, 1,
			"\nBeside this log there are 1,200 records that are not part of it: somebody else\nwrote them, or changed them. The first is line 1,285 of borte.log.\n"},
	} {
		var b strings.Builder
		err := sayCopy(&b, c.r, c.files)
		if b.String() != c.want {
			t.Errorf("%s:\n%s\nwant\n%s", name, b.String(), c.want)
		}
		if (err == nil) != c.r.Whole() || err != nil && err != errSaid {
			t.Errorf("%s ends with %v", name, err)
		}
		for l := range strings.Lines(b.String()) {
			if utf8.RuneCountInString(strings.TrimSpace(l)) > column {
				t.Errorf("%s has a line wider than a terminal: %s", name, l)
			}
		}
	}
}
