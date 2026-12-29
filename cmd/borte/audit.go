package main

import (
	"errors"
	"fmt"
	"io"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/denyfirst/borte/internal/audit"
	"github.com/denyfirst/borte/internal/auditcheck"
	"github.com/denyfirst/borte/internal/pages"
)

// errSaid ends a command with 1 that has said why already.
var errSaid = errors.New("said already")

// sayCopy says what a copy of the audit log holds, in files files ([ADR
// 0018]), and returns errSaid unless it is whole, so that a timer on the log
// server hears of it.
//
// [ADR 0018]: https://github.com/denyfirst/borte/blob/main/docs/adr/0018-a-copy-of-the-audit-log.md
func sayCopy(w io.Writer, r auditcheck.Report, files int) error {
	here, day := "this file", "2 January 2006"
	if files > 1 {
		here = "these files"
	}
	n, date := pages.Thousands, func(at int64) string { return time.Unix(at, 0).UTC().Format(day) }
	line := func(p auditcheck.Place) string { return fmt.Sprintf("line %s of %s", n(uint64(p.Line)), p.File) } // #nosec G115 -- lines are counted from 1.
	say := func(format string, args ...any) { fmt.Fprintf(w, "\n%s", paragraph(fmt.Sprintf(format, args...))) }

	first, last := r.First, r.Last
	switch from, to := date(first.Time), date(last.Time); {
	case last.Seq == 0:
	case r.Problem != auditcheck.None && first.Seq == last.Seq:
		say("Record %s is there and whole.", n(first.Seq))
	case r.Problem != auditcheck.None:
		say("Records %s to %s are there and whole.", n(first.Seq), n(last.Seq))
	case first.Seq == last.Seq:
		say("Record %s is there and whole, from %s.", n(first.Seq), from)
	case from == to:
		say("Records %s to %s are all there and whole, from %s.", n(first.Seq), n(last.Seq), from)
	default:
		if from[len(from)-4:] == to[len(to)-4:] {
			from = from[:len(from)-5] // the year once
		}
		say("Records %s to %s are all there and whole, from %s to %s.", n(first.Seq), n(last.Seq), from, to)
	}
	if first.Seq > 1 {
		say("What came before record %s is not in %s.", n(first.Seq), here)
	}
	switch at, to := n(r.At), n(r.To); r.Problem {
	case auditcheck.None:
		if last.Seq == 0 && r.Strays == 0 {
			say("There is no record of a gate's audit log in %s.", here)
		}
	case auditcheck.Missing:
		if r.At == r.To {
			say("Record %s is missing.", at)
		} else {
			say("Records %s to %s are missing.", at, to)
		}
	case auditcheck.Changed:
		say("Record %s was changed after it was written. It is %s.", at, line(r.Place))
	case auditcheck.Anew:
		say("Record %s, %s, does not continue record %s. The log on the gate was written anew after that one, or record %[3]s was changed here and given a new hash.",
			at, line(r.Place), n(r.At-1))
	case auditcheck.Two:
		say("There are two different records %s. The second is %s. The log on the gate was written anew from there on, or somebody else wrote one of the two.", at, line(r.Place))
	case auditcheck.Cut:
		if last.Seq == 0 {
			say("There is no record in %s, only a line that says how far the gate's log is: up to record %s. Give the files from before it too.", here, to)
		} else {
			say("The gate had written up to record %s, so what came after record %s is missing.", to, n(last.Seq))
		}
	case auditcheck.Other:
		say("The gate once said that its last record was another record %s than the one here. Its log was written anew since then.", at)
	}
	for _, b := range r.Restored {
		say("There are two logs from record %s on: the gate was brought back from a backup on %s. The log before that goes up to record %s.",
			n(b.At), time.Unix(b.Time, 0).UTC().Format(day+", 15:04 UTC"), n(b.Old))
	}
	if len(r.Restored) != 0 {
		say("If root did that, put %s away as it is, and let the log server begin a new one. If nobody did, the log on the gate was written anew.", here)
	}
	if r.Strays != 0 {
		which := "The first is " + line(r.Stray)
		if r.StrayAt != 0 {
			which = "The first says it is record " + n(r.StrayAt) + ", in " + line(r.Stray)
		}
		if r.Strays == 1 {
			say("Beside this log there is a record that is not part of it: somebody else wrote it, or changed it. %s.", strings.Replace(which, "The first", "It", 1))
		} else {
			say("Beside this log there are %s records that are not part of it: somebody else wrote them, or changed them. %s.", n(uint64(r.Strays)), which) // #nosec G115 -- a count.
		}
	}
	if last.Seq != 0 && (r.Problem == auditcheck.None) {
		say("Record %s is %s. The audit log's page has to show the same beside it. If it does not, the log on the gate was written anew.", n(last.Seq), audit.Short(last.Hash))
	}
	if !r.Whole() {
		return errSaid
	}
	return nil
}

// paragraph is text broken where the terminal ends.
func paragraph(text string) string {
	out, line := "", ""
	for word := range strings.FieldsSeq(text) {
		switch {
		case line == "":
			line = word
		case utf8.RuneCountInString(line)+1+utf8.RuneCountInString(word) > column:
			out, line = out+line+"\n", word
		default:
			line += " " + word
		}
	}
	return out + line + "\n"
}
