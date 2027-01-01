package main

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/denyfirst/borte/internal/hostname"
	"github.com/denyfirst/borte/internal/issuer"
)

// This file is where root chooses how the record gets into a DNS that is not at
// deSEC, and writes it by hand ([ADR 0022]).
//
// [ADR 0022]: https://github.com/denyfirst/borte/blob/main/docs/adr/0022-the-dns-you-have.md

// errCancelled is root pressing Ctrl+C before anything changed.
var errCancelled = errors.New("cancelled: nothing changed")

// way has root choose how the record gets to at, which Borte cannot write to.
func (g *certGuide) way(at issuer.Place) error {
	where := "Let's Encrypt has to see a record in the DNS of " + at.Zone
	if at.Zone == g.look.Home.Zone {
		where += "." + g.servers(" That is kept at ", ".")
	} else {
		where += ", to which " + g.own() + " leads."
	}
	fmt.Fprint(g.w, wrapped(indented, where)+"\n"+indented+painted(g.w, strong, "How should the record get there?")+"\n")
	now := ""
	if g.hand {
		now = "   as now"
	}
	g.choice("1", "By itself, through deSEC", "   "+painted(g.w, good, "recommended"),
		"You add one record at your DNS host, once. It needs an account at deSEC, which costs nothing.")
	g.choice("2", "By hand", now,
		"No account and no key. You write a record now, and again about every seven weeks. The gate's page tells you when. If you miss it, browsers refuse the pages until you have.")
	prompt := "Enter: 1.   Or type 2:"
	if g.hand {
		prompt = "Enter: 2.   Or type 1:"
	}
	for {
		typed, err := g.again(prompt)
		if err != nil {
			return err
		}
		switch typed {
		case "":
			return nil
		case "1", "2":
			g.hand = typed == "2"
			return nil
		}
		g.say(look, "That is neither 1 nor 2.")
	}
}

// choice is one of the ways: its number and name, and below them what it takes.
func (g *certGuide) choice(number, name, beside, takes string) {
	fmt.Fprint(g.w, indented+painted(g.w, strong, number+"   "+name)+beside+"\n"+wrapped(indented+"    ", takes))
}

const (
	lookForIt  = "Enter: look for it.   Ctrl+C: later, with the same command."
	lookForTwo = "Enter: look for them.   Ctrl+C: later, with the same command."
)

// write shows the records that ask names, and goes on until each is there. The
// first is the pages', and a second the web places'.
func (g *certGuide) write(ask func() ([]issuer.Hand, error)) error {
	var shown []issuer.Hand
	for {
		records, err := ask()
		switch {
		case err != nil && (shown == nil || errors.Is(err, errCancelled)):
			return err
		case err != nil:
			g.say(look, sentence(err))
		case allThere(records):
			g.there(records, shown != nil)
			return nil
		case shown == nil:
			g.record(records)
			shown = records
		case !sameValues(shown, records):
			g.say(look, "What you were to write held for a week only. This takes its place:")
			g.record(records)
			shown = records
		default:
			g.say(look, issuer.NotYet(records))
		}
		prompt := lookForIt
		if len(issuer.ToWrite(shown)) > 1 {
			prompt = lookForTwo
		}
		if _, err := g.again(prompt); err != nil {
			return err
		}
	}
}

func allThere(records []issuer.Hand) bool {
	for _, r := range records {
		if !r.Seen.Ready() {
			return false
		}
	}
	return true
}

func sameValues(a, b []issuer.Hand) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].Value != b[i].Value || a[i].At != b[i].At {
			return false
		}
	}
	return true
}

// record shows what to write, and where.
func (g *certGuide) record(records []issuer.Hand) {
	write := issuer.ToWrite(records)
	first, two := write[0], len(write) > 1
	what, after := issuer.WhatToWrite(records)
	kept := ""
	if len(first.Servers) > 0 {
		kept = ", at " + strings.Join(first.Servers, " and ")
	}
	fmt.Fprint(g.w, wrapped(indented, strings.TrimSpace(what+" where the DNS of "+first.At.Zone+" is kept"+kept+". "+after)))
	sub, _ := hostname.Under(first.At.Name, first.At.Zone)
	if sub == "" {
		sub = first.At.Zone + " itself, which some write @"
	}
	rows := [][2]string{{"Type", "TXT"}, {"Name", sub}, {"Value", first.Value}}
	if two {
		rows[2][0] = "Value, first"
		rows = append(rows, [2]string{"Value, second", write[1].Value})
	}
	g.values(indented+"   ", rows...)
}

// there says that the records are where they have to be.
func (g *certGuide) there(records []issuer.Hand, asked bool) {
	switch n := len(issuer.ToWrite(records)); {
	case n == 0:
		g.say(fine, "There is nothing to write: Let's Encrypt remembers the last record.")
	case n == 1 && asked:
		g.say(fine, "It is there. Keep the record: next time only its value changes.")
	case n == 1:
		g.say(fine, "The record is there already. Keep it: next time only its value changes.")
	case asked:
		g.say(fine, "Both are there. Keep them: next time only their values change.")
	default:
		g.say(fine, "Both records are there already. Keep them: next time only their values change.")
	}
}

// handStageSaid is stageSaid for a record written by hand.
func handStageSaid(s issuer.Stage) string {
	switch s {
	case issuer.StageVisible:
		return "the record is there; now the wait for the copies of it elsewhere"
	case issuer.StageCheck:
		return "Let's Encrypt looks"
	case issuer.StageFinish:
		return "Let's Encrypt has seen it"
	}
	return ""
}

// handLater is what root reads who leaves while a record waits.
func handLater(until time.Time) error {
	return errors.New("stopped. Nothing is lost: the value holds until " + until.UTC().Format("2 January 2006") + ", and Borte looks for it on its own." +
		"\nTo see it again: " + getCertificate)
}
