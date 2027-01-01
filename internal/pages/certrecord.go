package pages

import (
	"slices"
	"strings"
	"time"

	"github.com/denyfirst/borte/internal/hostname"
	"github.com/denyfirst/borte/internal/issuer"
)

// This file draws the DNS records that somebody writes by hand ([ADR 0022]):
// one card above the certificates they are for, with what to write and how far
// it has come.
//
// [ADR 0022]: https://github.com/denyfirst/borte/blob/main/docs/adr/0022-the-dns-you-have.md

// recordView is that card.
type recordView struct {
	Tone  string
	Whose string // the certificates it is for
	Title string
	// Zone is the domain whose DNS it goes into, kept at Servers, and After
	// what else there is to know.
	Zone, After string
	Servers     []string
	// Name is as DNS hosts ask for it, without the zone. Apex is true when it
	// is the zone's own name, which some of them write as @.
	Name   string
	Apex   bool
	Values []recordValue
	Until  time.Time
	// There is every record found, so Borte orders, from GoesOn when that is
	// not now.
	There  bool
	GoesOn time.Time
	// Say is how far they have come, as an admin's look found at Looked, and
	// Failed why one could not look.
	Say     string
	Looked  time.Time
	Failed  string
	Looking bool
	Look    string // the button's words
}

// recordValue is one value: Label says which, when there are two.
type recordValue struct {
	Label, Value string
	There        bool
}

// recordsOf draws the records that cards wait for, one card for each place they
// go to, and sets which of cards has the button that asks for one. Both of the
// gate's go to one place, unless its DNS changed since one was shown. While an
// order runs, none is asked for.
func recordsOf(cards []*certView, now time.Time) []*recordView {
	running := slices.ContainsFunc(cards, func(v *certView) bool { return v.Running != "" })
	var places []issuer.Place
	waits := map[issuer.Place][]*certView{}
	asked := false
	for _, v := range cards {
		switch {
		case v.Waits():
			at := v.Record.At
			if waits[at] == nil {
				places = append(places, at)
			}
			waits[at] = append(waits[at], v)
		case v.Asks(now) && !running:
			v.Show, v.Beside = !asked, asked
			asked = true
		}
	}
	var out []*recordView
	for _, at := range places {
		out = append(out, recordOf(at, waits[at], now))
	}
	return out
}

// recordOf draws the records at, for the certificates of cards.
func recordOf(at issuer.Place, cards []*certView, now time.Time) *recordView {
	v := &recordView{Tone: "wait", Zone: at.Zone, There: true}
	var records []issuer.Hand
	var whose []string
	running := false
	for _, c := range cards {
		r := c.Record
		records = append(records, r)
		label := "Pages"
		if c.Places {
			label = "Web places"
			whose = append(whose, "the web places")
		} else {
			whose = append(whose, "these pages")
		}
		ready := r.Seen.Ready() || c.Running != ""
		if r.Value != "" {
			v.Values = append(v.Values, recordValue{Label: label, Value: r.Value, There: ready})
		}
		if v.Until.IsZero() || r.Until.Before(v.Until) {
			v.Until = r.Until
		}
		v.There = v.There && ready
		v.Looking = v.Looking || c.Looking
		if c.Looked.After(v.Looked) {
			v.Looked = c.Looked
		}
		if v.Failed == "" {
			v.Failed = c.LookFailed
		}
		running = running || c.Running != ""
		if c.Tone == "bad" || c.Tone == "warn" && v.Tone == "wait" {
			v.Tone = c.Tone
		}
	}
	// The pages' order goes first, so its wait is the one that counts.
	if first := cards[0].After; !running && first.After(now.Add(time.Minute)) {
		v.GoesOn = first
	}
	v.Whose = strings.Join(whose, " and ")
	v.Whose = strings.ToUpper(v.Whose[:1]) + v.Whose[1:]
	if v.There {
		v.Tone = "wait"
		v.Title = [...]string{"No record is needed this time", "The record is there", "Both records are there"}[min(len(v.Values), 2)]
		return v
	}
	v.Servers = cards[0].Record.Servers
	v.Title, v.After = issuer.WhatToWrite(records)
	if v.Name, _ = hostname.Under(at.Name, at.Zone); v.Name == "" {
		v.Name, v.Apex = at.Name, true
	}
	if !v.Looked.IsZero() {
		v.Say = issuer.NotYet(records)
	}
	switch {
	case v.Looking:
		v.Look = "Looking…"
	case !v.Looked.IsZero() || v.Failed != "":
		v.Look = "Look again"
	case len(issuer.ToWrite(records)) > 1:
		v.Look = "Look for them"
	default:
		v.Look = "Look for it"
	}
	return v
}
