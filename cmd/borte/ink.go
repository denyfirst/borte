package main

import (
	"io"
	"strings"
)

// inked is root's terminal where it shows colours. Anything else borte writes
// to, a file or a pipe, gets the words alone.
type inked struct{ io.Writer }

// ink is how a terminal shows a piece of text: the parameters of ECMA-48's SGR.
// The colours are the terminal's own, so they suit its background.
type ink string

const (
	strong ink = "1"    // what is asked, and what to copy
	asks   ink = "36"   // the line root answers on
	good   ink = "32"   // all is well
	alert  ink = "1;33" // worth a look
	faint  ink = "2"    // only good to know
)

// painted is text in an ink where w shows colours. The words have to say the
// same without them: no colour says anything alone.
func painted(w io.Writer, i ink, text string) string {
	if _, ok := w.(inked); !ok || i == "" {
		return text
	}
	return "\x1b[" + string(i) + "m" + text + "\x1b[0m"
}

// question is a line root answers on, and what Enter takes stands out in it.
func question(w io.Writer, prompt string) string {
	before, rest, enters := strings.Cut(prompt, "Enter: ")
	if _, ok := w.(inked); !ok || !enters {
		return painted(w, asks, prompt)
	}
	end := len(strings.TrimRight(rest, ". "))
	for _, stop := range []string{", ", ". "} {
		if i := strings.Index(rest, stop); i >= 0 {
			end = min(end, i)
		}
	}
	return painted(w, asks, before+"Enter: \x1b[1m"+rest[:end]+"\x1b[22m"+rest[end:])
}

// marked is broken with its mark in the mark's own ink.
func marked(w io.Writer, mark, text string) string {
	return strings.Replace(broken(mark, text), mark, painted(w, map[string]ink{fine: good, look: alert, also: faint}[mark], mark), 1)
}

// valued is wrapped with all but first standing out. first is ASCII.
func valued(w io.Writer, first, text string) string {
	var out strings.Builder
	for line := range strings.Lines(wrapped(first, text)) {
		out.WriteString(line[:len(first)] + painted(w, strong, strings.TrimSuffix(line[len(first):], "\n")) + "\n")
	}
	return out.String()
}
