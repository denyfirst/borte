package main

import "strings"

// groups writes text in groups of n letters, as apps show a key.
func groups(text string, n int) string {
	var b strings.Builder
	for i := 0; i < len(text); i += n {
		if i > 0 {
			b.WriteByte(' ')
		}
		b.WriteString(text[i:min(i+n, len(text))])
	}
	return b.String()
}

// quoteName writes an admin's name so a shell takes it as one argument of
// borte admin remove: in single quotes unless it is plain, and after --
// when it starts with a dash.
func quoteName(name string) string {
	plain := strings.IndexFunc(name, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("-._@", r))
	}) < 0
	dash := strings.HasPrefix(name, "-")
	if plain && !dash {
		return name
	}
	q := "'" + strings.ReplaceAll(name, "'", `'\''`) + "'"
	if dash {
		return "-- " + q
	}
	return q
}
