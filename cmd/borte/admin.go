package main

import (
	"fmt"
	"io"
	"strings"

	"github.com/denyfirst/borte/internal/rootwire"
)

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

// sayRemoved tells root what became of a removed admin's device.
func sayRemoved(w io.Writer, name string, reply rootwire.Reply) error {
	device := reply.Device.String()
	switch reply.Fate {
	case rootwire.LeftSet:
		_, err := fmt.Fprintf(w, "%s is no longer an admin. Their device %s left the admin-device set and stays enrolled.\nTo remove it too: borte device revoke %s\n", name, device, device)
		return err
	case rootwire.WasOut:
		_, err := fmt.Fprintf(w, "%s is no longer an admin. Their device %s was already out of the admin-device set and stays enrolled.\nTo remove it too: borte device revoke %s\n", name, device, device)
		return err
	case rootwire.Revoked:
		_, err := fmt.Fprintf(w, "%s is no longer an admin, and their device %s is revoked: its tunnel, its access and its open connections are gone.\n", name, device)
		return err
	case rootwire.WasGone:
		_, err := fmt.Fprintf(w, "%s is no longer an admin. Their device %s was already gone: it was revoked, or its enrolment ended.\n", name, device)
		return err
	}
	return fmt.Errorf("%s is no longer an admin, but borted did not say what became of their device %s", name, device)
}
