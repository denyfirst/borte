// Package logsafe keeps secrets out of Borte's logs and audit records
// ([ADR 0007]).
//
// Nothing should ever hand a logger a secret, and tests hold the code to
// that. This package is the second wall: whatever reaches a log through it
// has every text that looks like a secret replaced by [Withheld]. It knows
// the shapes Borte's secrets take:
//
//   - a WireGuard key or preshared key, and any other 32-byte value written
//     in base64 or hex, such as a session token;
//   - a TOTP secret in base32, and an otpauth:// address that carries one;
//   - a six-digit code, a recovery code such as 7KQ4-M2XD-P9TA, and a setup
//     code such as K7QFM 2XR9P;
//   - a Telegram bot's token, also inside an address;
//   - a PEM private key.
//
// It errs towards withholding: a run of base64 letters long enough to hold
// 30 bytes is withheld whatever it was, unless it is made of one kind of
// character alone, as a long path of small letters is.
//
// [ADR 0007]: https://github.com/denyfirst/borte/blob/main/docs/adr/0007-admin-pages-and-sign-in.md
package logsafe

import (
	"context"
	"fmt"
	"log/slog"
	"regexp"
	"strings"
)

// Withheld stands in for a secret.
const Withheld = "[withheld]"

var (
	// A run of base64 or base64url letters long enough to hold 30 bytes,
	// with optional padding; see keyLike.
	base64Run = regexp.MustCompile(`[A-Za-z0-9+/_-]{40,}={0,2}`)
	hexRun    = regexp.MustCompile(`(?i)\b[0-9a-f]{32,}\b`)
	base32Run = regexp.MustCompile(`\b[A-Z2-7]{24,}=*`)
	otpauth   = regexp.MustCompile(`(?i)otpauth(-migration)?://\S*`)
	recovery  = regexp.MustCompile(`\b[A-Z0-9]{4}-[A-Z0-9]{4}-[A-Z0-9]{4}\b`)
	// A setup code: two groups of five letters of its alphabet, which leaves
	// out 0, 1, I and O. Every setup code holds a digit, and only a match
	// that does is withheld, so a name such as TURAL ASLAN passes.
	setup     = regexp.MustCompile(`\b[2-9A-HJ-NP-Z]{5}[ -][2-9A-HJ-NP-Z]{5}\b`)
	sixDigits = regexp.MustCompile(`(^|[^0-9])[0-9]{6}([^0-9]|$)`)
	// A Telegram bot's token: the bot's number, a colon, and 35 letters.
	botToken = regexp.MustCompile(`[0-9]{5,16}:[A-Za-z0-9_-]{30,}`)
	pem      = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?(-----END [A-Z0-9 ]*PRIVATE KEY-----|$)`)
)

// keyLike reports whether a long base64 run may be a secret: it is padded,
// as a 32-byte key is, or it mixes at least two of capitals, small letters
// and digits. A random 32-byte value lacks two of them fewer than once in
// 10^16 draws, but one in 1,500 lacks digits, so asking for all three would
// let keys by.
func keyLike(s string) bool {
	if strings.HasSuffix(s, "=") {
		return true
	}
	kinds := 0
	for _, set := range []string{"ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz", "0123456789"} {
		if strings.ContainsAny(s, set) {
			kinds++
		}
	}
	return kinds >= 2
}

// Clean returns s with every text that looks like a secret replaced by
// Withheld. Withholding one secret can bare another, as six digits before a
// base32 run do, so Clean repeats until nothing changes; it ends, because
// Withheld matches no shape and every round withholds more of s.
func Clean(s string) string {
	for {
		c := cleanOnce(s)
		if c == s {
			return s
		}
		s = c
	}
}

func cleanOnce(s string) string {
	s = pem.ReplaceAllString(s, Withheld)
	s = otpauth.ReplaceAllString(s, Withheld)
	s = botToken.ReplaceAllString(s, Withheld)
	s = base64Run.ReplaceAllStringFunc(s, func(m string) string {
		if keyLike(m) {
			return Withheld
		}
		return m
	})
	s = hexRun.ReplaceAllString(s, Withheld)
	s = base32Run.ReplaceAllString(s, Withheld)
	s = recovery.ReplaceAllString(s, Withheld)
	s = setup.ReplaceAllStringFunc(s, func(m string) string {
		if strings.ContainsAny(m, "23456789") {
			return Withheld
		}
		return m
	})
	return sixDigits.ReplaceAllString(s, "${1}"+Withheld+"${2}")
}

// Secret reports whether s holds anything Clean would withhold.
func Secret(s string) bool { return Clean(s) != s }

// Handler passes records on to another handler with their message and every
// text attribute cleaned, groups and resolved values included.
type Handler struct{ next slog.Handler }

// NewHandler wraps next.
func NewHandler(next slog.Handler) *Handler { return &Handler{next: next} }

// Enabled implements slog.Handler.
func (h *Handler) Enabled(ctx context.Context, l slog.Level) bool { return h.next.Enabled(ctx, l) }

// Handle implements slog.Handler.
func (h *Handler) Handle(ctx context.Context, r slog.Record) error {
	out := slog.NewRecord(r.Time, r.Level, Clean(r.Message), r.PC)
	r.Attrs(func(a slog.Attr) bool {
		out.AddAttrs(clean(a))
		return true
	})
	return h.next.Handle(ctx, out)
}

// WithAttrs implements slog.Handler.
func (h *Handler) WithAttrs(attrs []slog.Attr) slog.Handler {
	cleaned := make([]slog.Attr, len(attrs))
	for i, a := range attrs {
		cleaned[i] = clean(a)
	}
	return &Handler{next: h.next.WithAttrs(cleaned)}
}

// WithGroup implements slog.Handler.
func (h *Handler) WithGroup(name string) slog.Handler {
	return &Handler{next: h.next.WithGroup(Clean(name))}
}

func clean(a slog.Attr) slog.Attr {
	v := a.Value.Resolve()
	key := Clean(a.Key)
	switch v.Kind() {
	case slog.KindString:
		return slog.String(key, Clean(v.String()))
	case slog.KindGroup:
		group := v.Group()
		cleaned := make([]any, len(group))
		for i, g := range group {
			cleaned[i] = clean(g)
		}
		return slog.Group(key, cleaned...)
	case slog.KindAny:
		// An error, a Stringer, a byte slice or anything else is logged as
		// its text; that text is cleaned like any other.
		return slog.String(key, Clean(fmt.Sprint(v.Any())))
	}
	return slog.Attr{Key: key, Value: v}
}
