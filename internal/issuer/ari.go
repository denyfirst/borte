package issuer

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/cryptobyte"
	cbasn1 "golang.org/x/crypto/cryptobyte/asn1"
)

// When the CA is asked again about a certificate's renewal (ACME Renewal
// Information, RFC 9773).
const (
	// MinAsk and MaxAsk bound the CA's Retry-After.
	MinAsk = time.Hour
	MaxAsk = 24 * time.Hour
	// AskAfterError is the wait after an error the RFC calls long-term: an
	// answer that cannot be read, no Retry-After, a refusal.
	AskAfterError = 6 * time.Hour
	// AskAfterOutage is the wait after the CA could not be reached or
	// failed on its side.
	AskAfterOutage = time.Hour
	// AskWithoutARI is the wait when the CA offers no renewal information.
	AskWithoutARI = 24 * time.Hour
	// maxInfo bounds an answer about renewal, and the CA's directory.
	maxInfo = 64 << 10
)

var errInfo = errors.New("issuer: the renewal information cannot be read")

// Window is the time the CA suggests renewing a certificate in.
type Window struct {
	Start, End time.Time
}

// Renewal is when to renew a certificate, and when to ask the CA again.
type Renewal struct {
	// At is when to renew; at or before now means now.
	At time.Time
	// Ask is when to ask the CA again.
	Ask time.Time
	// FromCA is set when At lies in the window the CA suggested, and unset
	// when it is two thirds into the certificate's life.
	FromCA bool
}

// ariState is the CA's renewalInfo address, once read, and the last window
// read for each certificate with the time chosen in it, so one window keeps
// one time.
type ariState struct {
	info   string
	chosen []chosen // the last asked about first, at most maxChosen
}

// chosen is the time chosen in one certificate's window.
type chosen struct {
	id     string
	window Window
	at     time.Time
}

// maxChosen bounds the windows kept: the gate's two certificates and the
// two they replaced.
const maxChosen = 4

// find returns the place of id's window in s.chosen, or -1.
func (s *ariState) find(id string) int {
	return slices.IndexFunc(s.chosen, func(c chosen) bool { return c.id == id })
}

// keep puts c first, in place of the window kept for its certificate, and
// drops what is past maxChosen.
func (s *ariState) keep(c chosen) {
	if n := s.find(c.id); n >= 0 {
		s.chosen = slices.Delete(s.chosen, n, n+1)
	}
	s.chosen = slices.Insert(s.chosen, 0, c)
	s.chosen = s.chosen[:min(len(s.chosen), maxChosen)]
}

// CertID is a certificate's identifier at the CA (RFC 9773, section 4.1):
// the key identifier of its issuer and its serial number's DER content,
// each in base64url without padding, joined by a dot.
func CertID(leaf *x509.Certificate) (string, error) {
	if len(leaf.AuthorityKeyId) == 0 || leaf.SerialNumber == nil || leaf.SerialNumber.Sign() <= 0 {
		return "", errInfo
	}
	var b cryptobyte.Builder
	b.AddASN1BigInt(leaf.SerialNumber)
	der, err := b.Bytes()
	if err != nil {
		return "", errInfo
	}
	in := cryptobyte.String(der)
	var serial cryptobyte.String
	if !in.ReadASN1(&serial, cbasn1.INTEGER) || !in.Empty() {
		return "", errInfo
	}
	enc := base64.RawURLEncoding
	return enc.EncodeToString(leaf.AuthorityKeyId) + "." + enc.EncodeToString(serial), nil
}

// ReadWindow reads the CA's answer about a certificate's renewal: a
// suggested window whose end is after its start.
func ReadWindow(body []byte) (Window, error) {
	if len(body) > maxInfo {
		return Window{}, errInfo
	}
	var info struct {
		SuggestedWindow *struct {
			Start *string `json:"start"`
			End   *string `json:"end"`
		} `json:"suggestedWindow"`
	}
	if json.Unmarshal(body, &info) != nil || info.SuggestedWindow == nil ||
		info.SuggestedWindow.Start == nil || info.SuggestedWindow.End == nil {
		return Window{}, errInfo
	}
	start, err1 := time.Parse(time.RFC3339, *info.SuggestedWindow.Start)
	end, err2 := time.Parse(time.RFC3339, *info.SuggestedWindow.End)
	if err1 != nil || err2 != nil || !end.After(start) {
		return Window{}, errInfo
	}
	return Window{Start: start.UTC(), End: end.UTC()}, nil
}

// askAgain reads a Retry-After, in seconds or as an HTTP date, and bounds
// it to MinAsk and MaxAsk. It is unset when missing or unreadable.
func askAgain(v string, now time.Time) (time.Duration, bool) {
	v = strings.TrimSpace(v)
	var d time.Duration
	if n, err := strconv.ParseUint(v, 10, 32); err == nil {
		d = time.Duration(n) * time.Second
	} else if t, err := http.ParseTime(v); err == nil {
		d = t.Sub(now)
	} else {
		return 0, false
	}
	return min(max(d, MinAsk), MaxAsk), true
}

// MaxCertID bounds a certificate's identifier at the CA.
const MaxCertID = 128

// ValidCertID reports whether id has CertID's form: two non-empty parts in
// canonical base64url without padding, joined by a dot, at most MaxCertID
// characters in all.
func ValidCertID(id string) bool {
	if len(id) > MaxCertID {
		return false
	}
	aki, serial, ok := strings.Cut(id, ".")
	// Decoding skips line ends, and takes bits past the last byte; only
	// the one form the bytes encode to is taken.
	enc := base64.RawURLEncoding
	a, err1 := enc.DecodeString(aki)
	s, err2 := enc.DecodeString(serial)
	return ok && err1 == nil && err2 == nil && len(a) > 0 && len(s) > 0 &&
		enc.EncodeToString(a) == aki && enc.EncodeToString(s) == serial
}

// Held is what renewal needs of the certificate in use: its life, and its
// identifier at the CA.
type Held struct {
	// ID is the identifier CertID gives, or "" when the certificate has
	// none, which leaves the CA unasked.
	ID                  string
	NotBefore, NotAfter time.Time
}

// HeldOf reads Held from leaf.
func HeldOf(leaf *x509.Certificate) Held {
	id, err := CertID(leaf)
	if err != nil {
		id = ""
	}
	return Held{ID: id, NotBefore: leaf.NotBefore, NotAfter: leaf.NotAfter}
}

// TwoThirds is two thirds into the certificate's life.
func (h Held) TwoThirds() time.Time {
	life := h.NotAfter.Sub(h.NotBefore)
	return h.NotBefore.Add(life / 3 * 2)
}

// Renewal says when to renew h, the certificate in use, as the CA suggests;
// without the CA's word, at two thirds of its life. An expired certificate,
// or a life that ends before it begins, is renewed now, without asking. Its
// times are whole seconds, as borte-certd's answer carries them.
func (i *Issuer) Renewal(ctx context.Context, h Held) Renewal {
	return i.renewal(ctx, h).Whole()
}

// Whole is r in whole seconds, the only times borte-certd's answer to borted
// carries: At rounded down, so a certificate is never renewed later than
// chosen, and Ask rounded up, so the CA is never asked again before it said.
// A time from the clock, a window's or two thirds of a life is rarely whole,
// and an answer that is not was never sent.
func (r Renewal) Whole() Renewal {
	ask := r.Ask.Truncate(time.Second)
	if ask.Before(r.Ask) {
		ask = ask.Add(time.Second)
	}
	return Renewal{At: r.At.Truncate(time.Second), Ask: ask, FromCA: r.FromCA}
}

func (i *Issuer) renewal(ctx context.Context, h Held) Renewal {
	now := i.clock()
	if !now.Before(h.NotAfter) || !h.NotBefore.Before(h.NotAfter) {
		return Renewal{At: now, Ask: now.Add(AskAfterOutage)}
	}
	fallback := Renewal{At: h.TwoThirds(), Ask: now.Add(AskAfterError)}
	id := h.ID
	if !ValidCertID(id) {
		return fallback
	}
	base, err := i.renewalInfo(ctx)
	switch {
	case errors.Is(err, errOutage):
		fallback.Ask = now.Add(AskAfterOutage)
		return i.lastOr(id, fallback)
	case err != nil:
		return i.lastOr(id, fallback)
	case base == "":
		fallback.Ask = now.Add(AskWithoutARI)
		return fallback
	}
	w, wait, err := i.window(ctx, base+"/"+id, now)
	switch {
	case errors.Is(err, errOutage):
		fallback.Ask = now.Add(AskAfterOutage)
		return i.lastOr(id, fallback)
	case err != nil:
		return i.lastOr(id, fallback)
	}
	at := i.choose(id, w)
	if !at.Before(h.NotAfter) {
		return fallback
	}
	return Renewal{At: at, Ask: now.Add(wait), FromCA: true}
}

// choose picks a time in w, uniform and new for each new window, and keeps
// it while the CA suggests the same window for the same certificate.
func (i *Issuer) choose(id string, w Window) time.Time {
	i.ariMu.Lock()
	defer i.ariMu.Unlock()
	c := chosen{id: id, window: w}
	if n := i.ari.find(id); n >= 0 && i.ari.chosen[n].window == w {
		c = i.ari.chosen[n]
	} else {
		c.at = w.Start.Add(time.Duration(i.uniform(int64(w.End.Sub(w.Start)))))
	}
	i.ari.keep(c)
	return c.at
}

// lastOr is the time chosen in the last window read for the certificate,
// with fallback's next question, or fallback when there is none.
func (i *Issuer) lastOr(id string, fallback Renewal) Renewal {
	i.ariMu.Lock()
	defer i.ariMu.Unlock()
	if n := i.ari.find(id); n >= 0 {
		return Renewal{At: i.ari.chosen[n].at, Ask: fallback.Ask, FromCA: true}
	}
	return fallback
}

// errOutage is the CA out of reach, or failing on its side.
var errOutage = errors.New("issuer: the CA could not be reached")

// renewalInfo returns the renewalInfo address in the CA's directory, or ""
// when it has none.
func (i *Issuer) renewalInfo(ctx context.Context) (string, error) {
	i.ariMu.Lock()
	known := i.ari.info
	i.ariMu.Unlock()
	if known != "" {
		return known, nil
	}
	body, _, err := i.get(ctx, i.CA.DirectoryURL)
	if err != nil {
		return "", err
	}
	var dir struct {
		RenewalInfo *string `json:"renewalInfo"`
	}
	if json.Unmarshal(body, &dir) != nil {
		return "", errInfo
	}
	if dir.RenewalInfo == nil {
		return "", nil
	}
	u, err := url.Parse(*dir.RenewalInfo)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" {
		return "", errInfo
	}
	info := strings.TrimSuffix(u.String(), "/")
	i.ariMu.Lock()
	i.ari.info = info
	i.ariMu.Unlock()
	return info, nil
}

// window asks the CA about one certificate, and returns its window and
// when to ask again.
func (i *Issuer) window(ctx context.Context, address string, now time.Time) (Window, time.Duration, error) {
	body, header, err := i.get(ctx, address)
	if err != nil {
		return Window{}, 0, err
	}
	w, err := ReadWindow(body)
	if err != nil {
		return Window{}, 0, err
	}
	wait, ok := askAgain(header.Get("Retry-After"), now)
	if !ok {
		wait = AskAfterError
	}
	return w, wait, nil
}

// get reads address with the CA client's HTTP client.
func (i *Issuer) get(ctx context.Context, address string) ([]byte, http.Header, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return nil, nil, errInfo
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "borte-certd")
	hc := i.CA.HTTPClient
	if hc == nil {
		return nil, nil, errInfo
	}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, nil, errOutage
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxInfo+1))
	switch {
	case err != nil:
		return nil, nil, errOutage
	case resp.StatusCode >= 500:
		return nil, nil, errOutage
	case resp.StatusCode != http.StatusOK || len(body) > maxInfo:
		return nil, nil, errInfo
	}
	return body, resp.Header, nil
}
