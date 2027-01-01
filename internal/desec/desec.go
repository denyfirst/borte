// Package desec writes the ACME challenge record at deSEC
// (https://desec.io), the one DNS provider `borte-certd` speaks to
// ([ADR 0009]).
//
// The token must write one record set and nothing else. A token that can
// manage tokens is refused, since it could give itself any other power, and
// so is one whose own policies let it write anything but the challenge
// record: deSEC lets a token read its policies, given the token's ID. The
// client adds and removes only its own value in a TXT
// record set, so another value there stays. It follows no redirect, sends
// the token only in the Authorization header and only over HTTPS, reads at
// most a bounded answer, and never puts the token, or anything deSEC sent,
// into an error.
//
// [ADR 0009]: https://github.com/denyfirst/borte/blob/main/docs/adr/0009-borte-certd.md
package desec

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/denyfirst/borte/internal/hostname"
)

// Endpoint is deSEC's API.
const Endpoint = "https://desec.io/api/v1/"

// web is the host of deSEC's own pages.
const web = "desec.io"

// Bounds.
const (
	// MaxToken is the longest token taken. deSEC's are 28 characters.
	MaxToken = 128
	// idLen is the length of a token's ID, a UUID as deSEC writes it.
	idLen = 36
	// MaxCredential is the longest credential taken: an ID, a space and a
	// token.
	MaxCredential = idLen + 1 + MaxToken
	// maxAnswer bounds every answer read.
	maxAnswer = 1 << 20
	// maxValue is the longest TXT value written. An ACME DNS-01 value is
	// 43 characters.
	maxValue = 255
	// maxWait is the longest deSEC may ask to wait before a request is
	// tried again; a longer wait fails the request.
	maxWait = 30 * time.Second
	// tries bounds how often one request is sent while deSEC asks to wait.
	tries = 3
	// maxTTL is the longest TTL deSEC takes.
	maxTTL = 86400
)

// Refusals and failures. None holds the token or deSEC's own words.
var (
	// ErrToken is a token deSEC refused: wrong, expired, used from an
	// address it is not allowed from, or not allowed to write the record.
	ErrToken = errors.New("desec: the token was refused")
	// ErrTokenPower is a token that can manage deSEC tokens.
	ErrTokenPower = errors.New("desec: the token can manage tokens")
	// ErrTokenWide is a token whose policies let it write more than the
	// challenge record.
	ErrTokenWide = errors.New("desec: the token may write more than the challenge record")
	// ErrTokenID is an ID that is not the token's own: deSEC shows a token
	// only its own policies.
	ErrTokenID = errors.New("desec: the ID is not the token's")
	// ErrNoZone is a name that none of the token's zones holds.
	ErrNoZone = errors.New("desec: no zone of the token holds the name")
	// ErrBusy is deSEC asking to wait longer than the client does.
	ErrBusy = errors.New("desec: deSEC asks to wait")
	// ErrRefused is a change deSEC refused as invalid.
	ErrRefused = errors.New("desec: deSEC refused the change")
	// ErrAnswer is an answer that could not be read, or a status the
	// client does not expect.
	ErrAnswer = errors.New("desec: deSEC's answer could not be read")
	// ErrDown is deSEC out of reach, or failing on its side.
	ErrDown = errors.New("desec: deSEC could not be reached, or failed")
	// ErrInput is a token, name or value the client does not send.
	ErrInput = errors.New("desec: invalid input")
)

// Client speaks to deSEC with one token.
type Client struct {
	endpoint *url.URL
	http     *http.Client
	id       string
	token    string
	sleep    func(context.Context, time.Duration) error
}

// New returns a client of deSEC's API with the token whose ID is id,
// sending through hc, whose redirects it never follows.
func New(id, token string, hc *http.Client) (*Client, error) { return NewAt(Endpoint, id, token, hc) }

// NewAt returns a client of the API at endpoint, an HTTPS address ending in
// a slash; tests and the lab use it for a fake deSEC.
func NewAt(endpoint, id, token string, hc *http.Client) (*Client, error) {
	if !ValidID(id) {
		return nil, ErrInput
	}
	return newAt(endpoint, id, token, hc)
}

// NewWithoutID is NewAt for a token whose ID is not known yet. Such a client
// only checks the token and finds its zones: Narrow gives ErrInput, since no path
// with an empty part is sent.
func NewWithoutID(endpoint, token string, hc *http.Client) (*Client, error) {
	return newAt(endpoint, "", token, hc)
}

func newAt(endpoint, id, token string, hc *http.Client) (*Client, error) {
	u, err := url.Parse(endpoint)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" ||
		!strings.HasSuffix(u.Path, "/") || !ValidToken(token) || hc == nil {
		return nil, ErrInput
	}
	own := *hc
	own.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &Client{endpoint: u, http: &own, id: id, token: token, sleep: sleep}, nil
}

// ValidID reports whether id is a token's ID as deSEC writes it: a UUID in
// lower-case hex, so it goes into a path as it is.
func ValidID(id string) bool {
	if len(id) != idLen {
		return false
	}
	for i := range len(id) {
		switch c := id[i]; i {
		case 8, 13, 18, 23:
			if c != '-' {
				return false
			}
		default:
			if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
				return false
			}
		}
	}
	return true
}

// IDIn returns the token's ID in what root pasted: the address of the page on
// which deSEC shows the token's policies, or the ID alone. An address anywhere
// else is not taken.
func IDIn(pasted string) (id string, ok bool) {
	pasted = strings.TrimSpace(pasted)
	if ValidID(pasted) {
		return pasted, true
	}
	if !strings.Contains(pasted, "://") {
		pasted = "https://" + pasted // some browsers leave it out
	}
	u, err := url.Parse(pasted)
	if err != nil || u.Scheme != "https" || u.Host != web || u.User != nil {
		return "", false
	}
	id, ok = strings.CutPrefix(strings.TrimSuffix(u.Path, "/"), "/tokens/")
	id = strings.TrimSuffix(id, "/policies")
	return id, ok && ValidID(id)
}

// Credential is what borte-certd keeps of a token: its ID, a space, and the
// token. The token holds no space, so the two part again where they met.
func Credential(id, token string) ([]byte, error) {
	if !ValidID(id) || !ValidToken(token) {
		return nil, ErrInput
	}
	return []byte(id + " " + token), nil
}

// FromCredential returns a credential's ID and token.
func FromCredential(b []byte) (id, token string, err error) {
	id, token, ok := strings.Cut(string(b), " ")
	if !ok || !ValidID(id) || !ValidToken(token) {
		return "", "", ErrInput
	}
	return id, token, nil
}

// ValidToken reports whether token can be sent: 1 to MaxToken printable
// ASCII characters without a space, so it cannot break the header it
// travels in.
func ValidToken(token string) bool {
	if token == "" || len(token) > MaxToken {
		return false
	}
	for i := range len(token) {
		if token[i] <= ' ' || token[i] > '~' {
			return false
		}
	}
	return true
}

// validValue reports whether value can be written into a TXT record as it
// is: an ACME value is base64url, so nothing needs escaping.
func validValue(v string) bool {
	if v == "" || len(v) > maxValue {
		return false
	}
	return !strings.ContainsFunc(v, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_')
	})
}

func sleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// Check refuses a token that can manage tokens. deSEC lists tokens only to
// a token that can manage them, and answers 403 to any other.
func (c *Client) Check(ctx context.Context) error {
	status, err := c.do(ctx, http.MethodGet, "auth/tokens/", nil, nil)
	switch {
	case err != nil:
		return err
	case status == http.StatusForbidden:
		return nil
	case status == http.StatusOK:
		return ErrTokenPower
	}
	return c.failure(status)
}

// Zone returns the token's zone that holds name.
func (c *Client) Zone(ctx context.Context, name string) (string, error) {
	if !hostname.ValidRecord(name) {
		return "", ErrInput
	}
	var zones []struct {
		Name string `json:"name"`
	}
	status, err := c.do(ctx, http.MethodGet, "domains/", url.Values{"owns_qname": {name}}, &zones)
	if err != nil {
		return "", err
	}
	if status != http.StatusOK {
		return "", c.failure(status)
	}
	switch len(zones) {
	case 0:
		return "", ErrNoZone
	case 1:
		if _, ok := hostname.Under(name, zones[0].Name); ok && hostname.ValidRecord(zones[0].Name) {
			return zones[0].Name, nil
		}
	}
	return "", ErrAnswer
}

// Policy is one of a token's policies for record sets, as deSEC lists them. A
// field left null matches every value.
type Policy struct {
	Domain  *string `json:"domain"`
	Subname *string `json:"subname"`
	Type    *string `json:"type"`
}

// first reports whether p is the default policy, which every set no other
// policy names falls to.
func (p Policy) first() bool { return p.Domain == nil && p.Subname == nil && p.Type == nil }

// is reports whether p is for sub's TXT record set in zone, and no other.
func (p Policy) is(zone, sub string) bool {
	return p.Domain != nil && p.Subname != nil && p.Type != nil && *p.Domain == zone && *p.Subname == sub && *p.Type == "TXT"
}

// Valid reports whether p's values can be shown: root's terminal shows them.
func (p Policy) Valid() bool {
	for _, v := range []*string{p.Domain, p.Subname, p.Type} {
		if v != nil && (len(*v) > hostname.MaxName || strings.ContainsFunc(*v, func(r rune) bool { return r <= ' ' || r > '~' })) {
			return false
		}
	}
	return true
}

// FaultKind is what a token's policies have wrong.
type FaultKind string

// The kinds of a Fault.
const (
	// FaultNoDefault is a token without the default policy. deSEC takes no
	// other policy before that one, so it has none and may write every set.
	FaultNoDefault FaultKind = "no default"
	// FaultDefaultWrites is a default policy that may write.
	FaultDefaultWrites FaultKind = "default writes"
	// FaultOther is a policy that may write another set than the record's, or
	// more than it.
	FaultOther FaultKind = "other"
	// FaultOff is a policy for the record that may not write it.
	FaultOff FaultKind = "off"
	// FaultNoPolicy is a token with no policy for the record.
	FaultNoPolicy FaultKind = "no policy"
)

// Fault is the first thing wrong with a token's policies, so that root is told
// what to change. It is ErrTokenWide, or ErrToken when the token may write
// nothing at all.
type Fault struct {
	Kind FaultKind `json:"kind"`
	// Policy is the one that lets the token write what it should not, and
	// Beside is set when the policy for the record is there too (FaultOther).
	Policy Policy `json:"policy,omitzero"`
	Beside bool   `json:"beside,omitempty"`
}

// Valid reports whether f is a fault, with nothing in it that cannot be shown.
func (f Fault) Valid() bool {
	switch f.Kind {
	case FaultOther:
		return f.Policy.Valid()
	case FaultNoDefault, FaultDefaultWrites, FaultOff, FaultNoPolicy:
		return f == Fault{Kind: f.Kind}
	}
	return false
}

func (f *Fault) Error() string { return f.Unwrap().Error() }

// Unwrap returns the refusal f is.
func (f *Fault) Unwrap() error {
	if f.Kind == FaultOff || f.Kind == FaultNoPolicy {
		return ErrToken
	}
	return ErrTokenWide
}

// Narrow refuses a token that may write anything but name's TXT record set
// in zone. The token's default policy, which every set no other policy
// names falls to, must not write, and every policy that writes must be the
// one for that set. A token without one is refused as deSEC refuses it
// later: it may not write the record. What is wrong is a *Fault.
func (c *Client) Narrow(ctx context.Context, zone, name string) error {
	if !hostname.ValidRecord(zone) || !hostname.ValidRecord(name) {
		return ErrInput
	}
	sub, ok := hostname.Under(name, zone)
	if !ok {
		return ErrInput
	}
	var got []struct {
		Policy
		PermWrite *bool `json:"perm_write"`
	}
	status, err := c.do(ctx, http.MethodGet, "auth/tokens/"+c.id+"/policies/rrsets/", nil, &got)
	switch {
	case err != nil:
		return err
	case status == http.StatusForbidden || status == http.StatusNotFound:
		return ErrTokenID
	case status != http.StatusOK:
		return c.failure(status)
	}
	defaults, open := 0, false    // the default policy
	there, writes := false, false // the one for the record
	var other *Policy             // the first that writes something else
	for _, p := range got {
		switch {
		case p.PermWrite == nil || !p.Valid():
			return ErrAnswer
		case p.first():
			defaults++
			open = *p.PermWrite
		case p.is(zone, sub):
			there, writes = true, writes || *p.PermWrite
		case *p.PermWrite && other == nil:
			other = &p.Policy
		}
	}
	switch {
	case defaults > 1:
		return ErrAnswer
	case defaults == 0:
		return &Fault{Kind: FaultNoDefault}
	case open:
		return &Fault{Kind: FaultDefaultWrites}
	case other != nil:
		return &Fault{Kind: FaultOther, Policy: *other, Beside: writes}
	case !there:
		return &Fault{Kind: FaultNoPolicy}
	case !writes:
		return &Fault{Kind: FaultOff}
	}
	return nil
}

// rrset is a TXT record set as deSEC writes and reads it.
type rrset struct {
	Subname string   `json:"subname"`
	Type    string   `json:"type"`
	TTL     int      `json:"ttl,omitempty"`
	Records []string `json:"records"`
}

// Add adds value to name's TXT record set in zone, making the set when it
// does not exist, with the zone's shortest TTL.
func (c *Client) Add(ctx context.Context, zone, name, value string) error {
	sub, err := c.place(zone, name, value)
	if err != nil {
		return err
	}
	set, found, err := c.read(ctx, zone, sub)
	if err != nil {
		return err
	}
	if slices.Contains(set.Records, quoted(value)) {
		return nil
	}
	if !found {
		if set.TTL, err = c.minimumTTL(ctx, zone); err != nil {
			return err
		}
	}
	set.Records = append(set.Records, quoted(value))
	return c.write(ctx, zone, set)
}

// Remove takes value out of name's TXT record set in zone; the set goes
// when nothing else is left in it. Removing what is not there is no error.
func (c *Client) Remove(ctx context.Context, zone, name, value string) error {
	sub, err := c.place(zone, name, value)
	if err != nil {
		return err
	}
	set, found, err := c.read(ctx, zone, sub)
	if err != nil || !found {
		return err
	}
	kept := slices.DeleteFunc(slices.Clone(set.Records), func(r string) bool { return r == quoted(value) })
	if len(kept) == len(set.Records) {
		return nil
	}
	set.Records = kept
	return c.write(ctx, zone, set)
}

// place checks zone, name and value, and returns name's subname in zone.
func (c *Client) place(zone, name, value string) (string, error) {
	if !hostname.ValidRecord(zone) || !hostname.ValidRecord(name) || !validValue(value) {
		return "", ErrInput
	}
	sub, ok := hostname.Under(name, zone)
	if !ok {
		return "", ErrInput
	}
	return sub, nil
}

func quoted(value string) string { return `"` + value + `"` }

// read returns the TXT record set at sub in zone, and whether it exists.
func (c *Client) read(ctx context.Context, zone, sub string) (rrset, bool, error) {
	at := sub
	if at == "" {
		at = "@"
	}
	set := rrset{Subname: sub, Type: "TXT"}
	var got rrset
	status, err := c.do(ctx, http.MethodGet, "domains/"+zone+"/rrsets/"+at+"/TXT/", nil, &got)
	switch {
	case err != nil:
		return set, false, err
	case status == http.StatusNotFound:
		return set, false, nil
	case status != http.StatusOK:
		return set, false, c.failure(status)
	}
	if got.Subname != sub || got.Type != "TXT" || got.TTL < 1 || got.TTL > maxTTL || len(got.Records) == 0 {
		return set, false, ErrAnswer
	}
	set.TTL, set.Records = got.TTL, got.Records
	return set, true, nil
}

// minimumTTL is the shortest TTL zone takes.
func (c *Client) minimumTTL(ctx context.Context, zone string) (int, error) {
	var z struct {
		Name       string `json:"name"`
		MinimumTTL int    `json:"minimum_ttl"`
	}
	status, err := c.do(ctx, http.MethodGet, "domains/"+zone+"/", nil, &z)
	switch {
	case err != nil:
		return 0, err
	case status == http.StatusNotFound:
		return 0, ErrNoZone
	case status != http.StatusOK:
		return 0, c.failure(status)
	case z.Name != zone || z.MinimumTTL < 1 || z.MinimumTTL > maxTTL:
		return 0, ErrAnswer
	}
	return z.MinimumTTL, nil
}

// write sends set in one bulk change, which makes, changes or, with no
// records, removes it.
func (c *Client) write(ctx context.Context, zone string, set rrset) error {
	if set.Records == nil {
		set.Records = []string{}
	}
	body, err := json.Marshal([]rrset{set})
	if err != nil {
		return err
	}
	status, err := c.do(ctx, http.MethodPatch, "domains/"+zone+"/rrsets/", nil, body)
	switch {
	case err != nil:
		return err
	case status == http.StatusNotFound:
		return ErrNoZone
	case status >= 200 && status < 300:
		return nil
	}
	return c.failure(status)
}

// failure names what a status means.
func (c *Client) failure(status int) error {
	switch {
	case status == http.StatusUnauthorized || status == http.StatusForbidden:
		return ErrToken
	case status == http.StatusBadRequest:
		return ErrRefused
	case status == http.StatusTooManyRequests:
		return ErrBusy
	case status >= 500:
		return ErrDown
	}
	return ErrAnswer
}

// do sends one request below the endpoint and reads a JSON answer into
// into when the status is 200. A body is sent as JSON when it is []byte.
// While deSEC answers 429 with a short Retry-After, the request is sent
// again, at most tries times.
func (c *Client) do(ctx context.Context, method, path string, query url.Values, body any) (int, error) {
	if !belowEndpoint(path) {
		return 0, ErrInput
	}
	// The endpoint's path ends in a slash, so path goes below it as it is,
	// its own trailing slash kept, as deSEC needs.
	target := *c.endpoint
	target.Path += path
	target.RawPath = ""
	target.RawQuery = query.Encode()
	var into any
	var payload []byte
	switch b := body.(type) {
	case []byte:
		payload = b
	case nil:
	default:
		into = b
	}
	for try := 1; ; try++ {
		var r io.Reader
		if payload != nil {
			r = bytes.NewReader(payload)
		}
		req, err := http.NewRequestWithContext(ctx, method, target.String(), r)
		if err != nil {
			return 0, ErrInput
		}
		req.Header.Set("Authorization", "Token "+c.token)
		req.Header.Set("Accept", "application/json")
		req.Header.Set("User-Agent", "borte-certd")
		if payload != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := c.http.Do(req)
		if err != nil {
			if ctx.Err() != nil {
				return 0, ctx.Err()
			}
			return 0, ErrDown
		}
		data, rerr := io.ReadAll(io.LimitReader(resp.Body, maxAnswer+1))
		_ = resp.Body.Close()
		if rerr != nil || len(data) > maxAnswer {
			return 0, ErrAnswer
		}
		if resp.StatusCode == http.StatusTooManyRequests {
			wait, ok := retryAfter(resp.Header.Get("Retry-After"))
			if !ok || wait > maxWait || try >= tries {
				return resp.StatusCode, nil
			}
			if err := c.sleep(ctx, wait); err != nil {
				return 0, err
			}
			continue
		}
		if resp.StatusCode == http.StatusOK && into != nil {
			if json.Unmarshal(data, into) != nil {
				return 0, ErrAnswer
			}
		}
		return resp.StatusCode, nil
	}
}

// belowEndpoint reports whether path, relative and ending in a slash, stays
// below the endpoint as it is: no empty, dot or dot-dot segment, and
// nothing a URL would read as escaped, a query or a fragment. The paths the
// client builds hold only names hostname.ValidRecord took, so this refuses
// only a path the client should never have built.
func belowEndpoint(path string) bool {
	rest, ok := strings.CutSuffix(path, "/")
	if !ok || rest == "" {
		return false
	}
	for seg := range strings.SplitSeq(rest, "/") {
		if seg == "" || seg == "." || seg == ".." || strings.ContainsAny(seg, `?#%\`) {
			return false
		}
	}
	return true
}

// retryAfter reads a Retry-After of whole seconds, as deSEC sends it.
func retryAfter(v string) (time.Duration, bool) {
	n, err := strconv.Atoi(strings.TrimSpace(v))
	if err != nil || n < 0 || n > 86400 {
		return 0, false
	}
	return time.Duration(n) * time.Second, true
}
