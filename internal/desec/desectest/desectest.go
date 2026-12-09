// Package desectest is a fake deSEC for tests and for the certificate lab.
// It keeps TXT record sets for the zones it is given, answers the part of
// deSEC's API that the desec client uses, as deSEC documents it and its
// source does, and is strict about what it is sent: a request it does not
// expect fails the test that started it.
package desectest

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
)

// MinimumTTL is every fake zone's shortest TTL.
const MinimumTTL = 3600

// Change is one write the fake took: the records left at sub in zone,
// none when the set was removed.
type Change struct {
	Zone, Sub string
	Records   []string
}

// Policy is one of a token's policies for record sets, as deSEC lists
// them; a nil field matches every value.
type Policy struct {
	Domain    *string `json:"domain"`
	Subname   *string `json:"subname"`
	Type      *string `json:"type"`
	PermWrite bool    `json:"perm_write"`
}

// Narrow returns the policies of a token that may write sub's TXT record
// set in zone and nothing else: a default policy that may not write, and
// one for that set that may.
func Narrow(zone, sub string) []Policy {
	txt := "TXT"
	return []Policy{{}, {Domain: &zone, Subname: &sub, Type: &txt, PermWrite: true}}
}

// Fake is a deSEC account with one token.
type Fake struct {
	Token string   // the only token taken
	ID    string   // the token's ID
	Zones []string // the account's zones
	Power bool     // the token may manage tokens
	// Policies are the token's. Without any, it may write every record
	// set, as at deSEC; SetPolicies changes them while the fake runs.
	Policies []Policy

	// Interfere, when set, sees each request first and may answer it
	// itself, returning true.
	Interfere func(w http.ResponseWriter, r *http.Request) bool
	// Changed, when set, is told each change after it is kept; the lab
	// copies it into its DNS server. An error answers 503 and keeps nothing.
	Changed func(Change) error

	t       testing.TB
	srv     *httptest.Server
	mu      sync.Mutex
	sets    map[[2]string]set
	changes []Change
}

type set struct {
	ttl     int
	records []string
}

// Start serves f over HTTPS on a loopback port until the test ends.
func Start(t testing.TB, f *Fake) *Fake {
	t.Helper()
	f.t, f.sets = t, map[[2]string]set{}
	f.srv = httptest.NewTLSServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.srv.Close)
	return f
}

// Endpoint is the fake's API address, as desec.NewAt takes it.
func (f *Fake) Endpoint() string { return f.srv.URL + "/api/v1/" }

// Client is an HTTP client that trusts the fake's certificate.
func (f *Fake) Client() *http.Client { return f.srv.Client() }

// Server is the fake's HTTPS server, for its certificate.
func (f *Fake) Server() *httptest.Server { return f.srv }

// Records returns the TXT records at sub in zone, as deSEC keeps them.
func (f *Fake) Records(zone, sub string) []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.sets[[2]string{zone, sub}].records)
}

// Put sets the records at sub in zone, as if written elsewhere.
func (f *Fake) Put(zone, sub string, records ...string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sets[[2]string{zone, sub}] = set{ttl: MinimumTTL, records: records}
}

// SetID gives the token id as its ID, as if another token were asked about.
func (f *Fake) SetID(id string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.ID = id
}

// SetPolicies gives the token ps in place of its policies.
func (f *Fake) SetPolicies(ps []Policy) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.Policies = slices.Clone(ps)
}

// mayWrite reports whether the token may write sub's set of type in zone.
// As at deSEC, the policy that names the most of the set decides, the
// zone counting most and the type least, and a token without policies
// may write every set. f.mu is held.
func (f *Fake) mayWrite(zone, sub, typ string) bool {
	if len(f.Policies) == 0 {
		return true
	}
	best, rank := false, -1
	for _, p := range f.Policies {
		r := 0
		for _, m := range []struct {
			field *string
			value string
			worth int
		}{{p.Domain, zone, 4}, {p.Subname, sub, 2}, {p.Type, typ, 1}} {
			switch {
			case m.field == nil:
			case *m.field == m.value:
				r += m.worth
			default:
				r = -1
			}
			if r < 0 {
				break
			}
		}
		if r > rank {
			best, rank = p.PermWrite, r
		}
	}
	return best
}

// Changes returns every change the fake took, in order.
func (f *Fake) Changes() []Change {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.changes)
}

func (f *Fake) answer(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if v != nil {
		_ = json.NewEncoder(w).Encode(v)
	}
}

func (f *Fake) zone(name string) (string, bool) {
	best := ""
	for _, z := range f.Zones {
		if (name == z || strings.HasSuffix(name, "."+z)) && len(z) > len(best) {
			best = z
		}
	}
	return best, best != ""
}

func (f *Fake) serve(w http.ResponseWriter, r *http.Request) {
	if f.Interfere != nil && f.Interfere(w, r) {
		return
	}
	if r.Header.Get("Authorization") != "Token "+f.Token {
		f.answer(w, http.StatusUnauthorized, map[string]string{"detail": "Invalid token."})
		return
	}
	path, ok := strings.CutPrefix(r.URL.Path, "/api/v1/")
	if !ok || !strings.HasSuffix(path, "/") {
		f.t.Errorf("desectest: unexpected path %q", r.URL.Path)
		f.answer(w, http.StatusNotFound, nil)
		return
	}
	parts := strings.Split(strings.TrimSuffix(path, "/"), "/")
	switch {
	case r.Method == http.MethodGet && len(parts) == 5 && parts[0] == "auth" && parts[1] == "tokens" && parts[3] == "policies" && parts[4] == "rrsets":
		// deSEC shows a token its own policies, and refuses any other ID.
		f.mu.Lock()
		own := f.ID
		f.mu.Unlock()
		if parts[2] != own {
			f.answer(w, http.StatusForbidden, map[string]string{"detail": "You do not have permission to perform this action."})
			return
		}
		f.mu.Lock()
		ps := slices.Clone(f.Policies)
		f.mu.Unlock()
		if ps == nil {
			ps = []Policy{}
		}
		f.answer(w, http.StatusOK, ps)
	case r.Method == http.MethodGet && path == "auth/tokens/":
		if f.Power {
			f.answer(w, http.StatusOK, []any{})
		} else {
			f.answer(w, http.StatusForbidden, map[string]string{"detail": "You do not have permission to perform this action."})
		}
	case r.Method == http.MethodGet && path == "domains/":
		q := r.URL.Query()
		if len(q) != 1 || len(q["owns_qname"]) != 1 {
			f.t.Errorf("desectest: unexpected query %q", r.URL.RawQuery)
			f.answer(w, http.StatusBadRequest, nil)
			return
		}
		out := []any{}
		if z, ok := f.zone(q.Get("owns_qname")); ok {
			out = append(out, map[string]any{"name": z, "minimum_ttl": MinimumTTL})
		}
		f.answer(w, http.StatusOK, out)
	case r.Method == http.MethodGet && len(parts) == 2 && parts[0] == "domains":
		if !slices.Contains(f.Zones, parts[1]) {
			f.answer(w, http.StatusNotFound, nil)
			return
		}
		f.answer(w, http.StatusOK, map[string]any{"name": parts[1], "minimum_ttl": MinimumTTL})
	case r.Method == http.MethodGet && len(parts) == 5 && parts[0] == "domains" && parts[2] == "rrsets" && parts[4] == "TXT":
		sub := parts[3]
		if sub == "@" {
			sub = ""
		}
		f.mu.Lock()
		s, ok := f.sets[[2]string{parts[1], sub}]
		f.mu.Unlock()
		if !slices.Contains(f.Zones, parts[1]) || !ok {
			f.answer(w, http.StatusNotFound, nil)
			return
		}
		f.answer(w, http.StatusOK, map[string]any{"subname": sub, "type": "TXT", "ttl": s.ttl, "records": s.records})
	case r.Method == http.MethodPatch && len(parts) == 3 && parts[0] == "domains" && parts[2] == "rrsets":
		f.patch(w, r, parts[1])
	default:
		f.t.Errorf("desectest: unexpected %s %s", r.Method, r.URL.Path)
		f.answer(w, http.StatusMethodNotAllowed, nil)
	}
}

func (f *Fake) patch(w http.ResponseWriter, r *http.Request, zone string) {
	if !slices.Contains(f.Zones, zone) {
		f.answer(w, http.StatusNotFound, nil)
		return
	}
	if r.Header.Get("Content-Type") != "application/json" {
		f.t.Errorf("desectest: a change came as %q", r.Header.Get("Content-Type"))
		f.answer(w, http.StatusUnsupportedMediaType, nil)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<16))
	if err != nil {
		f.answer(w, http.StatusBadRequest, nil)
		return
	}
	var sets []struct {
		Subname *string  `json:"subname"`
		Type    string   `json:"type"`
		TTL     int      `json:"ttl"`
		Records []string `json:"records"`
	}
	dec := json.NewDecoder(strings.NewReader(string(body)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&sets); err != nil || len(sets) != 1 || sets[0].Subname == nil || sets[0].Type != "TXT" || sets[0].Records == nil {
		f.t.Errorf("desectest: unexpected change %s", body)
		f.answer(w, http.StatusBadRequest, nil)
		return
	}
	s := sets[0]
	for _, rec := range s.Records {
		if len(rec) < 2 || rec[0] != '"' || rec[len(rec)-1] != '"' {
			f.t.Errorf("desectest: an unquoted TXT record %q", rec)
			f.answer(w, http.StatusBadRequest, nil)
			return
		}
	}
	k := [2]string{zone, *s.Subname}
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.mayWrite(zone, *s.Subname, s.Type) {
		f.answer(w, http.StatusForbidden, map[string]string{"detail": "Insufficient token permissions."})
		return
	}
	old := f.sets[k]
	ttl := s.TTL
	if ttl == 0 {
		ttl = old.ttl
	}
	if len(s.Records) > 0 && (ttl < MinimumTTL || ttl > 86400) {
		f.answer(w, http.StatusBadRequest, map[string]string{"ttl": "out of range"})
		return
	}
	c := Change{Zone: zone, Sub: *s.Subname, Records: slices.Clone(s.Records)}
	if f.Changed != nil {
		if err := f.Changed(c); err != nil {
			f.answer(w, http.StatusServiceUnavailable, nil)
			return
		}
	}
	if len(s.Records) == 0 {
		delete(f.sets, k)
	} else {
		f.sets[k] = set{ttl: ttl, records: s.Records}
	}
	f.changes = append(f.changes, c)
	f.answer(w, http.StatusOK, []any{})
}
