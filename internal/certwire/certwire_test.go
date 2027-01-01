package certwire

import (
	"bytes"
	"encoding/hex"
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/denyfirst/borte/internal/issuer"
)

var (
	t0   = time.Date(2026, 12, 7, 9, 0, 0, 0, time.UTC)
	held = issuer.Held{ID: "aYhba4dGQEHhs3uEe6CuLN4ByNQ.AIdlQyE", NotBefore: t0, NotAfter: t0.Add(45 * 24 * time.Hour)}
	csr  = []byte{0x30, 0x81, 0x9a, 1, 2, 3}
)

const (
	terms   = "https://letsencrypt.org/documents/LE-SA-v1.6-August-18-2025.pdf"
	dir     = "https://acme-v02.api.letsencrypt.org/directory"
	account = "https://acme-v02.api.letsencrypt.org/acme/acct/2741865306"
)

// yes is root's yes to Let's Encrypt, and byHand to it with records that a
// person writes.
var (
	yes    = issuer.Yes{Directory: dir, Terms: terms}
	byHand = issuer.Yes{Directory: dir, Terms: terms, Hand: true}
)

// record is one a person writes.
var record = issuer.Hand{At: issuer.Place{Name: "_acme-challenge.gate.example.org", Zone: "example.org"}, Servers: []string{"ns1.example.net", "ns2.example.net"},
	Value: "LoqXcYV8q5ONbJQxbmR7SCTNo3tiAXDfowyjxAjEuX0", Until: t0.Add(7 * 24 * time.Hour), Seen: issuer.SeenSome}

// changed is record after edit.
func changed(edit func(*issuer.Hand)) issuer.Hand {
	h := record
	edit(&h)
	return h
}

func requests() map[string]Request {
	return map[string]Request{
		"when":        {Verb: When, Held: held},
		"when, no ID": {Verb: When, Held: issuer.Held{NotBefore: t0, NotAfter: t0.Add(time.Second)}},
		"issue":       {Verb: Issue, CSR: csr, Yes: yes},
		"issue, longest": {Verb: Issue, CSR: bytes.Repeat([]byte{0x30}, issuer.MaxRequest), Yes: issuer.Yes{
			Directory: "https://x.test/" + strings.Repeat("a", issuer.MaxAddress-15), Terms: "https://x.test/" + strings.Repeat("a", issuer.MaxTerms-15)}},
		"state":         {Verb: State, Which: issuer.Pages},
		"state, places": {Verb: State, Which: issuer.Places},
		"terms":         {Verb: Terms},
		"issue by hand": {Verb: Issue, CSR: csr, Yes: byHand},
		"hand":          {Verb: Hand, Which: issuer.Pages, Yes: byHand},
		"hand, fresh":   {Verb: Hand, Which: issuer.Places, Yes: byHand, Fresh: true},
	}
}

func replies() map[string]struct {
	verb Verb
	r    Reply
} {
	type vr = struct {
		verb Verb
		r    Reply
	}
	chain := [][]byte{{0x30, 1}, bytes.Repeat([]byte{0x30}, MaxCert)}
	return map[string]vr{
		"renew":              {When, Reply{Kind: KindRenew, Renewal: issuer.Renewal{At: t0.Add(30 * 24 * time.Hour), Ask: t0.Add(6 * time.Hour), FromCA: true}}},
		"renew, own":         {When, Reply{Kind: KindRenew, Renewal: issuer.Renewal{At: t0, Ask: t0.Add(time.Hour)}}},
		"stage":              {Issue, Reply{Kind: KindStage, Stage: issuer.StageVisible}},
		"chain":              {Issue, Reply{Kind: KindChain, Chain: chain}},
		"longest chain":      {Issue, Reply{Kind: KindChain, Chain: bytes.SplitAfter(bytes.Repeat([]byte{0x30}, issuer.MaxChain), []byte{0x30})[:issuer.MaxChain]}},
		"failed":             {Issue, Reply{Kind: KindFailed, Stage: issuer.StageCheck, Reason: issuer.ReasonCAChallenge}},
		"failed, wait":       {Issue, Reply{Kind: KindFailed, Stage: issuer.StageOrder, Reason: issuer.ReasonCALimit, Wait: MaxWait}},
		"failed, another CA": {Issue, Reply{Kind: KindFailed, Stage: issuer.StageRequest, Reason: issuer.ReasonCAOther}},
		"failed, too soon":   {Issue, Reply{Kind: KindFailed, Stage: issuer.StageRequest, Reason: issuer.ReasonTooSoon, Wait: 15 * time.Minute}},
		"terms failed":       {Terms, Reply{Kind: KindFailed, Stage: issuer.StageAccount, Reason: issuer.ReasonCAUnreachable}},
		"terms":              {Terms, Reply{Kind: KindTerms, Terms: terms}},
		"hand":               {Hand, Reply{Kind: KindHand, Hand: record}},
		"hand, no servers":   {Hand, Reply{Kind: KindHand, Hand: changed(func(h *issuer.Hand) { h.Servers = nil })}},
		"hand, needless":     {Hand, Reply{Kind: KindHand, Hand: changed(func(h *issuer.Hand) { h.Value, h.Seen = "", issuer.SeenNeedless })}},
		"hand, at deSEC":     {Hand, Reply{Kind: KindHand, Hand: changed(func(h *issuer.Hand) { h.At.AtDeSEC = true })}},
		"hand failed":        {Hand, Reply{Kind: KindFailed, Stage: issuer.StageFind, Reason: issuer.ReasonNoRecord}},
		"status, new":        {State, Reply{Kind: KindStatus, Status: Status{Directory: dir}}},
		"status, running":    {State, Reply{Kind: KindStatus, Status: Status{Directory: dir, Account: account, Running: issuer.StageWrite}}},
		"status, issued":     {State, Reply{Kind: KindStatus, Status: Status{Directory: dir, Account: account, Last: Outcome{At: t0}}}},
		"status, last fail":  {State, Reply{Kind: KindStatus, Status: Status{Directory: dir, Last: Outcome{At: t0, Stage: issuer.StageToken, Reason: issuer.ReasonToken}}}},
	}
}

func TestEveryFormRoundTrips(t *testing.T) {
	for what, r := range requests() {
		b, err := Encode(r)
		if err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		got, err := Decode(b)
		if err != nil || !reflect.DeepEqual(got, r) {
			t.Errorf("%s: decoded %+v, %v", what, got, err)
		}
	}
	for what, x := range replies() {
		b, err := EncodeReply(x.verb, x.r)
		if err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		got, err := DecodeReply(x.verb, b)
		if err != nil || !reflect.DeepEqual(got, x.r) {
			t.Errorf("%s: decoded %+v, %v", what, got, err)
		}
		if x.r.Kind == KindStatus && got.Status.Last.Issued() != (what == "status, issued") {
			t.Errorf("%s: issued is %v", what, got.Status.Last.Issued())
		}
	}
}

// TestTheFormsKeepTheirBytes pins the wire form: a change here breaks
// borted and borte-certd of different builds, so it must be a new Version.
func TestTheFormsKeepTheirBytes(t *testing.T) {
	for _, c := range []struct {
		r    Request
		want string
	}{
		{Request{Verb: When, Held: held}, "0401" + "000000006b167590" + "000000006b51c910" + "23" + hex.EncodeToString([]byte(held.ID))},
		{Request{Verb: Issue, CSR: csr, Yes: issuer.Yes{Directory: "https://d", Terms: "https://t"}},
			"0402" + "0006" + "30819a010203" + "0009" + hex.EncodeToString([]byte("https://d")) + "0009" + hex.EncodeToString([]byte("https://t")) + "00"},
		{Request{Verb: State, Which: issuer.Pages}, "040301"},
		{Request{Verb: State, Which: issuer.Places}, "040302"},
		{Request{Verb: Terms}, "0404"},
		{Request{Verb: Hand, Which: issuer.Places, Yes: issuer.Yes{Directory: "https://d", Terms: "https://t", Hand: true}, Fresh: true},
			"0405" + "02" + "0009" + hex.EncodeToString([]byte("https://d")) + "0009" + hex.EncodeToString([]byte("https://t")) + "01" + "01"},
	} {
		b, err := Encode(c.r)
		if err != nil || hex.EncodeToString(b) != c.want {
			t.Errorf("%+v: %x, %v; want %s", c.r, b, err, c.want)
		}
	}
	for _, c := range []struct {
		verb Verb
		r    Reply
		want string
	}{
		{When, Reply{Kind: KindRenew, Renewal: issuer.Renewal{At: t0, Ask: t0.Add(time.Hour), FromCA: true}}, "0401" + "000000006b167590" + "000000006b1683a0" + "01"},
		{Issue, Reply{Kind: KindStage, Stage: issuer.StageFinish}, "0402" + "0a"},
		{Issue, Reply{Kind: KindChain, Chain: [][]byte{{0x30}, {0x31, 0x32}}}, "0403" + "02" + "000130" + "00023132"},
		{Issue, Reply{Kind: KindFailed, Stage: issuer.StageCheck, Reason: issuer.ReasonCALimit, Wait: 90 * time.Second}, "0404" + "08" + "0c" + "0000005a"},
		{State, Reply{Kind: KindStatus, Status: Status{Directory: "https://d", Running: issuer.StageToken, Last: Outcome{At: t0, Stage: issuer.StageToken, Reason: issuer.ReasonToken}}},
			"0405" + "0009" + hex.EncodeToString([]byte("https://d")) + "0000" + "02" + "000000006b167590" + "02" + "03"},
		{Terms, Reply{Kind: KindTerms, Terms: "data:x"}, "0406" + "0006" + hex.EncodeToString([]byte("data:x"))},
		{Hand, Reply{Kind: KindHand, Hand: issuer.Hand{At: issuer.Place{Name: "a.b.test", Zone: "b.test"}, Servers: []string{"n.test"}, Value: record.Value, Until: t0, Seen: issuer.SeenAll}},
			"0407" + "0008" + hex.EncodeToString([]byte("a.b.test")) + "0006" + hex.EncodeToString([]byte("b.test")) + "00" + "01" + "0006" + hex.EncodeToString([]byte("n.test")) +
				"002b" + hex.EncodeToString([]byte(record.Value)) + "000000006b167590" + "04"},
	} {
		b, err := EncodeReply(c.verb, c.r)
		if err != nil || hex.EncodeToString(b) != c.want {
			t.Errorf("%+v: %x, %v; want %s", c.r, b, err, c.want)
		}
	}
}

func TestEncodeRefusesWhatItCannotWriteBack(t *testing.T) {
	half := t0.Add(500 * time.Millisecond)
	for what, r := range map[string]Request{
		"no verb":                     {},
		"an unknown verb":             {Verb: 5},
		"when with a request":         {Verb: When, Held: held, CSR: csr},
		"when with a yes":             {Verb: When, Held: held, Yes: yes},
		"when, no life":               {Verb: When},
		"when, ends as it begins":     {Verb: When, Held: issuer.Held{NotBefore: t0, NotAfter: t0}},
		"when, ends before":           {Verb: When, Held: issuer.Held{NotBefore: t0, NotAfter: t0.Add(-time.Second)}},
		"when, part of a second":      {Verb: When, Held: issuer.Held{NotBefore: t0, NotAfter: half}},
		"when, before 1970":           {Verb: When, Held: issuer.Held{NotBefore: time.Unix(-5, 0), NotAfter: t0}},
		"when, at 1970":               {Verb: When, Held: issuer.Held{NotBefore: time.Unix(0, 0), NotAfter: t0}},
		"when, after 2100":            {Verb: When, Held: issuer.Held{NotBefore: t0, NotAfter: time.Unix(MaxTime+1, 0)}},
		"when, a broken ID":           {Verb: When, Held: issuer.Held{ID: "a.b=", NotBefore: t0, NotAfter: half.Add(time.Hour)}},
		"when, an ID with a path":     {Verb: When, Held: issuer.Held{ID: "../a.AQ", NotBefore: t0, NotAfter: t0.Add(time.Hour)}},
		"issue, no request":           {Verb: Issue, Yes: yes},
		"issue, too long":             {Verb: Issue, CSR: make([]byte, issuer.MaxRequest+1), Yes: yes},
		"issue, no yes":               {Verb: Issue, CSR: csr},
		"issue, the agreement alone":  {Verb: Issue, CSR: csr, Yes: issuer.Yes{Terms: terms}},
		"issue, the CA alone":         {Verb: Issue, CSR: csr, Yes: issuer.Yes{Directory: dir}},
		"issue, terms with a space":   {Verb: Issue, CSR: csr, Yes: issuer.Yes{Directory: dir, Terms: "https://x.test/a b"}},
		"issue, terms with escape":    {Verb: Issue, CSR: csr, Yes: issuer.Yes{Directory: dir, Terms: "https://x.test/\x1b[2J"}},
		"issue, terms not a URL":      {Verb: Issue, CSR: csr, Yes: issuer.Yes{Directory: dir, Terms: "agreed"}},
		"issue, terms too long":       {Verb: Issue, CSR: csr, Yes: issuer.Yes{Directory: dir, Terms: "https://x.test/" + strings.Repeat("a", issuer.MaxTerms)}},
		"issue, the CA by plain HTTP": {Verb: Issue, CSR: csr, Yes: issuer.Yes{Directory: "http://ca.test/dir", Terms: terms}},
		"issue, the CA with a user":   {Verb: Issue, CSR: csr, Yes: issuer.Yes{Directory: "https://u@ca.test/dir", Terms: terms}},
		"issue, the CA with escape":   {Verb: Issue, CSR: csr, Yes: issuer.Yes{Directory: "https://ca.test/\x1b[2J", Terms: terms}},
		"issue, the CA too long":      {Verb: Issue, CSR: csr, Yes: issuer.Yes{Directory: "https://x.test/" + strings.Repeat("a", issuer.MaxAddress), Terms: terms}},
		"issue with a certificate":    {Verb: Issue, CSR: csr, Held: held},
		"when of a certificate":       {Verb: When, Held: held, Which: issuer.Pages},
		"issue of a certificate":      {Verb: Issue, CSR: csr, Yes: yes, Which: issuer.Places},
		"state of none":               {Verb: State},
		"state of a third":            {Verb: State, Which: 3},
		"terms of a certificate":      {Verb: Terms, Which: issuer.Pages},
		"state with a request":        {Verb: State, Which: issuer.Pages, CSR: csr},
		"terms with a yes":            {Verb: Terms, Yes: yes},
		"state with a yes":            {Verb: State, Which: issuer.Pages, Yes: yes},
		"state with a certificate":    {Verb: State, Which: issuer.Pages, Held: held},
		"hand for none":               {Verb: Hand, Yes: byHand},
		"hand, not by hand":           {Verb: Hand, Which: issuer.Pages, Yes: yes},
		"hand with no yes":            {Verb: Hand, Which: issuer.Pages, Yes: issuer.Yes{Hand: true}},
		"hand with a request":         {Verb: Hand, Which: issuer.Pages, Yes: byHand, CSR: csr},
		"hand with a certificate":     {Verb: Hand, Which: issuer.Pages, Yes: byHand, Held: held},
		"fresh terms":                 {Verb: Terms, Fresh: true},
		"fresh state":                 {Verb: State, Which: issuer.Pages, Fresh: true},
		"a fresh order":               {Verb: Issue, CSR: csr, Yes: byHand, Fresh: true},
	} {
		if b, err := Encode(r); !errors.Is(err, ErrMalformed) {
			t.Errorf("%s: wrote %x", what, b)
		}
	}
	at := issuer.Renewal{At: t0, Ask: t0}
	for what, x := range map[string]struct {
		verb Verb
		r    Reply
	}{
		"a chain to when":              {When, Reply{Kind: KindChain, Chain: [][]byte{{1}}}},
		"a renewal to issue":           {Issue, Reply{Kind: KindRenew, Renewal: at}},
		"a stage to state":             {State, Reply{Kind: KindStage, Stage: 1}},
		"a failure to when":            {When, Reply{Kind: KindFailed, Stage: 1, Reason: 1}},
		"a failure to state":           {State, Reply{Kind: KindFailed, Stage: 1, Reason: 1}},
		"terms to issue":               {Issue, Reply{Kind: KindTerms, Terms: terms}},
		"no kind":                      {When, Reply{}},
		"a renewal at 1970":            {When, Reply{Kind: KindRenew, Renewal: issuer.Renewal{Ask: t0}}},
		"a renewal, part of a second":  {When, Reply{Kind: KindRenew, Renewal: issuer.Renewal{At: t0, Ask: t0.Add(time.Millisecond)}}},
		"a renewal with a stage":       {When, Reply{Kind: KindRenew, Renewal: at, Stage: 1}},
		"stage 0":                      {Issue, Reply{Kind: KindStage}},
		"stage 11":                     {Issue, Reply{Kind: KindStage, Stage: issuer.StageFinish + 1}},
		"a stage with a reason":        {Issue, Reply{Kind: KindStage, Stage: 1, Reason: 1}},
		"a stage with a chain":         {Issue, Reply{Kind: KindStage, Stage: 1, Chain: [][]byte{{1}}}},
		"a stage with a wait":          {Issue, Reply{Kind: KindStage, Stage: 1, Wait: time.Second}},
		"no certificate":               {Issue, Reply{Kind: KindChain, Chain: [][]byte{}}},
		"an empty certificate":         {Issue, Reply{Kind: KindChain, Chain: [][]byte{{}}}},
		"too many certificates":        {Issue, Reply{Kind: KindChain, Chain: slices.Repeat([][]byte{{0x30}}, issuer.MaxChain+1)}},
		"a certificate too long":       {Issue, Reply{Kind: KindChain, Chain: [][]byte{make([]byte, MaxCert+1)}}},
		"a chain with a status":        {Issue, Reply{Kind: KindChain, Chain: [][]byte{{1}}, Status: Status{Directory: dir}}},
		"a failure, no stage":          {Issue, Reply{Kind: KindFailed, Reason: 1}},
		"a failure, no reason":         {Issue, Reply{Kind: KindFailed, Stage: 1}},
		"a failure, an unknown reason": {Issue, Reply{Kind: KindFailed, Stage: 1, Reason: issuer.ReasonNotWritten + 1}},
		"a failure, a wait too long":   {Issue, Reply{Kind: KindFailed, Stage: 1, Reason: 1, Wait: MaxWait + time.Second}},
		"a failure, a part second":     {Issue, Reply{Kind: KindFailed, Stage: 1, Reason: 1, Wait: 1500 * time.Millisecond}},
		"a failure, a wait below 0":    {Issue, Reply{Kind: KindFailed, Stage: 1, Reason: 1, Wait: -time.Second}},
		"a failure with terms":         {Terms, Reply{Kind: KindFailed, Stage: 1, Reason: 1, Terms: terms}},
		"a status, no directory":       {State, Reply{Kind: KindStatus, Status: Status{}}},
		"a status, plain HTTP":         {State, Reply{Kind: KindStatus, Status: Status{Directory: "http://ca.test/dir"}}},
		"a status, account plain":      {State, Reply{Kind: KindStatus, Status: Status{Directory: dir, Account: "http://ca.test/acct/1"}}},
		"a status, account with user":  {State, Reply{Kind: KindStatus, Status: Status{Directory: dir, Account: "https://u@ca.test/acct/1"}}},
		"a status, stage 11 running":   {State, Reply{Kind: KindStatus, Status: Status{Directory: dir, Running: issuer.StageFinish + 1}}},
		"a status, a reason, no time":  {State, Reply{Kind: KindStatus, Status: Status{Directory: dir, Last: Outcome{Stage: 1, Reason: 1}}}},
		"a status, a stage alone":      {State, Reply{Kind: KindStatus, Status: Status{Directory: dir, Last: Outcome{At: t0, Stage: 1}}}},
		"a status, a reason alone":     {State, Reply{Kind: KindStatus, Status: Status{Directory: dir, Last: Outcome{At: t0, Reason: 1}}}},
		"a status, at 1970":            {State, Reply{Kind: KindStatus, Status: Status{Directory: dir, Last: Outcome{At: time.Unix(0, 0)}}}},
		"terms, not printable":         {Terms, Reply{Kind: KindTerms, Terms: "https://x.test/é"}},
		"terms, empty":                 {Terms, Reply{Kind: KindTerms}},
		"terms with a record":          {Terms, Reply{Kind: KindTerms, Terms: terms, Hand: record}},
		"a record to terms":            {Terms, Reply{Kind: KindHand, Hand: record}},
		"no record":                    {Hand, Reply{Kind: KindHand}},
		"a record with terms":          {Hand, Reply{Kind: KindHand, Hand: record, Terms: terms}},
		"a record of no value":         {Hand, Reply{Kind: KindHand, Hand: changed(func(h *issuer.Hand) { h.Value = "" })}},
		"a record past 2100":           {Hand, Reply{Kind: KindHand, Hand: changed(func(h *issuer.Hand) { h.Until = time.Unix(MaxTime+1, 0) })}},
		"a record with an escape":      {Hand, Reply{Kind: KindHand, Hand: changed(func(h *issuer.Hand) { h.Servers = []string{"\x1b[2J"} })}},
	} {
		if b, err := EncodeReply(x.verb, x.r); !errors.Is(err, ErrMalformed) {
			t.Errorf("%s: wrote %x", what, b)
		}
	}
}

// TestDecodeTakesOnlyWhatEncodeWrites cuts every form short, adds a byte,
// and changes each byte that has a range; Decode refuses each.
func TestDecodeTakesOnlyWhatEncodeWrites(t *testing.T) {
	for what, r := range requests() {
		b, err := Encode(r)
		if err != nil {
			t.Fatal(err)
		}
		refusedEverywhere(t, what, b, func(m []byte) error { _, err := Decode(m); return err })
	}
	for what, x := range replies() {
		b, err := EncodeReply(x.verb, x.r)
		if err != nil {
			t.Fatal(err)
		}
		refusedEverywhere(t, what, b, func(m []byte) error { _, err := DecodeReply(x.verb, m); return err })
		for _, other := range []Verb{When, Issue, State, Terms, Hand, 0, 6} {
			if _, err := DecodeReply(other, b); !other.Takes(x.r.Kind) && !errors.Is(err, ErrMalformed) {
				t.Errorf("%s: taken as an answer to verb %d", what, other)
			}
		}
	}
	for what, m := range map[string]string{
		"empty":                       "",
		"a version alone":             "04",
		"version 1":                   "0103",
		"version 3's state":           "030301",
		"version 3's terms":           "0304",
		"state of no certificate":     "0403",
		"state of certificate 0":      "040300",
		"state of certificate 3":      "040303",
		"terms of a certificate":      "040401",
		"verb 0":                      "0400",
		"verb 6":                      "0406",
		"when, ID longer than said":   "0401" + "000000006b167590" + "000000006b51c910" + "05" + "612e4151",
		"when, ID not base64url":      "0401" + "000000006b167590" + "000000006b51c910" + "04" + "612e412b",
		"when, not before at 0":       "0401" + "0000000000000000" + "000000006b51c910" + "00",
		"when, past 2100":             "0401" + "000000006b167590" + "00000000f4865701" + "00",
		"when, a time past int64":     "0401" + "000000006b167590" + "ffffffffffffffff" + "00",
		"when, ends before it begins": "0401" + "000000006b51c910" + "000000006b167590" + "00",
		"issue, empty request":        "0402" + "0000" + "0009" + hex.EncodeToString([]byte("https://d")) + "0009" + hex.EncodeToString([]byte("https://t")) + "00",
		"issue, terms not a URL":      "0402" + "000130" + "0009" + hex.EncodeToString([]byte("https://d")) + "0001" + "61" + "00",
		"issue, request longer":       "0402" + "0005" + "30",
		"issue, no yes":               "0402" + "000130",
		"issue, no CA":                "0402" + "000130" + "0000" + "0009" + hex.EncodeToString([]byte("https://t")) + "00",
		"issue, the CA by plain HTTP": "0402" + "000130" + "0008" + hex.EncodeToString([]byte("http://d")) + "0009" + hex.EncodeToString([]byte("https://t")) + "00",
		"issue, version 1's form":     "0402" + "000130" + "0009" + hex.EncodeToString([]byte("https://t")),
		"issue, version 3's form":     "0402" + "000130" + "0009" + hex.EncodeToString([]byte("https://d")) + "0009" + hex.EncodeToString([]byte("https://t")),
		"issue, by hand 2":            "0402" + "000130" + "0009" + hex.EncodeToString([]byte("https://d")) + "0009" + hex.EncodeToString([]byte("https://t")) + "02",
		"hand for a third":            "0405" + "03" + "0009" + hex.EncodeToString([]byte("https://d")) + "0009" + hex.EncodeToString([]byte("https://t")) + "01" + "00",
		"hand, not by hand":           "0405" + "01" + "0009" + hex.EncodeToString([]byte("https://d")) + "0009" + hex.EncodeToString([]byte("https://t")) + "00" + "00",
		"hand, fresh 2":               "0405" + "01" + "0009" + hex.EncodeToString([]byte("https://d")) + "0009" + hex.EncodeToString([]byte("https://t")) + "01" + "02",
	} {
		b, _ := hex.DecodeString(m)
		if _, err := Decode(b); !errors.Is(err, ErrMalformed) {
			t.Errorf("%s: taken", what)
		}
	}
	for what, m := range map[string]string{
		"kind 0":                 "0400",
		"kind 8":                 "0408",
		"a stage of 0":           "0402" + "00",
		"a chain of 0":           "0403" + "00",
		"a chain of 7":           "0403" + "07" + strings.Repeat("000130", 7),
		"an empty certificate":   "0403" + "01" + "0000",
		"a renewal, a flag of 2": "0401" + "000000006b167590" + "000000006b1683a0" + "02",
		"a wait past a week":     "0404" + "08" + "0c" + "00093a81",
		"terms with a space":     "0406" + "0003" + hex.EncodeToString([]byte("a b")),
		"terms with an escape":   "0406" + "0009" + hex.EncodeToString([]byte("data:\x1b[2J")),
		"no terms":               "0406" + "0000",
		"a status, no directory": "0405" + "0000" + "0000" + "00" + "0000000000000000" + "00" + "00",
		"a record, 3 servers": "0407" + "0008" + hex.EncodeToString([]byte("a.b.test")) + "0006" + hex.EncodeToString([]byte("b.test")) + "00" + "03" +
			strings.Repeat("0006"+hex.EncodeToString([]byte("n.test")), 3) + "002b" + hex.EncodeToString([]byte(record.Value)) + "000000006b167590" + "04",
		"a record, another zone": "0407" + "0008" + hex.EncodeToString([]byte("a.b.test")) + "0006" + hex.EncodeToString([]byte("c.test")) + "00" + "00" +
			"002b" + hex.EncodeToString([]byte(record.Value)) + "000000006b167590" + "04",
		"a record seen 6": "0407" + "0008" + hex.EncodeToString([]byte("a.b.test")) + "0006" + hex.EncodeToString([]byte("b.test")) + "00" + "00" +
			"002b" + hex.EncodeToString([]byte(record.Value)) + "000000006b167590" + "06",
		"a status past 2100": "0405" + "0009" + hex.EncodeToString([]byte("https://d")) + "0000" + "00" + "00000000f4865701" + "00" + "00",
	} {
		b, _ := hex.DecodeString(m)
		verb := map[string]Verb{"0401": When, "0405": State, "0406": Terms, "0407": Hand}[m[:4]]
		if verb == 0 {
			verb = Issue
		}
		if _, err := DecodeReply(verb, b); !errors.Is(err, ErrMalformed) {
			t.Errorf("%s: taken", what)
		}
	}
	if _, err := Decode(make([]byte, MaxMessage+1)); !errors.Is(err, ErrMalformed) {
		t.Error("an oversized request was taken")
	}
	if _, err := DecodeReply(Issue, append([]byte{Version, byte(KindChain)}, make([]byte, MaxMessage)...)); !errors.Is(err, ErrMalformed) {
		t.Error("an oversized answer was taken")
	}
}

// refusedEverywhere holds that decode refuses b cut at every length and b
// with a byte more.
func refusedEverywhere(t *testing.T, what string, b []byte, decode func([]byte) error) {
	t.Helper()
	for n := range len(b) {
		if err := decode(b[:n]); !errors.Is(err, ErrMalformed) {
			t.Errorf("%s cut to %d bytes: taken", what, n)
		}
	}
	if err := decode(append(bytes.Clone(b), 0)); !errors.Is(err, ErrMalformed) {
		t.Errorf("%s with a byte more: taken", what)
	}
}

func TestEachVerbTakesItsOwnAnswers(t *testing.T) {
	want := map[Verb][]Kind{
		When:  {KindRenew},
		Issue: {KindStage, KindChain, KindFailed},
		State: {KindStatus},
		Terms: {KindTerms, KindFailed},
		Hand:  {KindHand, KindFailed},
	}
	for v := range Verb(255) {
		for k := range Kind(255) {
			if got := v.Takes(k); got != (want[v] != nil && contains(want[v], k)) {
				t.Errorf("verb %d takes kind %d: %v", v, k, got)
			}
		}
	}
	for k := range Kind(255) {
		if k.Final() == (k == KindStage) {
			t.Errorf("kind %d final: %v", k, k.Final())
		}
	}
}

func contains(ks []Kind, k Kind) bool {
	for _, x := range ks {
		if x == k {
			return true
		}
	}
	return false
}
