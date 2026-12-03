// Package dnswire reads the DNS queries devices send through the tunnel and
// the answers that come back for them, and builds Borte's own answers.
//
// A query is taken only as one plain question: a standard query with one
// question of class Internet, no records but at most one EDNS(0) OPT
// record. Everything else is refused with the answer DNS gives for it, or
// with none.
//
// A query passed on is never the device's message itself. It is built
// again from what was read: its question, the bits that ask for recursion
// and for DNSSEC, and an OPT record without options when the device sent
// one. Nothing else a device put in its message leaves the gate.
//
// Of an answer from elsewhere, this package reads its header, its question
// and the addresses it holds, and nothing more.
package dnswire

import (
	"encoding/binary"
	"errors"
	"net/netip"

	"golang.org/x/net/dns/dnsmessage"
)

// Sizes and times.
const (
	// MaxQuery is the longest query taken, over UDP or TCP.
	MaxQuery = 4096
	// MinUDP is the longest answer over UDP to a device that sent no EDNS
	// record, and the least any device is assumed to take.
	MinUDP = 512
	// MaxUDP is the most an answer over UDP is ever let grow to: the size
	// DNS Flag Day 2020 settled on, which no path fragments.
	MaxUDP = 1232
	// MaxTCP is the longest message over TCP.
	MaxTCP = 65535
	// TTL is how long Borte's own answers live, in seconds.
	TTL = 60

	headerLen = 12
)

// Refusals. Each names the answer a device gets for it.
var (
	// ErrNotQuery is a message that gets no answer: shorter than a
	// header, longer than MaxQuery, or itself a response.
	ErrNotQuery = errors.New("dnswire: not a query")
	// ErrOpCode is an operation other than a standard query: NOTIMP.
	ErrOpCode = errors.New("dnswire: not a standard query")
	// ErrFormat is a damaged query, or one that is not one plain question:
	// FORMERR.
	ErrFormat = errors.New("dnswire: malformed query")
	// ErrRefused is a class other than Internet, or a type no device asks
	// a resolver for: REFUSED.
	ErrRefused = errors.New("dnswire: refused query")
	// ErrVersion is an EDNS version other than 0: BADVERS.
	ErrVersion = errors.New("dnswire: unknown EDNS version")
	// ErrAnswer is an answer from elsewhere that is not taken.
	ErrAnswer = errors.New("dnswire: the answer was refused")
)

// rcodeBadVersion is BADVERS, an extended RCODE carried half in the OPT
// record (RFC 6891).
const rcodeBadVersion dnsmessage.RCode = 16

// Types no device asks a resolver for: meta types and zone transfers.
const (
	typeTKEY dnsmessage.Type = 249
	typeTSIG dnsmessage.Type = 250
	typeIXFR dnsmessage.Type = 251
)

// Query is what was read of a device's query. When Parse refuses one, the
// header fields it could read are still set, so the refusal can carry them.
type Query struct {
	ID               uint16
	OpCode           dnsmessage.OpCode
	Recursion        bool // RD: the device asks for recursion
	CheckingDisabled bool // CD
	AuthenticData    bool // AD: the device understands the AD bit
	Question         dnsmessage.Question
	HasQuestion      bool   // the question was read
	EDNS             bool   // the device sent an OPT record
	UDPSize          uint16 // the device's UDP payload size, as sent
	DNSSECOK         bool   // DO
}

// Parse reads a device's query.
func Parse(msg []byte) (Query, error) {
	var q Query
	if len(msg) < headerLen || len(msg) > MaxQuery {
		return q, ErrNotQuery
	}
	var p dnsmessage.Parser
	h, err := p.Start(msg)
	if err != nil {
		return q, ErrNotQuery
	}
	q.ID, q.OpCode = h.ID, h.OpCode
	q.Recursion, q.CheckingDisabled, q.AuthenticData = h.RecursionDesired, h.CheckingDisabled, h.AuthenticData
	if h.Response {
		return q, ErrNotQuery
	}
	if h.OpCode != 0 {
		return q, ErrOpCode
	}
	qd, an, ns, ar := count(msg, 4), count(msg, 6), count(msg, 8), count(msg, 10)
	if qd != 1 || an != 0 || ns != 0 || ar > 1 || h.Truncated || h.RCode != 0 {
		return q, ErrFormat
	}
	question, err := p.Question()
	if err != nil {
		return q, ErrFormat
	}
	q.Question, q.HasQuestion = question, true
	if p.SkipAllQuestions() != nil || p.SkipAllAnswers() != nil || p.SkipAllAuthorities() != nil {
		return q, ErrFormat
	}
	if ar == 1 {
		rh, err := p.AdditionalHeader()
		if err != nil || rh.Type != dnsmessage.TypeOPT || rh.Name.String() != "." {
			return q, ErrFormat
		}
		if _, err := p.OPTResource(); err != nil {
			return q, ErrFormat
		}
		q.EDNS, q.UDPSize, q.DNSSECOK = true, uint16(rh.Class), rh.DNSSECAllowed()
		if rh.TTL>>16&0xff != 0 {
			return q, ErrVersion
		}
	}
	if question.Class != dnsmessage.ClassINET {
		return q, ErrRefused
	}
	switch question.Type {
	case dnsmessage.TypeOPT, typeTKEY, typeTSIG, typeIXFR, dnsmessage.TypeAXFR:
		return q, ErrRefused
	}
	return q, nil
}

// count reads one of the header's four counts.
func count(msg []byte, at int) uint16 { return binary.BigEndian.Uint16(msg[at:]) }

// Refusal is the answer to a query Parse refused with err, or nil when it
// gets none.
func Refusal(q Query, err error) []byte {
	switch {
	case errors.Is(err, ErrOpCode):
		return q.reply(dnsmessage.RCodeNotImplemented, false, false, netip.Addr{})
	case errors.Is(err, ErrFormat):
		return q.reply(dnsmessage.RCodeFormatError, false, false, netip.Addr{})
	case errors.Is(err, ErrRefused):
		return q.reply(dnsmessage.RCodeRefused, false, false, netip.Addr{})
	case errors.Is(err, ErrVersion):
		return q.reply(rcodeBadVersion, false, false, netip.Addr{})
	}
	return nil
}

// Answer is Borte's own answer for a name it knows: addr, when it is of the
// type asked, and otherwise no record at all ("NODATA"), never "no such
// name". An invalid addr always gives the empty answer.
func (q Query) Answer(addr netip.Addr) []byte {
	if !(q.Question.Type == dnsmessage.TypeA && addr.Is4() || q.Question.Type == dnsmessage.TypeAAAA && addr.Is6()) {
		addr = netip.Addr{}
	}
	return q.reply(dnsmessage.RCodeSuccess, true, false, addr)
}

// Refuse answers REFUSED.
func (q Query) Refuse() []byte {
	return q.reply(dnsmessage.RCodeRefused, false, false, netip.Addr{})
}

// Fail answers SERVFAIL: no answer could be had.
func (q Query) Fail() []byte {
	return q.reply(dnsmessage.RCodeServerFailure, false, false, netip.Addr{})
}

// truncated is the answer that tells the device to ask again over TCP.
func (q Query) truncated(rcode dnsmessage.RCode) []byte {
	return q.reply(rcode, false, true, netip.Addr{})
}

// reply builds an answer to q from the gate itself: its question when it
// was read, addr as the one record when valid, and an OPT record when the
// device sent one. It is nil only if q cannot be answered at all.
func (q Query) reply(rcode dnsmessage.RCode, authoritative, truncated bool, addr netip.Addr) []byte {
	b := dnsmessage.NewBuilder(make([]byte, 0, MinUDP), dnsmessage.Header{
		ID: q.ID, Response: true, OpCode: q.OpCode, Authoritative: authoritative, Truncated: truncated,
		RecursionDesired: q.Recursion, RecursionAvailable: true, CheckingDisabled: q.CheckingDisabled,
		RCode: rcode & 0xf,
	})
	if err := b.StartQuestions(); err != nil {
		return nil
	}
	if q.HasQuestion {
		if err := b.Question(q.Question); err != nil {
			return nil
		}
	}
	if err := b.StartAnswers(); err != nil {
		return nil
	}
	if addr.IsValid() {
		rh := dnsmessage.ResourceHeader{Name: q.Question.Name, Class: dnsmessage.ClassINET, TTL: TTL}
		var err error
		if addr.Is4() {
			err = b.AResource(rh, dnsmessage.AResource{A: addr.As4()})
		} else {
			err = b.AAAAResource(rh, dnsmessage.AAAAResource{AAAA: addr.As16()})
		}
		if err != nil {
			return nil
		}
	}
	if q.EDNS {
		if err := b.StartAdditionals(); err != nil {
			return nil
		}
		var rh dnsmessage.ResourceHeader
		if err := rh.SetEDNS0(MaxUDP, rcode, q.DNSSECOK); err != nil {
			return nil
		}
		if err := b.OPTResource(rh, dnsmessage.OPTResource{}); err != nil {
			return nil
		}
	}
	out, err := b.Finish()
	if err != nil {
		return nil
	}
	return out
}

// UDPLimit is the longest answer the device takes over UDP.
func (q Query) UDPLimit() int {
	if !q.EDNS {
		return MinUDP
	}
	return min(max(int(q.UDPSize), MinUDP), MaxUDP)
}

// Pack builds the query as it is passed on, with id: q's question, asking
// for recursion, with q's CD and AD bits, and an OPT record without options
// that offers UDPLimit when the device sent one.
func (q Query) Pack(id uint16) ([]byte, error) {
	if !q.HasQuestion {
		return nil, ErrFormat
	}
	b := dnsmessage.NewBuilder(make([]byte, 0, MinUDP), dnsmessage.Header{
		ID: id, RecursionDesired: true, CheckingDisabled: q.CheckingDisabled, AuthenticData: q.AuthenticData,
	})
	if err := b.StartQuestions(); err != nil {
		return nil, err
	}
	if err := b.Question(q.Question); err != nil {
		return nil, err
	}
	if q.EDNS {
		if err := b.StartAdditionals(); err != nil {
			return nil, err
		}
		var rh dnsmessage.ResourceHeader
		if err := rh.SetEDNS0(q.UDPLimit(), dnsmessage.RCodeSuccess, q.DNSSECOK); err != nil {
			return nil, err
		}
		if err := b.OPTResource(rh, dnsmessage.OPTResource{}); err != nil {
			return nil, err
		}
	}
	return b.Finish()
}

// Answers reports whether resp is a response to q sent with id: a response
// to a standard query, with that ID and exactly q's one question. Names are
// compared without regard to ASCII case.
func (q Query) Answers(id uint16, resp []byte) bool {
	if !q.HasQuestion || len(resp) < headerLen || len(resp) > MaxTCP || count(resp, 4) != 1 {
		return false
	}
	var p dnsmessage.Parser
	h, err := p.Start(resp)
	if err != nil || h.ID != id || !h.Response || h.OpCode != 0 {
		return false
	}
	question, err := p.Question()
	return err == nil && question.Type == q.Question.Type && question.Class == q.Question.Class &&
		SameName(question.Name, q.Question.Name)
}

// Passed is the answer the device gets for resp, the answer to q that came
// back from passing it on with q's own ID:
//   - resp itself, when it answers q, holds no address inside block, and
//     fits what the device takes over UDP when overUDP;
//   - a truncated answer with q's question alone, so the device asks again
//     over TCP, when the resolver truncated it or it is too long for UDP;
//   - ErrAnswer otherwise, for which the device should get Fail.
//
// No name outside the gate may lead into the gate's own addresses: only
// Borte names them, so a name from elsewhere that does is refused.
func (q Query) Passed(resp []byte, block netip.Prefix, overUDP bool) ([]byte, error) {
	if !q.Answers(q.ID, resp) {
		return nil, ErrAnswer
	}
	var p dnsmessage.Parser
	h, err := p.Start(resp)
	if err != nil {
		return nil, ErrAnswer
	}
	if h.Truncated {
		return q.truncated(h.RCode), nil
	}
	if err := p.SkipAllQuestions(); err != nil {
		return nil, ErrAnswer
	}
	if into, err := leadsInto(&p, block); err != nil || into {
		return nil, ErrAnswer
	}
	if overUDP && len(resp) > q.UDPLimit() {
		return q.truncated(h.RCode), nil
	}
	return resp, nil
}

// leadsInto reads every record of the three sections left and reports
// whether one is an address inside block. An address record of the wrong
// length is refused: the parser here would read it otherwise than a device.
func leadsInto(p *dnsmessage.Parser, block netip.Prefix) (bool, error) {
	sections := []struct {
		header func() (dnsmessage.ResourceHeader, error)
		skip   func() error
	}{
		{p.AnswerHeader, p.SkipAnswer},
		{p.AuthorityHeader, p.SkipAuthority},
		{p.AdditionalHeader, p.SkipAdditional},
	}
	for _, s := range sections {
		for {
			rh, err := s.header()
			if errors.Is(err, dnsmessage.ErrSectionDone) {
				break
			}
			if err != nil {
				return false, err
			}
			var addr netip.Addr
			switch rh.Type {
			case dnsmessage.TypeA:
				if rh.Length != 4 {
					return false, ErrAnswer
				}
				r, err := p.AResource()
				if err != nil {
					return false, err
				}
				addr = netip.AddrFrom4(r.A)
			case dnsmessage.TypeAAAA:
				if rh.Length != 16 {
					return false, ErrAnswer
				}
				r, err := p.AAAAResource()
				if err != nil {
					return false, err
				}
				addr = netip.AddrFrom16(r.AAAA).Unmap()
			default:
				if err := s.skip(); err != nil {
					return false, err
				}
				continue
			}
			if block.Contains(addr) {
				return true, nil
			}
		}
	}
	return false, nil
}

// SameName reports whether two names are equal without regard to ASCII
// case, as DNS compares them.
func SameName(a, b dnsmessage.Name) bool {
	if a.Length != b.Length {
		return false
	}
	for i := range int(a.Length) {
		if lower(a.Data[i]) != lower(b.Data[i]) {
			return false
		}
	}
	return true
}

// Lower is name in small ASCII letters, every other byte as it is, in
// presentation form with its final dot.
func Lower(name dnsmessage.Name) string {
	b := make([]byte, name.Length)
	for i := range b {
		b[i] = lower(name.Data[i])
	}
	return string(b)
}

func lower(c byte) byte {
	if 'A' <= c && c <= 'Z' {
		return c + 'a' - 'A'
	}
	return c
}
