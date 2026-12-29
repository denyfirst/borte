// Package auditsend is borte-log, which sends the copy of the audit log to the
// organisation's own log server ([ADR 0018]), and borted's client of it.
//
// borted has no network of its own. borte-log is the one process with a way
// to the log server: it runs as a user systemd makes for it alone, holds no
// file and no secret, and systemd lets it reach that server's address and
// nothing else. Which server that is stands in borte-log's own unit, which
// root's command writes: borted cannot say where the log goes.
//
// borted speaks to it over a Unix seqpacket socket that systemd makes. The
// server admits only borted's UID by SO_PEERCRED, and the client speaks only
// to a socket root made. One connection carries one request and its one
// answer. Each is a version byte, the verb, then exactly what that verb takes:
//
//   - Records carries records of the log, each in the form the log keeps it.
//     borte-log reads each, takes only what the log takes, with the hash that
//     covers it, and writes the line for the log server itself.
//   - Last carries the number and the hash of the log's last record, for an
//     hour in which none was written.
//   - Where asks which log server it is.
//
// The answer to the first two is how it ended, a number. The log server's own
// words never come back.
//
// [ADR 0018]: https://github.com/denyfirst/borte/blob/main/docs/adr/0018-a-copy-of-the-audit-log.md
package auditsend

import (
	"encoding/binary"
	"errors"

	"github.com/denyfirst/borte/internal/audit"
	"github.com/denyfirst/borte/internal/logserver"
)

const version = 1

// Verbs.
const (
	records = 1
	last    = 2
	where   = 3
)

// MaxRecords is how many records one request may carry.
const MaxRecords = 100

// maxMessage bounds every message.
const maxMessage = 2 + MaxRecords*(2+audit.MaxBytes)

var (
	// ErrConfig is a configuration that cannot be served.
	ErrConfig = errors.New("auditsend: invalid configuration")
	// ErrMalformed is a message the protocol refuses.
	ErrMalformed = errors.New("auditsend: malformed message")
	// ErrOff is a gate without borte-log's socket: root has no copy sent.
	ErrOff = errors.New("auditsend: borte-log's socket is not there")
	// ErrServer is a socket that systemd did not make: not borte-log's.
	ErrServer = errors.New("auditsend: the socket is not borte-log's")
)

// request is one request. Only the fields its verb takes are set.
type request struct {
	verb    byte
	records []audit.Record // records
	seq     uint64         // last
	hash    [32]byte
}

func (r request) encode() ([]byte, error) {
	b := []byte{version, r.verb}
	switch r.verb {
	case records:
		if len(r.records) == 0 || len(r.records) > MaxRecords {
			return nil, ErrMalformed
		}
		for _, rec := range r.records {
			one := rec.Bytes()
			if _, ok := audit.ReadBytes(one); !ok {
				return nil, ErrMalformed
			}
			b = append(binary.BigEndian.AppendUint16(b, uint16(len(one))), one...) // #nosec G115 -- audit.MaxBytes at most.
		}
	case last:
		if r.seq == 0 {
			return nil, ErrMalformed
		}
		b = append(binary.BigEndian.AppendUint64(b, r.seq), r.hash[:]...)
	case where:
	default:
		return nil, ErrMalformed
	}
	return b, nil
}

// decode reads one request, and takes only what encode writes.
func decode(b []byte) (request, error) {
	if len(b) < 2 || len(b) > maxMessage || b[0] != version {
		return request{}, ErrMalformed
	}
	r, in := request{verb: b[1]}, b[2:]
	switch r.verb {
	case records:
		for len(in) > 0 {
			if len(in) < 2 || len(r.records) == MaxRecords {
				return request{}, ErrMalformed
			}
			n := int(binary.BigEndian.Uint16(in))
			if in = in[2:]; len(in) < n {
				return request{}, ErrMalformed
			}
			rec, ok := audit.ReadBytes(in[:n])
			if !ok {
				return request{}, ErrMalformed
			}
			r.records, in = append(r.records, rec), in[n:]
		}
		if len(r.records) == 0 {
			return request{}, ErrMalformed
		}
	case last:
		if len(in) != 8+32 {
			return request{}, ErrMalformed
		}
		if r.seq, r.hash = binary.BigEndian.Uint64(in), [32]byte(in[8:]); r.seq == 0 {
			return request{}, ErrMalformed
		}
	case where:
		if len(in) != 0 {
			return request{}, ErrMalformed
		}
	default:
		return request{}, ErrMalformed
	}
	return r, nil
}

// encodeResult is the answer to records and last.
func encodeResult(verb byte, r logserver.Result) []byte { return []byte{version, verb, byte(r)} }

func decodeResult(verb byte, b []byte) (logserver.Result, error) {
	if len(b) != 3 || b[0] != version || b[1] != verb || !logserver.Result(b[2]).Valid() {
		return 0, ErrMalformed
	}
	return logserver.Result(b[2]), nil
}

// encodeServer is the answer to where.
func encodeServer(s logserver.Server) []byte {
	return append([]byte{version, where}, s.String()...)
}

func decodeServer(b []byte) (logserver.Server, error) {
	if len(b) < 2 || b[0] != version || b[1] != where {
		return logserver.Server{}, ErrMalformed
	}
	s, err := logserver.ParseServer(string(b[2:]))
	if err != nil {
		return logserver.Server{}, ErrMalformed
	}
	return s, nil
}
