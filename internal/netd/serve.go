// Package netd serves borte-netd's two sockets.
//
// systemd creates both sockets as root and hands them over by name
// ("main" for borted, "question" for borte-proxy), so borte-netd creates no
// file and needs no privilege to set their owners. Each accepted connection
// is checked with SO_PEERCRED: the main socket admits only borted's UID and
// the question socket only borte-proxy's. Each message is decoded by
// netwire, and a verb that does not belong to the socket it arrived on is
// refused before the Handler sees it. Any malformed message, oversized or
// truncated packet, or passed file descriptor ends the connection.
//
// The Handler decides what a well-formed request means: whether it is inside
// the ceiling, and what the kernel must do. This package never logs a
// message's contents.
package netd

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"time"

	"github.com/denyfirst/borte/internal/netwire"
)

// Handler answers one well-formed request that arrived on the socket it
// belongs to. It may be called from several connections at once.
type Handler interface {
	Handle(ctx context.Context, socket netwire.Socket, req netwire.Request) netwire.Reply
}

// Config says who may use each socket and who answers.
type Config struct {
	MainUID     uint32 // borted's UID, the only peer on the main socket
	QuestionUID uint32 // borte-proxy's UID, the only peer on the question socket
	Handler     Handler
	Log         *slog.Logger // nil discards
}

// Limits on connections and time.
const (
	maxMainConns     = 8
	maxQuestionConns = 64
	idleTimeout      = 60 * time.Second
	writeTimeout     = 5 * time.Second
)

// ErrConfig is returned for a configuration Serve refuses.
var ErrConfig = errors.New("invalid netd configuration")

// check refuses a configuration that would blur the two sockets: root as a
// peer, or one UID on both.
func (c Config) check() error {
	if c.Handler == nil || c.MainUID == 0 || c.QuestionUID == 0 || c.MainUID == c.QuestionUID {
		return ErrConfig
	}
	return nil
}

// allowedUID is the one peer UID a socket admits.
func (c Config) allowedUID(socket netwire.Socket) uint32 {
	if socket == netwire.QuestionSocket {
		return c.QuestionUID
	}
	return c.MainUID
}

// packetConn is one accepted connection that moves whole messages. The Linux
// implementation refuses truncated packets and passed file descriptors in
// readPacket; tests use a fake.
type packetConn interface {
	readPacket(deadline time.Time) ([]byte, error)
	writePacket(b []byte, deadline time.Time) error
	Close() error
}

// errRefusedPacket marks a packet the connection must end on: too long,
// truncated, or carrying control data.
var errRefusedPacket = errors.New("refused packet")

// serveConn answers requests on one admitted connection until the peer
// leaves, the context ends, or a message is refused. Every refusal ends the
// connection: a well-behaved peer never sends one.
func serveConn(ctx context.Context, socket netwire.Socket, conn packetConn, h Handler, log *slog.Logger) {
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	for ctx.Err() == nil {
		data, err := conn.readPacket(time.Now().Add(idleTimeout))
		switch {
		case errors.Is(err, io.EOF):
			return
		case errors.Is(err, errRefusedPacket):
			log.Warn("netd: refused a packet", "socket", int(socket))
			return
		case err != nil:
			return
		}
		req, err := netwire.Decode(data)
		if err != nil {
			log.Warn("netd: refused a malformed message", "socket", int(socket))
			return
		}
		if req.Verb.Socket() != socket {
			log.Warn("netd: refused a verb on the wrong socket", "socket", int(socket), "verb", int(req.Verb))
			return
		}
		reply := h.Handle(ctx, socket, req)
		out, err := netwire.EncodeReply(req, reply)
		if err != nil {
			// The handler built a reply the protocol forbids, such as a
			// secret the verb does not carry. Nothing of it leaves.
			log.Error("netd: the handler's reply was refused by the protocol", "verb", int(req.Verb))
			return
		}
		if conn.writePacket(out, time.Now().Add(writeTimeout)) != nil {
			return
		}
	}
}
