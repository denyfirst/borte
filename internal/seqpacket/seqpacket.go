// Package seqpacket moves whole messages over Unix seqpacket connections,
// and reads who made the other end.
//
// A message is taken only whole: one longer than the reader allows, one the
// kernel truncated, or one that carries control data such as file
// descriptors is refused, and any descriptors that came with it are closed.
package seqpacket

import "errors"

// ErrRefused marks a message that is refused.
var ErrRefused = errors.New("seqpacket: refused message")
