//go:build !linux

package netclient

import (
	"errors"
	"time"
)

var errLinuxOnly = errors.New("netclient: borte-netd runs on Linux only")

// New returns a client that cannot connect: borte-netd runs on Linux only.
// It exists so that the rest of the code builds elsewhere.
func New(path string, serverUID uint32) *Client {
	return &Client{dial: func(time.Time) (conn, error) { return nil, errLinuxOnly }, now: time.Now}
}

// NewQuestions returns Questions that cannot connect, as New does.
func NewQuestions(path string, serverUID uint32) *Questions {
	return newQuestions(questionConns, func(time.Time) (conn, error) { return nil, errLinuxOnly })
}
