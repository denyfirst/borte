// Package activation takes over the sockets systemd created for a service.
//
// systemd binds and owns the sockets as root, sets their owner and mode,
// and passes them as file descriptors 3, 4, ... with LISTEN_PID,
// LISTEN_FDS and LISTEN_FDNAMES (from FileDescriptorName=). Borte names
// every socket and asks for them by name, so a unit that passes the sockets
// in another order, passes one twice, or passes one Borte did not ask for is
// refused instead of serving the wrong role.
package activation

import (
	"errors"
	"slices"
	"strconv"
	"strings"
)

// firstFD is the first descriptor systemd passes.
const firstFD = 3

// maxFDs bounds how many descriptors a unit may pass.
const maxFDs = 16

// ErrActivation is returned when the passed sockets are not exactly the ones
// asked for.
var ErrActivation = errors.New("the sockets systemd passed are not the ones asked for")

// fdsByName reads systemd's variables and returns the descriptor number of
// each wanted name. Every passed descriptor must have one of the wanted
// names, and every wanted name must be passed exactly once.
func fdsByName(pid int, getenv func(string) string, want []string) (map[string]int, error) {
	if len(want) == 0 || len(want) > maxFDs {
		return nil, ErrActivation
	}
	if p, ok := number(getenv("LISTEN_PID")); !ok || p != pid {
		return nil, ErrActivation
	}
	n, ok := number(getenv("LISTEN_FDS"))
	if !ok || n != len(want) {
		return nil, ErrActivation
	}
	names := strings.Split(getenv("LISTEN_FDNAMES"), ":")
	if len(names) != n {
		return nil, ErrActivation
	}
	fds := make(map[string]int, n)
	for i, name := range names {
		if !slices.Contains(want, name) {
			return nil, ErrActivation
		}
		if _, twice := fds[name]; twice {
			return nil, ErrActivation
		}
		fds[name] = firstFD + i
	}
	return fds, nil
}

// number reads a canonical positive decimal number.
func number(s string) (int, bool) {
	n, err := strconv.Atoi(s)
	if err != nil || n <= 0 || strconv.Itoa(n) != s {
		return 0, false
	}
	return n, true
}
