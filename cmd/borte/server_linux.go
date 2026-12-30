//go:build linux

package main

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/denyfirst/borte/internal/ceiling"
	"github.com/denyfirst/borte/internal/install"
)

// ceilingRules are the lines of the ceiling root wrote.
func ceilingRules() ([]ceiling.Rule, error) {
	c, err := ceiling.Load()
	if err != nil {
		return nil, err
	}
	return c.Rules(), nil
}

// clockSet reports whether a time server sets this server's clock.
func clockSet() (bool, error) {
	var t unix.Timex // no mode: it only asks
	if _, err := unix.Adjtimex(&t); err != nil {
		return false, err
	}
	return setsClock(t.Status), nil
}

// maxOwnFile bounds each file of ufw's, and each of the kernel's tables, that
// is read.
const maxOwnFile = 4 << 20

// text reads one of the server's own files; one that is not there is empty.
func text(path string) (string, error) {
	f, err := os.Open(path) // #nosec G304 -- fixed paths, and /proc's own.
	if errors.Is(err, fs.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxOwnFile))
	return string(data), err
}

// hostUFW reads what ufw is told to do on this server.
func hostUFW(port int) (ufw, error) {
	var files [4]string
	for i, path := range []string{"/etc/ufw/ufw.conf", "/etc/default/ufw", "/etc/ufw/user.rules", "/etc/ufw/user6.rules"} {
		var err error
		if files[i], err = text(path); err != nil {
			return ufw{}, err
		}
	}
	return readUFW(files[0], files[1], files[2]+"\n"+files[3], port), nil
}

// hasDocker reports whether Docker runs on this server.
func hasDocker() bool {
	info, err := os.Stat("/run/docker.sock")
	return err == nil && info.Mode()&fs.ModeSocket != 0
}

// hostStrangers are the programs on this server that are not Borte's and that
// the internet may reach over TCP.
func hostStrangers() ([]stranger, error) {
	var all []listener
	for _, path := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		table, err := text(path)
		if err != nil {
			return nil, err
		}
		all = append(all, listening(table)...)
	}
	return strangersAmong(all, socketHolders()), nil
}

// socketHolders names, by each socket's inode, the program that holds it.
// systemd holds some for the program that answers, so it is named only where
// nobody else is.
func socketHolders() map[string]string {
	holder := map[string]string{}
	links, _ := filepath.Glob("/proc/[0-9]*/fd/*")
	for _, link := range links {
		to, err := os.Readlink(link)
		inode, ok := strings.CutPrefix(to, "socket:[")
		if err != nil || !ok {
			continue
		}
		inode = strings.TrimSuffix(inode, "]")
		dir := filepath.Dir(filepath.Dir(link))
		if _, known := holder[inode]; known && filepath.Base(dir) == "1" {
			continue
		}
		if name, err := text(dir + "/comm"); err == nil {
			holder[inode] = strings.TrimSpace(name)
		}
	}
	return holder
}

// around is what this server knows of itself, for install's questions.
func around(l lookout) (surroundings, error) {
	addrs, err := l.here()
	if err != nil {
		return surroundings{}, err
	}
	table, err := text("/proc/net/route")
	if err != nil {
		return surroundings{}, err
	}
	return surroundings{addrs: addrs, leaves: leavesBy(), networks: offerable(routesOf(table)), taken: portTaken,
		leads: func(endpoint string, port int) (string, string) {
			return l.name(context.Background(), install.Settings{Endpoint: endpoint, Port: port})
		}}, nil
}

// leavesBy is the address this server leaves for the internet by, or none. It
// sends nothing: a UDP socket only asks the kernel for its route.
func leavesBy() netip.Addr {
	for _, far := range []string{"192.0.2.1:9", "[2001:db8::1]:9"} { // documentation addresses, which nobody has
		c, err := net.DialTimeout("udp", far, time.Second)
		if err != nil {
			continue
		}
		at, err := netip.ParseAddrPort(c.LocalAddr().String())
		_ = c.Close()
		if err == nil && at.Addr().IsGlobalUnicast() {
			return at.Addr().Unmap()
		}
	}
	return netip.Addr{}
}

// portTaken reports whether a program on this server has the UDP port.
func portTaken(port int) bool {
	c, err := net.ListenUDP("udp", &net.UDPAddr{Port: port})
	if err != nil {
		return true
	}
	_ = c.Close()
	return false
}
