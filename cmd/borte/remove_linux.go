//go:build linux

package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"

	"github.com/denyfirst/borte/internal/caa"
	"github.com/denyfirst/borte/internal/daily"
	"github.com/denyfirst/borte/internal/install"
	"github.com/denyfirst/borte/internal/pages"
)

// runRemove takes the gate off this host with all it holds, and Borte's
// programs ([ADR 0015]). The backups stay.
//
// [ADR 0015]: https://github.com/denyfirst/borte/blob/main/docs/adr/0015-upgrade-and-remove.md
func runRemove(stdout io.Writer) error {
	if !isTerminal(os.Stdin) || !isTerminal(os.Stdout) {
		return errors.New("a gate is taken off on a terminal: you type its name there")
	}
	h, err := thisHost()
	if err != nil {
		return err
	}
	in := newConsole()
	defer in.close()
	return h.remove(stdout, in)
}

// remove asks for the gate's name and takes Borte off the host. The console
// keeps Ctrl+C, a hang-up and a stop from ending it half way: root may have
// come in through this very gate.
func (h *host) remove(stdout io.Writer, in *console) error {
	was, cut, err := h.cutOff()
	if err != nil {
		return err
	}
	settings, err := h.settings()
	if err != nil {
		return err
	}
	if !cut && settings == nil && len(h.leftovers()) == 0 {
		return errors.New("there is no Borte on this host: nothing changed")
	}
	if cut && settings == nil {
		// Root said yes to this one already, or it never became a gate.
		fmt.Fprintln(stdout, "An earlier setup or removal of Borte here was cut off. Going on with it…")
	} else if err := h.sure(stdout, in, settings); err != nil {
		return err
	}
	if !cut {
		was = before{Forwarding: h.forwarded(), Users: []string{}}
	}
	if len(was.Programs) == 0 {
		was.Programs = h.programs()
	}
	// Secrets that still work somewhere else once the gate is gone.
	left := ""
	if _, err := os.Lstat(h.path(install.TokenPath)); err == nil {
		left = leftAtDeSEC(settings)
	}
	for _, s := range []struct{ path, say string }{
		{install.TelegramPath, botStays},
		{install.MailPath, accountStays},
	} {
		if _, err := os.Lstat(h.path(s.path)); err == nil {
			left += "  " + s.say + "\n"
		}
	}

	pipe := make(chan os.Signal, 1)
	signal.Notify(pipe, syscall.SIGPIPE)
	defer signal.Stop(pipe)
	if err := install.Write(h.top, []install.File{noteCutOff(was)}, rootIDs()); err != nil {
		return err
	}
	fmt.Fprintln(stdout, "Taking Borte off this host…")
	if err := h.takeAway(was); err != nil {
		return fmt.Errorf("not everything could be taken away: %w\nRun borte remove once more: it goes on with the rest", err)
	}

	fmt.Fprint(stdout, "\nBorte is off this host, and its programs are gone.\n\n")
	if settings != nil {
		fmt.Fprintf(stdout, "  Close UDP port %d at your provider's firewall, and delete the tunnel in each device's WireGuard app.\n", settings.Port)
	}
	fmt.Fprint(stdout, left)
	if was.Forwarding != "" {
		fmt.Fprintf(stdout, "  This host forwards no packets any more, as before Borte. Does something else here need that? Then: sysctl -w %s=1\n", was.Forwarding)
	}
	if n, _ := h.backups(); n != 0 {
		fmt.Fprintf(stdout, "  %s stays, with your backups (%d).\n", daily.Dir, n)
	}
	for _, p := range h.rootsOwn() {
		fmt.Fprintf(stdout, "  %s stays: Borte did not put it there.\n", p)
	}
	return nil
}

// leftAtDeSEC is what only root can take away there: the token Borte had, and the
// CAA record that lets in this gate's account alone. Borte does not look
// whether there is one, so that a gate comes off without the internet too. s is
// nil when the gate's settings are gone.
func leftAtDeSEC(s *install.Settings) string {
	const still = "The token Borte had still works at deSEC. Delete it at " + tokensPage
	if s == nil {
		return wrapped("  ", still)
	}
	return wrapped("  ", still+": it is called "+uncut(tokenName(s.Name))+", if you took the name Borte gave.") +
		wrapped("  ", "Does a CAA record at "+s.Name+" name this gate's account? Then another gate under this name gets no certificate until the record's value is:") +
		"     " + caa.Mend(nil)[0].String() + "\n"
}

// sure says what goes, and has root type the gate's name.
func (h *host) sure(stdout io.Writer, in *console, s *install.Settings) error {
	name := "borte" // of a gate whose settings are gone
	if s != nil {
		name = s.Name
	}
	fmt.Fprintf(stdout, "This takes %s off this host, with everything it holds:\n\n", name)
	fmt.Fprint(stdout, "  the server's key, so no device's configuration works any more;\n"+
		"  people, groups, places, admins, codes and passkeys;\n"+
		"  the audit log, the certificates and Borte's programs.\n\n")
	if n, newest := h.backups(); n == 0 {
		fmt.Fprintf(stdout, "Only a backup brings it back, and there is none in %s.\nTo make one first, press Ctrl+C and run: borte backup FILE\n\n", daily.Dir)
	} else {
		fmt.Fprintf(stdout, "Only a backup brings it back, with its recovery code. The newest in %s is\n%s. That folder stays.\n\n", daily.Dir, newest)
	}
	fmt.Fprint(stdout, "If you reached this host through the gate, your connection ends too, and the removal goes on.\n\n")
	fmt.Fprintf(stdout, "Type %s to take it off: ", name)
	typed, w := in.line(writeFor)
	if w != waitScanned {
		fmt.Fprintln(stdout)
		return stopped(w)
	}
	if strings.TrimSpace(typed) != name {
		return fmt.Errorf("you did not type %s: nothing changed", name)
	}
	return nil
}

// settings are the gate's, or nil when it has none that can be read: a broken
// gate can be taken off too. Only a file another user could write stops it.
func (h *host) settings() (*install.Settings, error) {
	path := h.path(install.SettingsPath)
	if _, err := os.Lstat(path); err != nil {
		return nil, nil
	}
	text, err := rootFile(path, 0, 64<<10)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", install.SettingsPath, err)
	}
	var s install.Settings
	if json.Unmarshal(text, &s) != nil || !pages.ValidName(s.Name) {
		return nil, nil
	}
	return &s, nil
}

// started finds the program a unit of Borte's starts.
var started = regexp.MustCompile(`(?m)^ExecStart=(/[^ \n]+)`)

// programs are Borte's own on this host, by the units that start them. borte
// is beside borted where no unit starts it, as before the daily backup.
func (h *host) programs() []string {
	var out []string
	files, _ := install.Brought()
	for _, f := range files {
		text, err := os.ReadFile(h.path(f))
		if err != nil {
			continue
		}
		m := started.FindSubmatch(text)
		if m == nil {
			continue
		}
		p := string(m[1])
		if !install.PlainPath(p) || slices.Contains(out, p) || !slices.Contains(install.Programs, filepath.Base(p)) {
			continue
		}
		out = append(out, p)
	}
	i := slices.IndexFunc(out, func(p string) bool { return filepath.Base(p) == "borted" })
	if i >= 0 && !slices.ContainsFunc(out, func(p string) bool { return filepath.Base(p) == "borte" }) {
		out = append(out, filepath.Join(filepath.Dir(out[i]), "borte"))
	}
	return out
}

// forwarded is the kernel's setting Borte turned on, or "" when the host
// forwarded before. borte-netd's unit says so: it then drops what is not the
// tunnel's.
func (h *host) forwarded() string {
	text, _ := os.ReadFile(h.path(install.UnitDir + "/borte-netd.service"))
	switch unit := string(text); {
	case !regexp.MustCompile(`(?m)^ExecStart=.* -forward-only-tunnel( |$)`).MatchString(unit):
		return ""
	case regexp.MustCompile(`(?m)^ExecStart=.* -block [0-9a-f]*:`).MatchString(unit):
		return "net.ipv6.conf.all.forwarding"
	}
	return "net.ipv4.ip_forward"
}

// backups says how many the daily backup's folder has, and names the newest.
func (h *host) backups() (n int, newest string) {
	made, _ := (&dayBackup{dir: h.path(daily.Dir)}).made() // no folder, no backup
	if len(made) == 0 {
		return 0, ""
	}
	return len(made), made[len(made)-1]
}

// rootsOwn are root's own files beside Borte's: drop-ins, and what is in
// /etc/borte.
func (h *host) rootsOwn() (out []string) {
	for _, pattern := range []string{install.UnitDir + "/borte*.d/*", filepath.Dir(install.SettingsPath) + "/*"} {
		found, _ := filepath.Glob(h.path(pattern))
		for _, p := range found {
			out = append(out, "/"+strings.TrimPrefix(strings.TrimPrefix(p, h.top), "/"))
		}
	}
	return out
}
