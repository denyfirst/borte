//go:build linux

// Command borte is root's command line on a Borte gate: it installs Borte,
// puts the pages' certificate in place, enrols, lists and revokes devices,
// adds, lists and removes admins, shows and changes the ceiling, says why a
// device does not connect, makes backups, turns notices on, sends a copy of the
// audit log to a log server and checks one, brings a gate back from a backup,
// says whether a newer release is out, upgrades the gate, and takes Borte off
// again. It talks to borte-netd as borted through a child that holds borted's
// UID alone, because borte-netd refuses root, to borted and borte-notice on
// root's own sockets, and to borte-updates on the one borted asks on too. What a
// log server says is read by a child as well, which holds nothing.
package main

import (
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/denyfirst/borte/internal/version"
)

func main() {
	if version.Print(os.Stdout, "borte", os.Args[1:]) {
		return
	}
	if len(os.Args) == 2 && os.Args[1] == relayCommand {
		os.Exit(relay(os.Stdin, os.Stdout, os.Stderr))
	}
	if len(os.Args) == 2 && os.Args[1] == lookCommand {
		os.Exit(lookAsNobody(os.Stdin, os.Stdout, os.Stderr))
	}
	if len(os.Args) == 2 && os.Args[1] == outsideCommand {
		os.Exit(answerOutside(os.Stdin, os.Stdout, os.Stderr))
	}
	c, err := parse(os.Args[1:])
	if err != nil {
		fmt.Fprint(os.Stderr, mistyped(err, os.Args[1:]))
		os.Exit(2)
	}
	if os.Geteuid() != 0 && c.name != cmdBackupCheck && c.name != cmdAuditCheck {
		fmt.Fprintln(os.Stderr, "borte: run it as root: sudo borte", strings.Join(os.Args[1:], " "))
		os.Exit(2)
	}
	out := terminalOf(os.Stdout, os.Getenv)
	switch c.name {
	case cmdInstall:
		err = runInstall(c, out)
	case cmdCertificate:
		err = runCertificate(c, out)
	case cmdAdd:
		err = runAdd(c, out)
	case cmdList:
		err = runList(out)
	case cmdRevoke:
		err = runRevoke(c, out)
	case cmdAdminAdd:
		err = runAdminAdd(c, out)
	case cmdAdminList:
		err = runAdminList(out)
	case cmdAdminRemove:
		err = runAdminRemove(c, out)
	case cmdAdminCodes:
		err = runAdminCodes(c, out)
	case cmdBackupCode:
		err = runBackupCode(out)
	case cmdBackup:
		err = runBackup(c, out)
	case cmdBackupDaily:
		err = runBackupDaily(c, out)
	case cmdBackupCheck:
		err = runBackupCheck(c, out)
	case cmdNotices:
		err = runNotices(c, out)
	case cmdAudit:
		err = runAudit(c, out)
	case cmdAuditCheck:
		err = runAuditCheck(c, out)
	case cmdRestore:
		err = runRestore(c, out)
	case cmdRemove:
		err = runRemove(out)
	case cmdUpgrade:
		err = runUpgrade(c, out)
	case cmdCheck:
		err = runCheck(out)
	case cmdCeiling:
		err = runCeiling(c, out)
	case cmdUpdates:
		err = runUpdates(out)
	}
	if errors.Is(err, errSaid) {
		os.Exit(1)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "borte:", err)
		os.Exit(1)
	}
}
