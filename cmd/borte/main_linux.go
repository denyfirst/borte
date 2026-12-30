//go:build linux

// Command borte is root's command line on a Borte gate: it installs Borte,
// puts the pages' certificate in place, enrols, lists and revokes devices,
// adds, lists and removes admins, says why a device does not connect, makes
// backups, turns notices on, sends a copy of the audit log to a log server and
// checks one, brings a gate back from a backup, says whether a newer release is
// out, upgrades the gate, and takes Borte off again. It talks to borte-netd as
// borted through a child that holds borted's UID alone, because borte-netd
// refuses root, to borted and borte-notice on root's own sockets, and to
// borte-updates on the one borted asks on too. What a log server says is read
// by a child as well, which holds nothing.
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
	c, err := parse(os.Args[1:])
	if err != nil {
		if errors.Is(err, errUsage) && err != errUsage {
			fmt.Fprintln(os.Stderr, "borte:", strings.TrimPrefix(err.Error(), errUsage.Error()+": "))
		}
		fmt.Fprint(os.Stderr, "\n"+usage)
		os.Exit(2)
	}
	if os.Geteuid() != 0 && c.name != cmdBackupCheck && c.name != cmdAuditCheck {
		fmt.Fprintln(os.Stderr, "borte: run it as root: sudo borte", strings.Join(os.Args[1:], " "))
		os.Exit(2)
	}
	switch c.name {
	case cmdInstall:
		err = runInstall(c, os.Stdout)
	case cmdCertificate:
		err = runCertificate(c, os.Stdout)
	case cmdAdd:
		err = runAdd(c, os.Stdout)
	case cmdList:
		err = runList(os.Stdout)
	case cmdRevoke:
		err = runRevoke(c, os.Stdout)
	case cmdAdminAdd:
		err = runAdminAdd(c, os.Stdout)
	case cmdAdminList:
		err = runAdminList(os.Stdout)
	case cmdAdminRemove:
		err = runAdminRemove(c, os.Stdout)
	case cmdAdminCodes:
		err = runAdminCodes(c, os.Stdout)
	case cmdBackupCode:
		err = runBackupCode(os.Stdout)
	case cmdBackup:
		err = runBackup(c, os.Stdout)
	case cmdBackupDaily:
		err = runBackupDaily(c, os.Stdout)
	case cmdBackupCheck:
		err = runBackupCheck(c, os.Stdout)
	case cmdNotices:
		err = runNotices(c, os.Stdout)
	case cmdAudit:
		err = runAudit(c, os.Stdout)
	case cmdAuditCheck:
		err = runAuditCheck(c, os.Stdout)
	case cmdRestore:
		err = runRestore(c, os.Stdout)
	case cmdRemove:
		err = runRemove(os.Stdout)
	case cmdUpgrade:
		err = runUpgrade(c, os.Stdout)
	case cmdCheck:
		err = runCheck(os.Stdout)
	case cmdUpdates:
		err = runUpdates(os.Stdout)
	}
	if errors.Is(err, errSaid) {
		os.Exit(1)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "borte:", err)
		os.Exit(1)
	}
}
