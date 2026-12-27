# 0015 — Upgrading a gate in place, and taking one off

Date: 27 December 2026.
Status: accepted. The steps at the end say what is built.

## Context

A gate that cannot take a new release keeps every hole of its first one. Until
now the only way to a newer Borte was a new server, and the only way to be rid
of Borte was to delete the server.

Both commands change a gate people are using, and both can be cut off in the
middle: by an error, by a lost connection, or by a power cut. So the questions
are what the gate is then, and what an older copy of its data would bring back.

## Decision

### Both are root's commands on the server

The pages offer neither. The web process cannot replace a program or a unit, and
it stays so.

### Removing: `borte remove`

- It says what goes, then asks for the gate's name. Nothing changes until root
  has typed it.
- Everything Borte put on the server goes: its services and their units, the
  tunnel and the firewall, the database, the keys and certificates, the system
  users, and the six programs. Forwarding goes off if Borte turned it on.
- **The backups stay,** in `/var/backups/borte`. They are the one way back, and
  root deletes them.
- What root put beside Borte's files stays, such as a drop-in for a unit.
- It is one path with the undo of a failed installation, which CI has tried
  since it was built. A note on the disk says that Borte is being taken off, so
  a removal that was cut off is gone on with by the next `borte remove`,
  `borte install` or `borte restore`.
- The programs go last, and `borte` itself after everything else: while anything
  is left, the command that takes it away is there.
- Once it has begun, neither Ctrl+C nor a closed terminal stops it. Root may
  have reached the server through this very gate.

### Upgrading: the new release's `borte upgrade`

- **The new release does the work.** It knows its own files and what became of
  the older ones, and an old release cannot know what comes after it. The
  archive is checked with the same lines as for an installation, unpacked beside
  the running one, and its own `borte` is started from there.
- **An older release is refused.** It would bring back holes that are closed,
  and it cannot read what a newer one wrote.
- **A backup comes first,** when the gate has a recovery code: made by the
  release that is still running, so that release can read it. When it fails,
  nothing is upgraded. `--no-backup` goes on without one: else a gate whose
  `borted` is broken could never take the release that mends it.
- Then, with the services stopped: a copy of all that changes, the new programs
  and units, and a start. Open connections to "Direct" places go on, since the
  tunnel and the firewall are the kernel's.
- **Then the new gate is tried:** every service runs, and both `borted` and
  `borte-netd` answer. If anything fails, the copy goes back, the old release
  starts, and root is told why.
- **A power cut in the middle leaves the gate closed.** Its units are not
  enabled while it changes. The next `borte upgrade` puts the old release back
  first.
- **Ctrl+C has the old release put back.** A lost terminal does not end the
  upgrade: root may have come in through this gate.
- What root decided stays: the settings, the ceiling, the block, the
  certificate's kind, the daily backup, and drop-ins. Root is asked nothing.
- The audit log says which release runs the gate now, and which did before.

### There is no way back once an upgrade has held

The copy is deleted as soon as the new release has been tried. A command that
puts it back days later would also bring back every device and person taken away
since, without a word. To go back, root takes the gate off, installs the older
release and restores a backup made by it. That asks what was lost since, and it
is the one path back that is tried for every change.

## Not chosen

- **Unpacking the new programs over the old ones.** A service that starts again
  by itself would run a new program under an old unit, and there would be
  nothing to put back.
- **The old release fetches and checks the new one itself.** The gate would call
  out, and the lines in INSTALL.md make the same check already.
- **Upgrading by itself, at night.** Everybody's way in would change with nobody
  there to see it fail.
- **Leaving the programs behind on removal.** Then "removed" would not be true.

## What this means

- Pages, unlocking and web places stop for some seconds during an upgrade.
- What people do in the seconds between the start of the new release and the end
  of its trial is lost if the trial fails: a device taken away then would be
  back. Root sees that the upgrade failed, and is told to look.
- Changes made by hand to Borte's own units are lost at an upgrade. Drop-ins
  stay.
- A release that no longer has some unit or program of an older one has to name
  it, so that the upgrade takes it away. None does yet.
- After a removal no device's configuration works any more, unless a backup
  brings the gate back.

## Steps

1. `borte remove`. *Done 27 December 2026.*
2. `borte upgrade`, with its undo. *Done 27 December 2026.*
3. The lines in INSTALL.md, and CI upgrades a gate from `main` to every change.
   *Done 27 December 2026.*
