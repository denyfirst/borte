# 0014 — Backup and restore

Date: 27 December 2026.
Status: accepted. The steps at the end say what is built.

## Context

A gate keeps on one disk what nobody can make again: the server key every
device knows, the people, places and groups, the admins' sign-in keys and the
audit log. A lost disk today means a new gate and a new QR code for every
phone.

A copy of all that is worth as much to a thief as the gate itself. So the
questions are who can make a copy, who can open one, and what an old copy
brings back that was taken away since.

## Decision

### Root makes backups, the pages do not

`borte backup` is a command of root's on the server. The pages offer no backup
and no download: the web process holds neither the server key nor the devices'
preshared keys, and a stolen admin account must not be able to carry them off.

### A backup opens with a recovery code, and the server does not have it

- `sudo borte backup --setup` makes a **recovery code**: 160 random bits as 32
  letters and digits, with four more that catch a slip of the pen. It is shown
  once. Root types it back before the server keeps anything of it.
- The server keeps two things made from it, both root's alone: the **public
  half** of a key pair, and a key that **marks** a backup as this gate's.
- Each backup is encrypted to the public half. The server can make backups for
  years without a person there, and can open none of them. Neither can whoever
  copies its disk or the backups.
- The mark stops a forged backup. Anybody who had the public half could
  otherwise write one with an admin of their own in it and wait for a restore.
- The code is random and not chosen, so there is nothing to guess and no
  password rule to follow. Lost, it opens nothing any more: `--setup` makes a
  new one, for the backups made from then on.

No cryptography of Borte's own: HPKE from Go's standard library
(`crypto/hpke`) with ML-KEM-768 and X25519 together, HKDF-SHA256 and
AES-256-GCM, and HMAC-SHA256 for the mark. A copy recorded today stays closed
to a quantum computer later.

### The file

`internal/backup` is its form, in this order:

- `borte backup 1`, in plain text, and which keys closed it. A code of another
  gate, or a file of a later release, is then said to be that, and not called
  damaged. Nothing else is readable: no name, no day, no list of what is inside.
- HPKE's encapsulated key.
- What the backup holds, in chunks of 64 KiB, so neither side needs memory for
  the whole. HPKE seals each at its place, and the last one as the last: none
  can be moved, repeated or left out.
- The mark, over everything before it. It is checked over the whole file before
  a byte is opened, and once more over the bytes that were opened, since the
  file could be replaced in between.

A backup that opens today must open with every later release: the tests keep
one of this form for ever.

### What a backup holds

| In it | Why |
|---|---|
| The server key, the devices, their preshared keys and ends, the addresses in quarantine | Devices go on without a new QR code |
| `borted`'s store: people, places, groups, admins, codes, the audit log | What the admins made |
| The key that seals admins' sign-in keys and people's codes | The store is closed without it, and systemd's copy opens on one host only |
| Root's settings and the ceiling | The same gate, not one like it |
| The two certificates with their keys, and the account at Let's Encrypt | The pages open at once, and a CAA record that names the account still holds |

| Not in it | Why |
|---|---|
| The deSEC token | It is made for one server's address. Root gives a new one |
| Passkeys | An old backup would bring back one removed for a lost phone ([ADR 0011](0011-passkeys.md)). People add theirs again; the code works |
| Admins' recovery codes | A used one would work again. Root makes ten new ones for an admin |
| Open unlock windows and signed-in admins | Everyone begins locked and signed out |
| Units and programs | They come from the release that restores |

### Making one

- `sudo borte backup FILE` writes one now. `--setup` also offers a daily one,
  into `/var/backups/borte`, of which the newest 14 stay. `--daily on` and
  `--daily off` turn it on and off later. It is on only once one was made.
- The gate keeps running. `borted` copies its store in one read transaction and
  root reads the other files, each of which is only ever replaced whole.
- The daily one runs in a unit that has no network and may write to that
  folder alone. Of root's power it keeps the reading of every file, since the
  gate's belong to four other users. A timer starts it between three and four
  at night; one missed while the server was off is made when it is on again.
- A backup takes its name only once it is written, synced and read back. One
  that would leave too little room on the disk is not made. An old one goes
  only after a new one is there.
- **Borte sends no backup anywhere.** One on the same disk helps against a
  mistake and not against a lost server, and Borte says so whenever it makes
  one. Another machine fetches them.
- The audit log says when a backup was made and when one failed.
- The gate's page says when the last one was made, how the last 14 days went,
  and why a daily one failed. It turns red after three days with none, also when
  nothing was heard of them at all. It makes no backup and gives none to
  download.

### Restoring

`sudo borte restore FILE`, on a server with the same release or a later one,
and without Borte:

1. It asks for the recovery code, opens the file and checks all of it, before
   anything on the server changes. It says which gate it is, of what day, with
   how many people and devices.
2. **It asks what was lost since that day.** A backup knows nothing of a phone
   revoked after it was made. It shows one numbered list of the devices and the
   admins, and root names those that must not come back. An admin goes with the
   device they sign in from. They are left out before anything starts, and no
   other device gets one of their addresses for a day, as after a revocation.
3. It installs as `borte install` does, with what the backup holds in place of
   the questions: the ceiling as root wrote it, and the settings. When a step
   fails, the server is as it was.
4. Everyone begins locked. The audit log goes on where it stood, with a record
   of the restore, the backup's day and who was left out.

It refuses a server whose clock is before the backup's day, since ends and codes
go by the clock, and one where the gate's addresses or port are taken.

The restored gate goes on making backups with the same recovery code: the code
was just typed, so the server gets the two things it kept before. Without them
the gate would have no backups until somebody thought of `--setup`. If the old
server made one every day, the new one makes its first and goes on so.

*When the server is as it was.* Install and restore share one setup. It writes
down first what the server was like, and when a step fails or root presses
Ctrl+C it takes away everything it brought, with what was there before left
alone. After a power cut the next `install` or `restore` finds the note and does
the same first. If the power went at the very end, the gate may run and be in
use: then neither command touches it, and root decides.

Devices need nothing new when they reach the gate by a name that now points at
the new server, or when it has the old one's address. The WireGuard app looks a
name up only when its tunnel goes on, so one that stayed on is turned off and on
once. With
`--endpoint` root says otherwise, and Borte lists the devices whose
configuration has to change.

`sudo borte backup --check FILE` does step 1 alone, on any machine with Borte's
program. It changes nothing, and is how to try a backup before the day it is
needed.

## Consequences

- **The code and a backup together are the gate.** They belong in two places.
- **A lost code cannot be brought back** by anybody.
- **The server cannot test its own backups** further than that the file is
  whole. `--check` with the code can.
- **Two servers with one key must never both run.** Restore says to keep the
  old one off, and cannot see whether it is.
- **Always-open places** are open again as soon as a device connects. That is
  why step 2 asks before anything starts.
- Upgrading in place comes next. It keeps its own copy to go back to, which
  never leaves the server.

## Steps

1. The file: the code, the encryption, the mark, and every way a file can be
   wrong, with fuzz tests. *Done 27 December 2026.*
2. `borte backup`, its recovery code and `--check`. *Done 27 December 2026.*
3. `borte restore`, on a server without Borte, and new recovery codes for an
   admin. *Done 27 December 2026.*
4. The daily backup, and what the gate's page says of the last ones. *Done
   27 December 2026.*
5. The exit: a gate restored on an empty server, and a phone that reaches its
   places with the configuration it had. *Done 27 December 2026.* CI does it for
   every change, on two machines: `TestServerIsBackedUpAndLost` on the one,
   `TestServerTakesOver` on the other.
