# 0020 — The first ten minutes

Date: 30 December 2026.
Status: accepted. The steps at the end say what is built.

## Context

Somebody who has never seen Borte is to have their first phone connected within
ten minutes of starting the install. Until now `borte install` took everything as
flags. Whoever left one out got a line of usage, and had to know what a ceiling is
and how a network is written before the first command could run.

What stops a first install is mostly not Borte's. A provider's firewall keeps the
UDP port closed, the server's own firewall drops what the gate passes on, or its
clock is off, so no code is right. None of it was said until somebody asked
`borte check`. The first admin came after the certificate, which waits for DNS, so
nobody knew whether the tunnel works before the longest step was over.

Three things were found by reading. A gate whose public name stands under the
pages' name shuts devices out: with the tunnel on, every name there leads into the
gate. The ceiling could not be changed once Borte was installed. And no document
said that Borte never opens a program that runs on its own server.

## Decision

### Install asks for what the flags do not say

- **At most three questions:** where devices find the server, the pages' name, and
  what devices may ever reach. Each is asked only when its flag was not given, and
  only on a terminal. Without a terminal, install refuses as before and names the
  flag.
- **With every flag given it asks nothing,** not even whether to go on, so a script
  stays a script.
- Each question says why it is asked, and offers what the server itself knows: its
  public address, the private networks it is on. Enter takes it. **No service on the
  internet is asked what the server's address is:** that would tell a stranger where
  a gate is being built. Behind a router Borte says that it cannot know, and where
  to look.
- An answer Borte cannot use is met with the reason and the same question again. No
  answer is mended by guessing. `10.20.1.5/16` is asked again with the network it
  lies in, because it can mean one address or the whole network.
- The ports are offered with what they are for. UDP places and other ceilings are
  the flags', or `borte ceiling`'s afterwards.
- **Nothing on the server changes before the last answer.** Then everything stands
  on the screen once more, and Enter sets it up. "no" asks again, with the earlier
  answers offered.
- When nobody named a port and 51820 is taken, the next free one is offered there.
  With `--port`, or with nothing to ask, a taken port is refused as before.
- Docker is spoken of before the first question, because it is a reason to take
  another server.

### The gate's name never stands under the pages' name

Install, by question or by flag, and `borte restore --endpoint` refuse it. An
installed gate or an older backup that has it still starts and still loads:
refusing there would take a working gate away.

### Install looks at what it set up

- After it is set up, install says what `borte check` would say of the server:
  whether every part runs, the port, whether the firewall's table stands and holds
  the ceiling, and where the name leads.
- **Three things that are not Borte's are looked at too,** in `borte check` as well:
  whether a time server sets the clock, whether ufw keeps the port closed or stops
  what the gate passes on, and what else answers on this server's TCP ports. Borte
  says the command and runs none. Another firewall's rules are its owner's.
- `also` marks a line that is no fault and only good to know.
- What it cannot see it says as such: whether the provider lets the port through
  shows only when a device calls.

### It goes on to the first admin

- After asked questions install goes straight on to the first admin and their
  device, then waits for that device to call. The certificate comes after it: the
  tunnel needs none, and what stops it is found while the browser is not in play.
- Ctrl+C there leaves the gate installed and says how to add the admin later. It is
  the same command, with the same screens.
- The first admin's device is asked to leave the Wi-Fi first, so that it comes in
  from the internet. A phone on the server's own network would prove nothing.

### Root can change the ceiling

`sudo borte ceiling` shows it, and changes it on an installed gate. It is root's
alone, as it was: no page and no process of the pages' can.

- Without a flag it shows the ceiling and changes nothing. `--add` and `--remove`
  take a network or one server. One command may hold several of them, and the
  ceiling is never empty in between.
- On a terminal it shows the whole new ceiling and asks once. The Places page writes
  out the line for a place it refused, for exactly that address and port. Root reads
  in the terminal what the line does, because a page may have been changed by
  somebody else.
- **Places outside a narrower ceiling stay,** marked, and open again if the network
  comes back. Nobody reaches them meanwhile, and what is open to them ends at once.
  Root sees which they are, and for how many people, before the yes. Deleting them
  would lose an admin's work to a mistyped line.
- **Devices added before a network was do not send to it.** What a device sends into
  the tunnel stands in its own WireGuard app, and the gate cannot change that. Web
  places work on them all the same, since a device reaches those at the gate. For a
  Direct place, the person adds the network in the app, or the device is added again.
  The gate keeps the day each network came, so the command and the "Why?" page can
  say it, where otherwise everything would look right and nothing would open.
- The change is made whole or not at all: if a service does not start with it, or
  root presses Ctrl+C, the old ceiling comes back. Only the files that say something
  of the ceiling are written, so what else root changed on the server stays.
- The services start again for it. On the lab a page was away for 1.3 to 1.7
  seconds, and open connections wait and go on. Admins sign in again, since `borted`
  keeps their sessions in memory alone.
- A mistyped command says why, and how that one is typed, instead of the lines of
  every command: on the lab the reason had gone off the screen.
- `borted` compares the ceiling with the one it saw last at each start. A change is
  in the audit log and told to the admins, whether it came by this command or by
  somebody's editor.

## What the first try by a person changed

On 31 December 2026 somebody who knew no step of it installed a gate, with their
phone at hand. It took less than five minutes, and three things held them up.

- **A QR code says under itself which app it is for.** A new admin scans two codes,
  each with another app. The words stood above the code, and a code as high as the
  window pushes them out of it (`TestEachCodeSaysWhichAppItIsFor`). Codes on a
  terminal are drawn at level L, the smallest: nothing smudges a screen.
- **A window too small for a code is said before anything is made**
  (`TestAWindowTooSmallForACodeIsSaid`). Root makes room, or stops there.
- **What is asked stands out:** the question in bold, the line to answer on in a
  colour, and in it what Enter takes. The colours are the terminal's own, and none
  says anything alone (`TestColoursSayNothingAlone`). A file, a pipe, `TERM=dumb` and
  `NO_COLOR` get the words without them (`TestOnlyATerminalGetsColours`).

## Considered and not taken

- **A setup page in the browser.** It would have to answer before there is a tunnel
  or an admin: the open port and the first-comer's password that Borte exists to do
  without.
- **Asking a service for the server's public address.** See above.
- **Opening ufw's ports itself.** A program that opens another firewall is one that
  can open too much, and would have to close it again when Borte is removed.
- **A list of services to tick.** A row of ports with their meaning is read faster,
  and works on every terminal and over every SSH.

## Steps

1. Install's questions, its look at the server, and the first admin.
2. `sudo borte ceiling`.
