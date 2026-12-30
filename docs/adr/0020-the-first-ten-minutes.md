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
alone, as it was: no page and no process of the pages' can. What it does to places
outside a narrower ceiling, and to devices when a network is added, is decided with
it, in step 2.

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
