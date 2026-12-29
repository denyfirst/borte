# 0017 — Why can't it connect?

Date: 28 December 2026.
Status: accepted. The steps at the end say what is built.

## Context

Somebody calls: "It does not work." The admin sees "Never connected" or
"Tunnel off" on the Devices page, and has to guess. It may be the phone, its
network, an old key, the browser's own name service, a code that was never
typed, or the app behind the gate. The gate can tell most of these apart today
and does not say so.

It is worst on the first day. The first admin scans the QR code, nothing
happens, and no page opens that could say why.

The plan asks for plain answers from WireGuard's own counters: no handshake
ever, a handshake but no traffic, and small transfers that pass while large ones
stall.

## What the counters say

Tried on the lab's server on 28 December 2026 with the kernel's WireGuard, a gate
and a device in network namespaces of their own:

| What was wrong | Bytes from the device | Last handshake |
|---|---|---|
| Nothing | grow | seconds ago |
| The port is closed | none | never |
| The device has another gate's key | none | never |
| The device has another preshared key | grow | never |
| The gate's answers are lost on the way | grow | never |
| It was connected, and the answers are lost now | grow | stays where it was |

So three cases show themselves: nothing arrives; calls arrive and the answers do
not get back; the tunnel is on. Borte's configuration has every device send a
packet every 25 seconds while its tunnel is on, so silence means something too.

## Decision

### One page, one answer

- **"Why can't Aysel's phone connect?"** opens from a device on the Devices page:
  from "Why?" beside a state that is not "Tunnel on", and from the device's name.
- It shows the way as **five stops**. A stop is lit when the device got through
  it. The way is broken before the first one it did not reach, and the page says
  that one thing: what it is, and what to try, the likeliest first.

| Stop | Lit when | From |
|---|---|---|
| Let in | It has a person whose groups open a place the gate may open, and no end has passed. An admin's own device needs no person | The store |
| Heard | Bytes came from it within a minute | `borte-netd`'s `Peers` |
| Tunnel | It shook hands within three minutes | `borte-netd`'s `Peers` |
| Names | It asked the gate for one of the gate's own names since its tunnel came on, or opens only "Direct" places that need no code | `borted`'s resolver |
| Unlocked | It reaches a place that needs no code, or its unlock window is open | The store and `borte-netd` |

- **When all five are lit,** the page asks which place does not open, and says
  what it knows of each: a web place that was stopped, or waits for its
  certificate; a place outside the ceiling; a place none of the person's groups
  opens. An admin may have the gate ask a web place's app whether it answers.
- **The admin's own device came in by the same port,** so the page never sends
  anybody to look at the gate's firewall. Only root's terminal does.
- **It watches.** While the page is open and in view it looks every five seconds,
  so the admin sees over the phone what each try does. As with every page that
  keeps up, that is not a click, and the session still ends.
- The page changes nothing, and opening it asks for no fresh code.

### No new right, process or socket

- **`borte-netd` is not changed.** `Peers` has given the bytes and the handshake
  since Phase 2.
- **`borted` remembers two times for each device, in memory alone:** when its
  bytes last moved, and when it last asked for one of the gate's own names since
  its tunnel came on. Never which name. Both are gone when `borted` stops, and no
  log or backup holds them.
- For the first minute after `borted` starts the page says that it has only begun
  to listen, and not that a device is silent. While `borte-netd` does not answer
  it says that, and nothing of the device's tunnel.
- While such a page is open, `borted` reads the devices from `borte-netd` more
  often than every 30 seconds: at most once in three seconds, however many pages
  are open. A read that took long has the next one wait five times as long, so on
  a gate with thousands of devices the pages take a fifth of `borte-netd`'s time
  at most.
- **Asking an app is `borte-proxy`'s look,** which reads an HTTPS app's
  certificate today ([ADR 0006](0006-web-places.md)). The page names a place by
  its ID, never an address. One look runs at a time, for five seconds at most,
  inside the ceiling, and only when an admin presses the button. How the app
  answered stands on the page for ten minutes, with when it was asked, and is
  kept in memory alone.
- A plain app speaks no HTTPS, so the look learns only that something answers at
  its address. The page then says that it answers, and not that it is the app.

### Root's terminal, for the day no page opens

- **`sudo borte check`** says how the gate stands: every part runs; WireGuard
  listens on its port; where the gate's name leads, and whether that is this
  server; until when the pages' certificate is good; when a device last came in.
  Then it lists the devices, each with its stop, and watches for two minutes
  while somebody switches a tunnel on.
- The certificate was added as it was built: without one no page opens, and the
  terminal is where root looks then.
- What it says of a device comes from the same steps as the page, so the two never
  differ. `borted` answers on root's socket, with a verb that changes nothing.
  When it does not answer, the lines about the gate itself are said all the same.
- One answer holds the admins' devices first, then those found last, as many as
  fit. It says how many it leaves out.
- It looks the gate's name up through the host's resolvers, when root runs it.
  Nothing else leaves the server. Where the server answers for that name itself,
  as its own or from `/etc/hosts`, it says that it cannot see where the name leads.
- **`borte admin add` and `borte device add` wait for the device** once its QR
  code was scanned, and say that it is connected, or where it stopped. Enter goes
  on without waiting.

### Large transfers do not stall, instead of a page that says so

- The gate's counters cannot show this one: to the gate it looks like a slow
  download.
- It comes from the size of the tunnel's packets. They were 1,420 bytes, 1,480 on
  the way. A network that carries less and drops fragments loses every large one,
  and the small ones pass.
- **The tunnel's packets become 1,280 bytes,** on the gate and in each device's
  configuration. That is the least IPv6 allows, and what the iPhone and Android
  apps take by themselves. It fits every network that carries 1,360.
- Measured in the lab, over a way that carries 1,400 bytes and drops fragments:
  with 1,420 a page of 500 bytes came and a file of 3 MB did not begin to. With
  1,280 both came whole. Over a good way it cost 6 to 10 % of the most the lab's
  server can do: 3.3 to 3.8 Gbit/s instead of 3.5 to 4.0. No internet line of a
  small organisation is near that.
- **The gate holds TCP to that size on both sides** (added as it was built). A
  connection's first packets say how large a segment each side takes, and the
  firewall lowers that number to what one of the tunnel's packets holds, in what
  goes from the tunnel to the network behind and back. It never raises it. The
  smaller packets alone were not enough: a device added before sends its own of
  1,420, and what it uploaded to a "Direct" place stalled. And a machine behind
  the gate whose firewall drops ICMP never hears that the tunnel takes less than
  it sent, so a download from it to such a device would have stalled over a good
  network too, where it came before.
- Measured again in the lab, both sizes on either side, some 2 MB each way, with
  a machine behind the gate that hears no ICMP:

| The gate | The device | A good network | One that carries 1,400 bytes |
|---|---|---|---|
| 1,420 | 1,420 | whole | everything stalls |
| 1,280, TCP not held | 1,420 | down from a "Direct" place stalls | both ways at a "Direct" place stall |
| 1,280, TCP held | 1,420 | whole | whole |
| 1,280 | 1,280 | whole | whole |

  The last two rows were tried on a whole gate too. The speed was the same within
  what one run differs from the next: 2.2 to 2.4 Gbit/s, instead of 2.1 to 2.3.

## Consequences

- An admin can tell somebody on the phone what to press, and see it work.
- An admin learns when a device last asked for one of the gate's names. They see
  today when its tunnel was last on; this says a little more about the person.
  That is why it is one time, in memory, and shown only on this page.
- Devices added before keep their packets' size until they are added again, or
  until their owner sets "MTU" to 1280 in the app. The gate's own side changes
  with the upgrade, which is enough for web places and for everything over TCP.
  What such a device sends over UDP in packets larger than a narrow network
  carries is still lost there.

## Limits

- **The gate says what it sees, not what it guesses.** A tunnel that is off and a
  network that lets no UDP out look the same from here, and so do a lost answer
  and another preshared key. The page names both, the likelier first.
- When a tunnel that was on stops getting the gate's answers, the page says so
  after up to three minutes: that is how old a handshake may be.
- It cannot try its own port from outside.
- For a "Direct" place it knows that it lets the device through, not whether the
  app answers.
- WireGuard ignores a device whose clock was put back until the clock has passed
  where it was. From here that is silence. Not tried.
- A device that was removed is not on the list, and its calls look like anybody's.

## Rejected

- **A service on the internet that tries the port.** It would learn of every
  gate, and Borte calls nobody.
- **Counting what arrives at the port from strangers,** to tell an old key from a
  closed port. The internet knocks on every port, so a count proves nothing, and
  the answer is the same: add the device again.
- **Showing what a device tries to open.** It would answer more, and it would be a
  record of what people do.
- **A test in the person's own browser.** It runs only once the page opens, which
  is when nobody needs it.
- **A notice when a device cannot connect.** Tunnels are off most of the day.

## Steps

1. *Built 28 December 2026.* The answers: what the gate knows of a device goes
   in, the stop and its sentences come out (`internal/why`). `borted` remembers
   the two times.
2. *Built 28 December 2026.* The page, "Why?" on the Devices page, the watching,
   and asking an app.
3. *Built 28 December 2026.* `sudo borte check`, and waiting for the device in
   `borte admin add` and `borte device add`, with the lab.
4. *Built 28 December 2026.* The tunnel's packets, measured again on a whole gate,
   and TCP held to them.
5. *Written 28 December 2026.* The guide
   ([INSTALL.md](../INSTALL.md#when-a-device-does-not-connect)).
