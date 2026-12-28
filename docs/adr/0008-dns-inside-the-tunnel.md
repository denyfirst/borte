# 0008 — DNS inside the tunnel

Date: 2 December 2026. Status: proposed for Phase 2.

## Context

Devices need the pages' name. It has no public address record
([ADR 0005](0005-certificates.md)), so only Borte can answer it. Later,
every name under it leads to the web places ([ADR 0006](0006-web-places.md)).

While the tunnel is up, the WireGuard apps send every query to the DNS server
in the device's configuration, not only Borte's names. So Borte's resolver
also has to pass the other queries on, or devices lose the internet's names
whenever they connect.

The pages' name serves two listeners with one certificate: the pages on the
pages address, and the admin page on the admin address
([ADR 0007](0007-admin-pages-and-sign-in.md)). Only admin devices reach the
admin address. An admin device therefore reaches the admin page by name only
if, for that device, the name leads to the admin address.

`borted` has no network of its own. A way out for its queries would also be
a way for a compromised `borted` into the networks behind the gate, around
the ceiling.

## Decision

### `borted` answers

`borted` answers on the pages address, on UDP and TCP port 53. systemd binds
both sockets and lets only devices' addresses use them, as it does for the
pages.

- **The pages' name** leads to the admin address for a device in the
  admin-device set, and to the pages address for every other device.
- **Every name under the pages' name** leads to the places address, whether
  or not a place has that name.
- **The tunnel's address family only.** A question for the other family gets
  an empty answer (`NOERROR` with no record), never "no such name", so
  devices do not give up on the name. Answers live 60 seconds.
- **Names the host answers from itself have no address.** The host's
  resolver makes up records from the host itself: for its own name,
  `_gateway`, `_outbound`, short names in `/etc/hosts`, and names at or under
  `localhost` and `localdomain`. The test VM's resolver gave them out on both
  of its local addresses, `127.0.0.53` and `127.0.0.54`, and `_gateway` named
  the host's own router. So a question for an address of a one-label name, or
  of a name at or under `localhost` or `localdomain`, gets an empty answer.
  Other types still pass on, because DNSSEC needs the top-level domains'
  records.
- **A query without recursion is refused** for every name that is not
  Borte's. A resolver answers such a query from what it already holds, which
  would tell one device what the others asked for.
- **Every other name is passed on** through `borte-lookup`, rebuilt from its
  question alone. The query asks for recursion, keeps the device's CD, AD
  and DO bits, and carries an OPT record without options, offering at most
  1,232 bytes, when the device sent one. No option a device sent, such as a
  client subnet or a cookie, leaves the gate.
- **An answer from elsewhere is checked** before it goes back. It must answer
  the question asked, with the query's ID. No address in any of its sections
  may lie in the devices' block: only `borted` names the gate's own
  addresses, so a name from outside that leads into them, as in DNS
  rebinding, gets `SERVFAIL`. Over UDP, an answer longer than the device
  takes, or one the resolver truncated, becomes a truncated answer with the
  question alone, so the device asks again over TCP.
- **What is not one plain query is refused:**
  - a message that is not a query, or carries a question already answered,
    gets nothing;
  - another operation gets `NOTIMP`;
  - a class other than Internet, a zone transfer, or a meta type such as OPT
    or TSIG as the question gets `REFUSED`;
  - several questions, records where a query has none, more than one OPT
    record, a truncated query, or a damaged message get `FORMERR`;
  - an EDNS version above 0 gets `BADVERS`.
- **No query is logged,** and no name reaches a log. `borted` remembers in memory
  when a device last asked for one of Borte's own names, and never which one
  ([ADR 0017](0017-why-it-does-not-connect.md)).
- **Everything is bounded:**
  - a query is at most 4,096 bytes;
  - at most 256 queries are passed on at once, and 32 for one device;
  - at most 64 TCP connections are open, and 4 for one device;
  - a TCP connection closes after 10 seconds idle, and at the first message
    that is empty, too long or gets no answer.

### `borte-lookup` passes the rest on

`borte-lookup` is a process of its own. It runs as its own user, with no
capability, no file and no secret.

- **Who it takes queries from:** only `borted`'s user, over a Unix socket
  systemd makes. It refuses to run as root or as `borted`'s user.
- **What it takes:** one query per connection, exactly as `borted` rebuilds
  it. A compromised `borted` can therefore send through it nothing but one
  plain question.
- **Where it sends them:** to the host's resolvers, read from
  `/etc/resolv.conf` at install. On a host with systemd-resolved that is its
  local stub, `127.0.0.53`, which follows the host's network changes.
  systemd lets it reach those addresses and no other.
- **How it sends them:** to one to three resolvers in order, each query with
  a fresh random ID from a socket of its own, over UDP when the device asked
  over UDP and TCP when it asked over TCP. A truncated answer stays
  truncated, so the device asks again over TCP.
- **What it takes back:** an answer only from the resolver it asked, with
  that ID and the question it sent, and over UDP no longer than it offered.
  The query's own ID is put back before the answer returns.

### Devices

A device's configuration gains `DNS = <pages address>`.

## Consequences

- `borted` keeps no network of its own. The only process with a way out
  for DNS holds nothing worth stealing, and it reaches only the host's
  resolvers.
- systemd filters by address, not by port. A compromised `borte-lookup`
  could therefore reach any port on the resolvers' addresses: on a host with
  systemd-resolved, that means the host's own services listening on every
  address. Reaching it at all would first take a compromised `borted`, or a
  flaw in reading the resolver's answers, and `borte-lookup` reads no more of
  them than their header and question.
- As through any resolver, a device can carry data out in the names it asks
  for. Borte does not log queries, so it neither sees nor keeps them.
- Devices share the host's resolver cache. Refusing queries without
  recursion stops one device reading the cache outright, but how fast an
  answer comes can still hint that another device asked for the same name.
- Reverse names, under `in-addr.arpa` and `ip6.arpa`, are passed on. For the
  host's own addresses, the tunnel's included, the host's resolver answers
  with the host's name.
- On a host without systemd-resolved, the resolvers are those in
  `/etc/resolv.conf` at install. If they change later, devices lose names
  until the units are written again.
- An admin device's answer follows the admin-device set within a minute.
  Either way, the firewall decides who reaches the admin address.
