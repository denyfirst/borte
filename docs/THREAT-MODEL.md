# Borte threat model

Date: 2026-11-30. This is the model the design answers; nothing in it is
implemented yet. [SECURITY-INVARIANTS.md](SECURITY-INVARIANTS.md) lists what is
held by code and tests, and grows as code lands.

## What Borte protects

- The organisation's internal services, by keeping them unreachable except
  through the door.
- The server's WireGuard private key and the per-device preshared keys.
- Unlock and admin factors: TOTP secrets, passkey credentials, recovery codes.
- Sessions on the admin and unlock pages.
- The network ceiling.
- The audit log's completeness.
- The DNS provider token and the ACME account key held by `borte-certd`.
- The web places' wildcard key held by `borte-proxy`, and the traffic of the
  web places it opens.
- The Telegram bot's token and the mail password held by `borte-notice`, when
  root turned notices on.

## Who attacks, and from where

| Adversary | Reaches | Must not be able to |
|---|---|---|
| Anyone on the internet | The one UDP port | Learn that Borte runs; reach any parser before WireGuard authentication; reach any page |
| A network on the path (café Wi-Fi, ISP) | Encrypted WireGuard packets | Read or change traffic; learn which places are used beyond packet sizes and timing |
| An enrolled device, locked | The gateway's DNS, the unlock page, and the web places' locked page | Reach any place or any web place's backend; reach the admin page; reach another device |
| An enrolled device, unlocked | Its own allowed places | Reach other places, other devices, the admin page, the gateway's own addresses; reach a web place it was not granted through the `Host`, the TLS name or the address; learn which places exist; learn the host's own names or its router, or read other devices' questions from the resolver's cache, through the gateway's DNS; send a resolver anything but one plain question |
| A host on the gateway's internal network | The gateway's internal interface | Pass for a device by sending from a tunnel address; use the gateway as a router to its other networks, when the host forwarded nothing before Borte |
| A lost or stolen device | What the device could reach, until revoked | Keep any access after revocation, including connections already open |
| A stolen admin device, without its owner's authenticator | The admin page's sign-in, as that one admin | Sign in by guessing faster than the limit allows (about one chance in 900 a year); try codes for another admin; shut another admin out; keep a session after the device leaves the admin-device set or its admin is removed |
| A hostile page on an internal web service | The browser of a person inside the tunnel; as a web place, it is same-site with the admin pages | Drive an admin's browser into an admin action (CSRF, clickjacking); set or replace the pages' cookies |
| A hostile or compromised app behind a web place | The requests devices send to that place, and `borte-proxy`'s HTTP client | Read a request once it shows another certificate; answer a request of another device's or place's; keep a device's requests running after its access ends; make a connection anything but HTTP or a WebSocket; write into `borte-proxy`'s journal |
| An outside name that leads into the gate (DNS rebinding) | A browser inside the tunnel | Turn a page from elsewhere into a page of the gate's: such an answer gets `SERVFAIL`, and the pages answer only their own name |
| A stolen admin session or account | The admin page from an admin device | Widen the ceiling; read any private key, preshared key or token; act on the server key or admin devices without a fresh factor; turn notices off or send them elsewhere; end the daily look for a newer Borte without a fresh factor |
| A compromised `borted` | Its database, a copy of the ceiling, the helper socket, the pages' certificate key, and the secrets of devices enrolled while it is compromised; the notices, which it can hold back or cause | Widen the ceiling; read the server key, the DNS token, the bot's token, the mail password or the preshared key of a device already enrolled; put words of its own into a notice; keep root from hearing of a newer release; make access outlive its expiry; open a connection of its own; make root write outside `borted`'s directory when root places a certificate |
| A compromised `borte-certd` | The DNS token, unless root writes the records by hand, and the ACME account key | More than that token's scope allows; read the pages' key, which `borted` makes and never sends ([ADR 0009](adr/0009-borte-certd.md)); reach any address inside, or any port on the internet but HTTPS and DNS |
| A compromised `borte-lookup` | Devices' questions for names that are not Borte's, and the resolvers' addresses | Reach any address but the resolvers'; read anything of `borted`'s; take a query from any user but `borted`'s |
| A compromised `borte-proxy` | The plaintext of the web places it opens, and the wildcard key; it can also close any web place, as by telling `borted` that its app showed another certificate, which the audit log then says | Connect anywhere but registered backends, or an app `borted` opened for an admin's look, for ten seconds; widen a grant; read the pages' key, the DNS token or the server key; stand in for the admin pages, get a certificate for their name or hold up its renewal ([ADR 0009](adr/0009-borte-certd.md#the-web-places-wildcard)); keep `borted` busy with its answers |
| A compromised `borte-notice` | The bot's token and the mail password; what is told, which names nobody; and the notices themselves, which it can hold back or make up | Reach any address inside, or any port on the internet but HTTPS, mail's two with TLS and the resolvers' DNS; read a key, the DNS token or the database; learn who did what, or from where; answer `borted` with more than one of sixteen results |
| A compromised `borte-log` | The audit log's records it is given to send, which name people; what the log server gets from the gate: it can hold records back, say that they arrived, or send others | Reach any address but the log server root named; change a record in the copy and have the copy still end with the hash the audit log's page shows; read the database, a key or a secret; answer `borted` with more than one of eleven results and a log server's name |
| A compromised `borte-updates` | What GitHub says, and that somebody asked: it can name a release that is none, or hide one | Install or download anything: the lines that upgrade check the signature again, and `borte upgrade` refuses an older release; say more to `borted` or root than a release's name or one of seven reasons; reach any address inside, or any port on the internet but HTTPS and the resolvers' DNS; read a key, a secret or the database |
| A stolen disk or backup | Files at rest | Use the DNS token, the bot's token or the mail password, open an admin's sign-in key or test a guess at a recovery code (TPM-bound credentials); find any device private key |
| A stolen backup made by Borte ([ADR 0014](adr/0014-backup-and-restore.md)) | The closed file, its size and which keys closed it | Open it without the recovery code, which the server does not have either; change it, or make one of their own, so that a restore takes it, without the keys only root on that gate can read |
| A malicious update or dependency | The build | Ship unnoticed: builds are reproducible, signed by a key GitHub does not hold, and rebuilt by a second party |

## Outside the boundary, said plainly

- Root on the gateway can do anything Borte can.
- Root, or anyone holding the gateway's disk, can read `borte-netd`'s
  directory: the server key and the devices' preshared keys, which a restart
  needs. Encrypting the disk is the host's job.
- On a host without a TPM2, systemd encrypts `borted`'s sealing key with a
  key on the same disk, so a copy of the whole disk opens the admins'
  sign-in keys. `borte install` says which the host got.
- Borte does not protect the internal services from a person who is allowed
  to reach them, nor the services' own vulnerabilities.
- A compromised device that is allowed somewhere can act there until it is
  revoked.
- A gate that is down, or whose `borted` was taken over, may send no notice.
  Only a monitor somewhere else can tell that a gate is down.
- The official WireGuard apps are trusted as published; Borte cannot see or
  fix a bug in them.
- MFA covers an unlock window, not each connection.
- Traffic analysis (sizes, timing) is not hidden.
- Web places are not fenced from each other in a browser: one's page can set
  a cookie the others get, and send them requests with the person's cookies
  ([ADR 0006](adr/0006-web-places.md#consequences)).
- On a host that already forwarded packets before Borte (a router, or a
  container host), forwarding that does not involve the tunnel stays the host
  firewall's job: Borte changes nothing there.
- Root can clear the server's nftables rules, Borte's among them, and so does
  `nftables.service` when it starts, stops or reloads. `borte-netd` puts its own
  back at once and starts anew. Until they stand, 10 to 50 ms on the lab's
  server, a device's packets pass unfiltered. While `borte-netd` is stopped
  nobody puts them back: stop the tunnel with it (`sudo ip link set wg0 down`).
  Nor does Borte undo what root changes inside its own table, `inet borte`.
- Certificate Transparency makes the pages' host name public, and the web
  places' wildcard under it; the places' own names stay private.
- Borte reads the traffic of the web places it opens. A place the gateway must
  not read stays Direct.
- The audit log's hash chain shows a record changed, removed or cut off by
  someone who did not also rewrite the chain. Whoever can write `borted`'s
  database, a compromised `borted` included, can write a new consistent
  chain. Only a copy somewhere else shows that: one an admin downloaded, or the
  one on the organisation's own log server, once root turned that on
  ([ADR 0018](adr/0018-a-copy-of-the-audit-log.md)). `borte audit --check` says
  whether a copy is whole.
- A compromised `borted` can stop sending that copy, or send a log of its own
  making from then on. What arrived before stays as it was, and the copy then
  shows two logs, or an hour without a word.

## Lessons this model is built on

From the commercial appliances (2019–2026): pre-authentication web portals,
memory-unsafe parsers, sessions that survived patches, integrity checkers the
attacker controlled, slow or silent fixes. Hence one UDP port, Go, revocation
that ends sessions too, integrity checked from another machine, and an
advisory for every fix of medium severity or above.

From the self-hosted products (2025–2026): admin pages on the internet,
private keys stored on servers, user text written into `wg-quick` files,
mass assignment and IDOR in admin APIs, default passwords, web setup wizards,
secrets in debug logs, vendor calls by default, security features behind a
paywall. Hence ADRs 0001–0005 and the planned invariants.

From Nginx Proxy Manager (2024–2026): admin-typed DNS credentials reaching a
shell three times, and a field for raw proxy configuration. Hence web places
inside the tunnel only, written in Go with no configuration file
([ADR 0006](adr/0006-web-places.md)).
