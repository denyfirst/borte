# Borte — product plan

Agreed with the owner on 29–30 November 2026. The plan in Azerbaijani, with
the competitor research it rests on, is kept outside this repository; this is
its English record, and the repository's decisions live in [adr/](adr/).

## 1. Goal and priorities

A small organisation's internal services (web apps, the wiki, Git, file
servers, databases, SSH, RDP, Keybash) become invisible from the internet.
The only way in is one WireGuard door, from devices the organisation enrolled.
Setting it up and running it is clear to someone who is not a network expert.

In order:

1. **Security, at the highest level we can hold.** No convenience is bought
   with it.
2. **Ease of use and a distinctive, very clear design,** made together with
   the security decisions, never added afterwards.
3. **Breadth.** A feature is added only if it costs neither of the above.

And: **the newest technology and the latest stable versions**, pinned and
kept current ([STAYING-CURRENT.md](STAYING-CURRENT.md)).

Where Borte stands apart: of ten self-hosted WireGuard products studied in
November 2026 (Defguard, NetBird, Headscale with Tailscale clients, Firezone,
wg-easy, wg-portal, Pritunl, Netmaker, PiVPN, Algo), none gives all three of:
only a UDP port on the internet, the admin page only inside the tunnel, and
reachable networks fixed by root. Borte gives all three, and every claim is
held by a test.

## 2. Boundaries

- **Self-hosted only.** No denyfirst cloud, relay, account or licence server.
- **denyfirst's six promises apply unchanged.** Borte's page says what it
  keeps, and it may only keep less.
- **The organisation's data stays with the organisation.** Its logs,
  statistics and diagnostics are on its own server, and it may forward them
  to a second host of its own. denyfirst collects nothing.
- **One UDP port faces the internet** ([ADR 0001](adr/0001-one-udp-port.md)).
- **Admin and unlock pages only inside the tunnel;** the admin page only from
  the admin-device set.
- **Web places only inside the tunnel** ([ADR 0006](adr/0006-web-places.md)):
  Borte gives internal web services a name and HTTPS for people in the
  tunnel. Publishing a service to the internet is not a Borte feature.
- **Root sets the network ceiling** ([ADR 0002](adr/0002-privilege-split-and-ceiling.md)).
  A stolen admin account or a compromised web process cannot widen it.
- **The official WireGuard apps,** no client of ours in the first version
  ([ADR 0004](adr/0004-lock-and-unlock.md)).
- **After install, everything happens on the web pages,** except root's own
  work: install, the ceiling, the first admin device, disaster recovery.
- **The interface is in English,** like every denyfirst product.
- **Not in the first version:** mesh or peer-to-peer, site-to-site tunnels, a
  client of ours, a TCP fallback, an identity-provider role, clustering, a
  Windows server.

## 3. What people see

The product speaks in four words: **People**, **Devices**, **Places** (the
internal services) and **Until**. Every screen answers: who can reach what,
from which device, until when? Admins work with named places ("Accounting
app", "File server", "Servers"), not raw address ranges.

### 3.1 Install (root, target ten minutes)

1. One signed archive; nothing is unpacked before its signature checks.
2. At most three questions ([ADR 0020](adr/0020-the-first-ten-minutes.md)):
   where devices find the server, the pages' name, and what devices may ever
   reach. Borte offers the networks the server is on; root confirms them, and
   they become the **ceiling**, which only root changes later, with
   `sudo borte ceiling`. The UDP port is 51820, or the next free one.
3. Tunnel addresses come from a random narrow block inside `10.0.0.0/8` or
   `100.64.0.0/10`, to make clashes with home networks unlikely.
4. A self-check: every part runs, the nftables rules are in place, the clock is
   set by a time server, and the server's own firewall lets the gate work. What
   only root can do is said in plain words: open the UDP port at the hosting
   provider.
5. The first admin: a QR code for their device is printed in the terminal. There
   is no web setup wizard and no default password. The phone switches to mobile
   data and connects; a handshake means it works. No denyfirst server takes part.
6. The pages' certificate, once the tunnel works. Borte finds where the name's
   challenge record lives. At deSEC it takes a token that can write that one
   record. At any other provider it asks for one `CNAME` into a small zone at
   deSEC, or for the record itself, written by hand
   ([ADR 0022](adr/0022-the-dns-you-have.md)). It then obtains the certificate
   ([ADR 0005](adr/0005-certificates.md), [ADR 0009](adr/0009-borte-certd.md)).
   The same DNS step later proves the web places' wildcard under that name.

### 3.2 Admin, day to day

- **Add person** → name and groups (which places they may reach).
- **Add place** → a name and the internal address. Borte checks that the
  address is inside the ceiling, says in plain words what answers there ("a
  web app over plain HTTP"), and proposes how people reach it: **Borte opens
  it** at `https://wiki.gate.company.example` with a real certificate, or
  **Direct** for a service with its own HTTPS, SSH, RDP or a database
  ([ADR 0006](adr/0006-web-places.md)).
- **Add device**, two ways ([ADR 0003](adr/0003-device-keys-and-enrolment.md)):
  in the same room, a QR code shown once for two minutes; remote, the person
  makes the key in the app and sends only the public key.
- **Lost device** → two clicks: a dialog says what follows, then four steps
  shown as a checklist: the peer is removed, its open connections are
  deleted, it leaves every allow set, and its tunnel address goes into
  quarantine. Its admin sessions end too.
- **Temporary access** → "Contractor, until Friday 18:00". Access ends even if
  the web process is not running.
- **Everyone out** → every session ends, the server key is replaced, devices
  enrol again.
- **Why can't … connect?** → plain answers from WireGuard's own counters: no
  handshake ever (port or forwarding), handshake but no traffic (permission
  or route). Large transfers that stall while small ones pass are prevented
  instead, by smaller packets ([ADR 0017](adr/0017-why-it-does-not-connect.md)).

### 3.3 A person, day to day

1. Switch WireGuard on.
2. The first time a locked place is needed that day, open the company's
   unlock page (visible only inside the tunnel) and confirm with a TOTP code
   or a passkey.
3. The page says: "You can reach Accounting and Wiki until 18:30," each a
   link. Web places open by name with the browser's lock. Nothing else is
   asked that day.
4. Per group, the admin chooses which places are always open (a printer) and
   which need unlocking (servers, accounting). A locked device that opens a
   web place sees "Locked — unlock to continue", with a link to the unlock
   page.

### 3.4 Admin notices (opt-in)

New device, failed unlocks, a request outside the ceiling, a changed ceiling, a
certificate renewal problem. Channels are the organisation's own: its mail server, or
Telegram as in Rootwell. All off by default
([ADR 0016](adr/0016-notices.md)).

## 4. Architecture

| Part | Role | Privilege |
|---|---|---|
| Kernel WireGuard (`wg0`) | The encrypted tunnel; silent to packets without a key | Kernel |
| `borte-netd` | `wg0`, routes, nftables, conntrack; enforces the ceiling and expiry | Only `CAP_NET_ADMIN`, not root |
| `borted` | Admin and unlock pages, API, DNS resolver, audit log | None; own user, systemd sandbox |
| `borte-lookup` | Passes devices' DNS questions that are not Borte's to the host's resolvers ([ADR 0008](adr/0008-dns-inside-the-tunnel.md)) | None; own user, no file or secret; reaches only the resolvers' addresses |
| `borte-proxy` | Web places: names, HTTPS, access checked per request, the locked page | None; own user; may connect only to registered backends |
| `borte-certd` | Obtains and renews the pages' certificate and the web places' wildcard from certificate requests; the only holder of the DNS token ([ADR 0009](adr/0009-borte-certd.md)) | None; own user; reaches only HTTPS and DNS on the internet, nothing inside |
| `borte-notice` | Tells admins what happened by Telegram or mail, once root turned that on, in sentences of its own; the only holder of the bot's token and the mail password ([ADR 0016](adr/0016-notices.md)) | None; own user; reaches only DNS and TCP 443, 465 and 587 on the internet, nothing inside |
| `borte-log` | Sends the audit log's copy to the organisation's log server, once root named one ([ADR 0018](adr/0018-a-copy-of-the-audit-log.md)) | None; a user systemd makes for it, no file or secret; reaches only that server's address |
| `borte-updates` | Asks GitHub which release is the newest when somebody on the gate asks, and checks that denyfirst signed it ([ADR 0019](adr/0019-a-newer-release.md)) | None; own user, no file or secret; reaches only DNS and TCP 443 on the internet, nothing inside; ends when nobody asks |
| systemd sockets | Bind 443 and 53 on tunnel addresses only and hand them to `borted`; 443 and 80 on the places address to `borte-proxy`; create `borte-netd`'s two Unix sockets, `borte-lookup`'s one, `borte-certd`'s two, `borte-notice`'s two, `borte-log`'s one and `borte-updates`' one as root and hand them over by name | None of them binds a port or creates a socket file itself |
| Ceiling file | The outer limit of what devices may ever reach | Root-owned; the web process can neither read nor write it |
| bbolt database | Public keys, people, places, rules, audit | `borted` only; no private key inside |

`borte-netd` offers a few idempotent verbs over a Unix seqpacket socket that
only `borted`'s UID may open (`SO_PEERCRED`): add peer, remove peer, set
expiry, unlock, lock, statistics, rotate the server key. Every request is
checked against the ceiling; a refusal is written to the audit log. It
reconciles desired and actual state, so a crash leaves no stale peer.

Borte keeps its own nftables table (`inet borte`) and leaves the host's
firewall alone. Forwarding drops device-to-device traffic first, lets locked
devices reach only the gateway's DNS, the unlock page and the web places'
locked page, then allows
`saddr . daddr . dport` from the allow sets, and refuses the rest: TCP with a
reset, so an app knows at once, and anything else in silence. A place's
replies to a device are held to the same sets, so access that ends does so in
both directions. The admin
page has its own listener, because nftables cannot see URL paths. The
gateway's own loopback, link-local and cloud metadata addresses can never be
inside the ceiling. Set elements carry kernel timeouts, so access ends even if
the daemon dies. Every tunnel listener accepts packets only from `wg0`, so a
tunnel source address arriving on another interface is dropped.

Web places ([ADR 0006](adr/0006-web-places.md)) have a tunnel address of their
own. `borte-proxy` answers there, asks `borte-netd` for each request whether
the device may reach the place now, and connects to backends through an
nftables output rule that allows its UID only the registered backends.

Borte runs a resolver on its tunnel address ([ADR 0008](adr/0008-dns-inside-the-tunnel.md)).
It answers the pages' name, and every name under it with the places address.
It passes the rest on through `borte-lookup`, the one process with a way out
for DNS, and refuses answers from elsewhere that lead into the gate. On iOS
every DNS query goes to it while the tunnel is up, so **DNS queries are not
logged**.

## 5. Security model

The full model is in [THREAT-MODEL.md](THREAT-MODEL.md) and the rules with
their tests in [SECURITY-INVARIANTS.md](SECURITY-INVARIANTS.md). In short:

- **Keys.** The server key is made by `borte-netd`, stored in its own
  directory readable by `borte-netd` alone (mode 0700, the file 0600), loaded
  into the kernel and never shown to `borted`. Only devices' public keys are
  stored. A per-device preshared key adds a post-quantum hedge against
  record-now-decrypt-later, and the docs claim no more than that. `borte-netd`
  makes it and keeps it; `borted` sees it once, to put it in that device's QR
  code, and can never read it back.
- **Unlock.** A device can always connect, but until unlocked it reaches only
  the gateway's DNS, the unlock page and the web places' locked page. TOTP is
  the default; passkeys when the
  organisation has its own domain and certificate. An unlock is bound to the
  device's public key and tunnel address.
- **Admin.** Admin device plus passkey or TOTP, recovery codes, and a factor
  proved within ten minutes for anything that changes the server key or the admin
  devices. The ceiling is changed by root in the terminal alone.
- **Web.** TLS 1.3 only with the hybrid post-quantum key exchange
  (`X25519MLKEM768`); `__Host-` cookies with `SameSite=Strict`; CSRF tokens and
  Fetch Metadata; exact `Host` and `Origin`; a strict CSP without inline
  script; Trusted Types. Pages inside the tunnel are treated as if they were
  on the internet: a hostile internal page can still drive an admin's browser.
  Web places are same-site with the pages, so the pages accept a change only
  from their own origin.
- **Web places.** One wildcard certificate under the pages' name, its key
  only in `borte-proxy`. The `Host` must match the TLS name (`421`
  otherwise); client forwarding headers are removed; HTTPS backends are
  verified or pinned, never unchecked; an unknown place and one the device may
  not reach get the same answer.
- **Logs.** Always, append-only and hash-chained: admin actions, enrolment,
  unlock results, revocation, expiry, updates, refused ceiling requests. By
  default: session start and end, byte totals, the endpoint's public address.
  Opt-in: per-place flow metadata. Never by default: DNS queries, packet
  captures, keys, tokens, QR contents, and for web places URLs, query
  strings, headers and bodies. Optional forwarding to the organisation's
  second host over TLS syslog.

## 6. Design

The first impression of a security product should be calm and clear:
explain, never frighten.

- **The main screen is "Who can reach what":** people and devices on one side,
  places on the other, the door in between; hovering a person lights up what
  they reach and until when.
- **Every state is a sentence:** "Ali's phone — connected 2 minutes ago from a
  mobile network. Can reach Accounting until 18:30." Technical detail is one
  click away, not hidden.
- **Dangerous actions are slow, safe ones fast:** "Lost device" is one click
  and one "Remove device" in a dialog that says what follows;
  "Widen access" first shows exactly what will change and asks for a factor.
- **The unlock page is designed for a phone first:** one field, large code
  boxes, paste and autofill, a clear error.
- **The unlock page is the start page:** it lists what the person can reach,
  as links, so nobody has to remember a name or an address.
- **The page makes up for the app's silence:** the official app always says
  "active", so the pages say "Locked — unlock to continue" or "Removed by your
  admin", and a web place that does not exist or is not yours says "No such
  place, or not yours".
- **Accessible:** WCAG 2.2 AA, visible focus, light and dark, reduced motion,
  complete at 360 px.
- **Family design:** Schibsted Grotesk served by Borte itself, nothing loaded
  from elsewhere, the family's wordmark and icon recipe, and Borte's own blue
  ([brand.md](brand.md)).

## 7. Install, update, recovery

- An archive for each processor, checked and unpacked with the lines in
  [INSTALL.md](INSTALL.md).
- The archive is the only form of the first version. A `.deb` would be a second
  way in with its own checks, and one that updates itself would need a package
  server of denyfirst's. A container image stays an open question: it needs
  `NET_ADMIN` and host networking and adds no security.
- The update check follows denyfirst's promise: off by default; "Check now",
  or a switch the admin turns on, asks GitHub's release list without any
  identifier. The docs say that this shows GitHub an address and a time.
- Any supported version upgrades straight to the newest, with an automatic
  backup first, and one command takes Borte off a server again
  ([ADR 0015](adr/0015-upgrade-and-remove.md)).
- One encrypted backup file, made by root alone and opened with a recovery code
  the server does not have ([ADR 0014](adr/0014-backup-and-restore.md)).
  Devices' private keys are not on the server to begin with.
- Integrity is checked from another machine: installed binaries are hashed
  there and compared with the reproduced release. A compromised box's own
  check proves nothing.

## 8. Technology

Go at its newest stable release (`go 1.27.5` today); kernel WireGuard driven
over netlink; nftables with concatenated sets and kernel timeouts; bbolt;
Go's TLS 1.3 with `X25519MLKEM768`; `os.Root` for file access; `log/slog`
with a secret filter held by tests; the family's own QR and TOTP code;
WebAuthn Level 3 for passkeys; framework-free HTML, CSS and JS embedded in the
binary. Dependencies are listed in `docs/third-party/` as they arrive.

Releases follow the method all Denyfirst products share
([RELEASING.md](RELEASING.md), [ADR 0013](adr/0013-releases.md)):
a signed tag; a public workflow that builds in a log anyone can read and
cannot sign; the maintainer rebuilds the same bytes on their own machine and
signs `SHA256SUMS` with the denyfirst release key; `reproduce.yml` rebuilds
them once more after publishing. One key signs for every product, so each
signs in a namespace of its own: Borte's is `borte-release@denyfirst.dev`, and
a list signed for another product is refused
(`TestTheReleaseKeySignsForBorteAlone`,
`TestEveryReleaseCommandNamesBortesNamespace`,
`TestAListSignedForAnotherProductIsRefused`).
Still to come, from the competitor study: an SBOM and provenance
attestation. CI gates: `gofmt`, `go vet`, `staticcheck`, `gosec`,
`govulncheck`, `actionlint`, race tests, fuzzing of every parser, and a
network-namespace lab.

## 9. Phases

| Phase | Work | Exit |
|---|---|---|
| 0 | Name, colour, icon; ADRs; repository, signed commits, CI gates, version check | CI green; threat model written |
| 1 | `borte-netd`, kernel WireGuard, the nftables ceiling, the root CLI (install, QR in the terminal, revoke) — no web yet; built with ADR 0006's netd parts (the proxy's output rule and question, `wg0`-only tunnel listeners) | In the namespace lab: only UDP on the public side; no device-to-device; the ceiling holds; revocation within one second; a spoofed tunnel address from another interface is dropped |
| 2 | The admin pages inside the tunnel: People, Devices, Places, QR once, revoke, expiry, audit, certificate; the admin-device set and admin sign-in ([ADR 0007](adr/0007-admin-pages-and-sign-in.md)) | The authorisation suite (IDOR, mass assignment, no secret in answers) passes; CSP and cookie tests; only admin devices reach the admin page |
| 3 | Locked state and unlock for everyone: TOTP, then passkeys, for admins too | Unlock works with the official iOS and Android apps; expiry holds with `borted` stopped |
| 4 | Web places ([ADR 0006](adr/0006-web-places.md)): `borte-proxy`, the wildcard certificate, "Borte opens it" or "Direct", access per request through `borte-netd`, WebSocket, the locked and "No such place" pages | No backend reached without a grant, whatever the `Host`, TLS name or address; unknown and not granted look the same; a desync and fuzz corpus passes; Keybash, a wiki and Git work behind a name |
| 5 | Diagnostics, notices, backup and restore, the opt-in update check, syslog forwarding | Restore on an empty server; no outbound connection by default |
| 6 | Testing as real users: test VMs, default Windows, iOS, Android, macOS; Keybash behind the door; design polish | First phone connected within ten minutes of starting the install |
| 7 | First release | Only with the owner's go-ahead |

## 10. Decided, open, and honest limits

Decided by the owner: the name Borte, Borte blue, the family icon recipe,
AGPL-3.0, the certificate path in [ADR 0005](adr/0005-certificates.md), and
web places inside the tunnel in [ADR 0006](adr/0006-web-places.md).

On 8 December 2026 the owner decided that Borte stays free. There is no paid
edition and no closed module: everything Borte does is published under
AGPL-3.0, so anyone can read and check all of it.

On 13 December 2026 the owner decided the unlock window and what needs a code:
the admin chooses the window per group from 1, 4, 10 and 24 hours, with 10 by
default; a place needs unlocking unless the admin keeps it always open for a
group, and a new place needs unlocking; there is no window that never ends;
unlocking again starts a new window; and when the window ends, the device's
connections to those places end with it. [STATUS](STATUS.md) carries the
steps.

To find out in prototypes:

- whether the official iOS and Android apps accept a QR code without a
  `PrivateKey`, which would let remote enrolment use a QR code too;
- how the locked state meets iOS and Android captive-portal detection;
- Android's DNS behaviour, and IPv6 leaks when the tunnel is IPv4 only;
- nftables and conntrack through a Go library or a fixed-argument binary;
- passkeys through a library or a narrow verifier of our own (decided in
  [ADR 0011](adr/0011-passkeys.md): the Go standard library alone);
- which common apps misbehave behind a new name, and the few place options
  they need.

Said plainly in the docs and on the pages:

- MFA applies per unlock window, not per connection. Per-connection MFA needs
  a client of our own.
- Networks that pass only TCP (some hotels and guest Wi-Fi) are not supported
  in the first version; a TCP listener on the internet would break the first
  promise. UDP 443 may be offered as an extra port.
- The official app shows "active" after a revocation or a lock; only Borte's
  pages can say otherwise.
- Borte reads the traffic of the web places it opens; a place the gateway
  must not read stays Direct.
- An attacker with root on the gateway can do anything; that is the edge of
  the trust boundary.

## 11. Release criteria

- From outside: one UDP port; nothing on TCP; no answer to keyless UDP.
- A default install opens no outbound connection.
- After revocation, traffic stops within one second, and the device's admin
  sessions end.
- Expiry holds with `borted` stopped.
- The web process cannot add a place outside the ceiling; the attempt is in
  the audit log.
- No device reaches a web place's backend without a grant; an unknown place
  and one not granted look the same.
- No log holds a key, preshared key, TOTP secret or token.
- A release builds to the same bytes in two separate environments.
- A non-expert reaches the first connected phone within ten minutes.
- Every page passes WCAG 2.2 AA checks and works on a 360 px phone.
