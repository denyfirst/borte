# 0007 — The admin pages: `borted`, admin sign-in and sessions

Date: 2026-12-02; amended 2026-12-03 (the sealing key, recovery codes, root's
socket and `borte admin`; then the sign-in page, the limits on wrong codes,
sessions and the fresh factor; then places, with the ceiling's copy for
`borted`; then people and groups), and 2026-12-16 (pages that keep up with
the gate, which no idle session outlives; then each tunnel's light on the
Devices page), and 2026-12-17 (the light holds still, and the admins'
devices have a list of their own; then the sign-in page keeps up too, and
a page drawn before `borted` started again loads anew). Status: proposed
for Phase 2.

## Context

Phase 2 builds the admin pages inside the tunnel: People, Devices, Places,
the QR code shown once, revocation, expiry, the audit log and the
certificate. Its exit is an authorisation suite (IDOR, mass assignment, no
secret in answers) and CSP and cookie tests.

The phase table put the admin-device set in Phase 3, with unlocking. But an
admin page cannot exist before its admins can sign in, so the admin-device
set and an admin factor must come in Phase 2. Unlocking for everyone else
stays in Phase 3.

Phase 1 left two open items. Devices enrolled by root's CLI are known only
to `borte-netd`. And a grant replaces the earlier grant for the same
protocol and network, so whoever sends grants must send whole port lists.

## Decision

### `borted`

- **Its own user, no privilege.** It runs as `borted` in a systemd sandbox
  with no capability, in a user namespace of its own. systemd binds its
  listeners on tunnel addresses only, with `FreeBind=yes`, lets only
  devices' addresses connect to them, and hands them over:
  - the admin page on the admin address, TCP 443;
  - the pages (later the unlock page) on the pages address, TCP 443;
  - DNS on the pages address, UDP and TCP 53.

  Until the resolver needs a way out, `borted` has no network of its own
  (`PrivateNetwork=yes`): the listeners are its only way in. The resolver's
  design decides how forwarded queries leave.
- **Its name** is the pages' name root gives at install (`--name`), such as
  `gate.example.org`.
- **Its only way to the kernel** is `borte-netd`'s main socket.
- **One store:** a bbolt file in `borted`'s own 0700 directory, with a
  schema version. It refuses a file it does not understand, as
  `borte-netd`'s state does.
- **The audit log** is append-only and hash-chained, with each record
  holding the previous record's SHA-256. The admin page verifies the chain
  and says plainly where it breaks.
- **Logs** pass through a filter that refuses key, preshared-key, TOTP and
  token formats. Tests hold the filter.

### Who decides what

- **`borted` is the only writer of people, devices, places and grants.** It
  turns a person's groups into each device's grants and always sends the
  whole port list.
- **Root's CLI asks `borted`** once `borted` is installed, over a root-only
  Unix socket that admits UID 0 by `SO_PEERCRED`. Before that, it asks
  `borte-netd` through the relay, as in Phase 1.
  - The socket is `/run/borted/root.sock`, a seqpacket socket systemd makes
    root's alone (0600, in a directory only root may enter) and passes to
    `borted` by name. `borted` takes it only at exactly that path.
  - `borte` speaks only to a socket root made, so no other user's program
    can stand in for `borted` and be handed a sign-in key.
  - Each connection carries one JSON request and one reply. Both are decoded
    strictly, so each verb and each verb's reply has one form: an unknown
    field, a field the verb does not use, or anything after the message is
    refused. `borted` answers one connection at a time, so two of root's
    commands never change the admins at once.
- **On first start, `borted` adopts every peer `borte-netd` already holds**
  as an unnamed device of a person called "Not yet assigned". The admin page
  shows these until someone names them. This needs a read-only `Peers` verb
  on the main socket. It returns each peer's address, public key, latest
  handshake, byte counters and endpoint, and never a preshared key. The same
  verb feeds the sentences on the Devices page ("connected 2 minutes ago").
  It answers in pages of at most eight devices in address order, each page
  starting after the last address of the one before, so every reply stays
  inside the protocol's bound on a message.
- **The admin-device set** is changed by two new verbs on the main socket,
  `AddAdmin` and `RemoveAdmin`. `borte-netd` takes only enrolled devices'
  addresses, and revoking a device takes it out of the set. Leaving the set
  ends an open connection to the admin page at once, both ways: nftables
  checks every packet to the admin address against the set, and the gate
  sends from that address only to devices in it.

### Admin sign-in

- **Reaching the admin page:** only devices in the admin-device set reach
  its listener. nftables drops everyone else, so a stolen password alone is
  worth nothing.
- **Signing in:**
  - A TOTP code (RFC 6238; SHA-1, six digits, 30 seconds, which every app
    accepts).
  - A code works once; a second use in its window is refused.
  - The page names the admin by the device it is asked from: an admin signs
    in only from their own admin device, whose address and key must both
    still be in the admin-device set. A device that is no admin's is told
    so and can try nothing.
  - Wrong codes are counted on the admin's record, which names their one
    admin device, so the limit is per admin and per device at once, and a
    restart of `borted` does not reset it. The first four wrong codes in a
    row cost nothing; the fifth closes sign-in for 15 minutes, and each
    wrong code after a wait doubles it, up to a day. While it is closed no
    code is tried, not even the right one, and nothing is written. A right
    code opens it again. A stolen admin device guessing for a whole year
    gets about 375 guesses, each right with odds of 3 in a million (the
    step before and after count too): about one chance in 900, with every
    guess in the audit log.
  - Malformed input, such as five digits, is refused without being counted:
    it cannot be right. Each wrong code that is counted is in the audit log,
    and the one that closes sign-in says until when.
  - Ten recovery codes, each usable once: 12 letters from an alphabet of 32
    without look-alikes (60 random bits), shown as `XXXX-XXXX-XXXX` and
    taken in any case, with or without the dashes.
  - The store keeps only each recovery code's HMAC-SHA256, under a key
    derived from the sealing key below and bound to its admin. This replaces
    the Argon2id first written here. A slow hash protects a guessable
    secret; these codes are 60 random bits, so it adds nothing, and it would
    let anyone who reaches the sign-in page spend the gate's memory. Without
    the sealing key, a copy of the store cannot test a single guess.
  - Passkeys come in Phase 3 with unlocking, once the certificate is real.
- **TOTP secrets at rest** are sealed with a key held as a systemd encrypted
  credential, bound to the TPM2 when the host has one, like the DNS token.
  A stolen disk does not give them away. A compromised `borted` can read
  them, which the threat model already admits.
  - `borte install` makes 32 random bytes and hands them to
    `systemd-creds encrypt` on its standard input, so the key never touches
    the disk in the clear. systemd keeps the result in
    `/etc/credstore.encrypted/borted.seal`, root's alone, and decrypts it
    for `borted` at each start (`LoadCredentialEncrypted=`).
  - With a TPM2, the credential is bound to it with no PCR policy, so a
    firmware or boot update does not lock every admin out. A host without
    one gets systemd's host key, on the same disk: a copy of the whole disk
    then opens the sign-in keys. `borte install` says which the host got.
  - `borted` derives two keys from it with HKDF-SHA256: one for AES-256-GCM
    with a random nonce, and one for the recovery codes' HMAC. Each sealed
    value names its use and its admin, so one cannot stand in for another.
  - `borted` does not start without the key, or with one that is not a
    regular file of exactly 32 bytes that others cannot read.
- **The admins** are kept in `borted`'s store. A name is one line of 1 to
  64 bytes, unique whatever its case, because root and the audit log name
  admins by it. A device is one admin's at most, and Borte keeps at most
  64 admins.
- **The first admin comes from root's terminal:** `borte admin add`.
  - It runs only on a terminal, and asks for the admin's name unless
    `--name` gives it. The name is checked free before anything is shown.
  - It shows the sign-in key's QR code and its text once. The admin's app
    scans it, and root types the code the app then shows. `borte` checks
    the code, and `borted` checks it again: no key is kept that no app
    holds. That code cannot sign in afterwards.
  - It enrols the admin device, a new one whose QR code it shows once or
    one by the public key its owner sent (`--public-key`), and puts it in
    the admin-device set.
  - It shows the recovery codes once.
  - `borted` checks everything before `borte-netd` changes anything. If a
    later step fails, `borted` removes the enrolled device again. The admin
    is kept together with the audit record in one transaction, and a
    refused request gets an audit record of its own.
  - Ctrl+C before the device is enrolled changes nothing. While the
    device's QR code is shown, it removes the admin and revokes the device.
  - `borte admin list` shows the admins, and whether each one's device is
    still in the admin-device set. `borte admin remove NAME` takes their
    device out of the set if that address still holds their key, and
    leaves it enrolled; with `--revoke` the device is revoked too. It says
    which it did, or that the device was out of the set or gone already.
  - There is no web setup wizard and no default password.
  - Root runs the same command to recover when every admin is lost.
- **Sessions:**
  - The cookie is `__Host-borte`: `Secure`, `HttpOnly`,
    `SameSite=Strict`, `Path=/`.
  - The token is 256 random bits, stored only as a hash.
  - Sessions live in `borted`'s memory alone, so a restart of `borted` ends
    every one. An admin has at most four; a fifth ends their oldest.
  - A session is bound to the device it started on. A request from another
    tunnel address ends it.
  - A session ends after 15 minutes idle and 8 hours in all. It also ends at
    once when its device is revoked or leaves the admin-device set, or its
    admin is removed, and every session ends with "Everyone out".
  - Only what a person asks for counts against idle: a click, a change, a
    page they open. A page's check of its own state counts for nothing, and
    nor does a page the browser loads with no one asking, which it sends
    without `Sec-Fetch-User`. A page left open on a busy gate still signs
    out. Both still hold every other rule: from another address, the
    session ends.
- **A fresh factor** (a TOTP code within the last ten minutes) is needed for
  adding or removing an admin or an admin device, and for anything that
  widens a person's reach. The code typed to sign in counts. "Everyone out"
  asks for more: a code typed in its own dialog, every time.
  A recovery code signs in but renews nothing: a fresh factor is a code from
  the sign-in key, typed in the confirm dialog. A wrong one counts against
  the same limit as a wrong code at sign-in.

### The web

- **TLS:** TLS 1.3 only, with `X25519MLKEM768` offered first and `X25519` for
  browsers without it; no other key exchange.
- **`Host`:** exactly the pages' name. A request for an IP literal or another
  name gets `421`, and a TLS handshake for another name or none is refused
  before HTTP.
- **Content Security Policy:**
  `default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; font-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'; require-trusted-types-for 'script'; trusted-types borte`.
  HSTS for the name and every name under it, which are all web places served
  over HTTPS ([ADR 0006](0006-web-places.md)), without preload.
- **Changes are accepted only when all three checks pass:** the
  `Sec-Fetch-Site` header says `same-origin`, `Origin` exactly matches the
  pages, and a per-session CSRF token comes in a header (`Borte-CSRF`). The
  page carries the token; it is compared in constant time. Signing in has no
  session yet, so it needs the first two. Every change, signing in included,
  must also be JSON, which no form on another page can send.
- **The pages' listener never reads a session.** The sign-in page and
  everything behind it are served on the admin address alone.
- **Cookies** are the session's, `__Host-borte-theme`, which holds only
  `light` or `dark` so the server draws each page in the scheme the admin
  chose, and `__Host-borte-rail`, which holds only `folded` so the server
  draws the menu folded to its icons when the admin folded it
  (`TestTheFoldCookieTakesOnlyFolded`). None is ever sent to a web place.
- **Web places are same-site with the pages** ([ADR 0006](0006-web-places.md)),
  so `SameSite` alone is not enough there.
- **The API:**
  - It takes JSON only, decoded with unknown fields refused, so there is
    nothing to mass-assign. A request to sign in or confirm is one object of
    strings, each key exactly as written and at most once.
  - Every object is named by a random ID and checked against what the
    session may touch.
  - No answer carries a secret, except the one enrolment answer that holds a
    new device's configuration. That answer is sent once, with
    `Cache-Control: no-store`. [ADR 0010](0010-unlocking.md) adds two more,
    each sent once in the same way: the key shown for a person's code, as a
    QR code alone, and a setup code.
- **The pages are framework-free** HTML, CSS and JavaScript embedded in the
  binary. Schibsted Grotesk is served by Borte itself, and nothing loads
  from elsewhere.
- **The pages keep up with the gate.** The admin pages, the sign-in page
  and the unlock page ([ADR 0010](0010-unlocking.md)) carry their state:
  the first 16 bytes of the SHA-256 of 16 random bytes drawn each time
  `borted` starts and of the page as drawn, less what changes with the
  clock alone, which the templates mark `data-ticks`. A page drawn before
  `borted` started again so loads anew, with the passkey challenge it asks
  for before the tap ([ADR 0011](0011-passkeys.md)). While in view, a page
  asks for its state again every 15 seconds, every 2 while an order for the
  certificate runs, and at once on coming back, or as soon as a check
  already on its way is answered. The check is a `GET` of the
  page's own path with `Borte-Live: 1` from these pages by
  `Sec-Fetch-Site`, and needs what the page needs. Its answer is the state
  alone, as JSON, not stored, so it says nothing the page does not already
  show. A page whose state changed loads anew, but not while a dialog or
  question is open, a field holds what was typed, or a request is on its
  way to Borte.

### Places

- **A place** is a name people know and where it is: one protocol, one
  network (an address is a network of one) and its ports. `borted` keeps it
  under a random ID. Names follow the admins' rule and are unique whatever
  their case; two places cannot be in the same place; Borte keeps at most
  256.
- **"Where it is"** is typed as an address or network, a colon and the
  ports, with `/udp` for UDP: `10.20.1.20:445`, `10.20.2.0/24:22`,
  `[2001:db8::10]:8000-8100`, `10.20.0.53:53/udp`. The network must be
  written as it starts, so a typing slip is caught rather than widened.
  Ports come in any order and are kept sorted. The addresses the ceiling
  can never hold are refused as they are typed.
- **The ceiling on the page.** ADR 0002 has the page explain the ceiling
  when an admin asks for a place outside it, so `borted` must know it.
  systemd hands `borted` a copy at each start (`LoadCredential=`). The file
  itself stays root's, readable by `borte-netd`'s group alone. The copy
  changes nothing: `borte-netd` checks every grant against its own reading
  of the file. Nor does it tell a compromised `borted` anything it could not
  learn by asking for grants and reading the refusals. `borted` does not
  start without it, so the page never draws a ceiling it does not have.
  After changing the ceiling, root restarts `borte-netd` and `borted`. A
  network root adds for an app also goes into `borte-proxy`'s unit
  ([ADR 0012](0012-borte-proxy.md#installing-and-turning-it-on)).
- **A place outside the ceiling** is refused where it is typed, with what
  root allowed there and what is missing, and the refusal is in the audit
  log. A place the ceiling no longer covers after root narrows it stays, and
  its card says so; `borte-netd` already refuses its grants.
- **Adding or removing a place** changes no one's reach by itself; a group
  opening it does. A new place for a group asks for a fresh factor only when
  it widens some device's reach, as People and groups below says.
- **The way people reach a place** is "Direct" until web places arrive in
  Phase 4, so the page does not ask: a person is asked only when a real
  choice exists.

### People and groups

- **A person** is a name, an email address if the admin gives one, the
  groups they are in and, if the admin sets one, the minute their access
  ends. Names follow the admins' rule and are unique whatever their case.
  The email address is only to tell people apart: Borte sends no mail, so
  it takes a plain ASCII address and nothing that needs quoting. Borte keeps
  at most 1,024 people under random IDs.
- **A group** is a name, unique whatever its case, and the places it opens.
  A person may be in several groups and reaches every place any of them
  opens. Membership is kept on the person, so one record says all a person
  reaches. Borte keeps at most 128 groups.
- **When access ends** is a minute after now and at most five years ahead,
  or never. A person changed for another reason keeps an end that has
  passed, so renaming them does not ask for a new end; no other past end is
  taken. From that minute the People page says "Ended". Once grants reach
  `borte-netd`, each carries the end and the kernel enforces it, so access
  ends at that minute even while the pages are down.
- **Nothing points at what is gone.** Each ID a change names is checked when
  it is written, so a group cannot open a place or hold a person that is
  not there. Removing a place takes it out of every group that opens it, in
  the same transaction, and the audit record names those groups. Removing a
  group takes everyone out of it.
- **The API** takes one JSON object of strings and lists of strings, each key
  exactly as written and at most once, within 64 KiB. Each ID in a list is
  one Borte writes, none comes twice, and no list is longer than what Borte
  keeps.
- **The audit log** gets a record, in the same transaction as the change,
  for each change and for each refusal the store makes: a name taken, a
  list full, or something chosen that is gone. Input that names no change
  is refused without a record. Each sentence names the people, groups and
  places, ends "and N more" past what fits, and stays within the log's 400
  bytes.
- **A fresh factor is asked for device by device.** A change asks for one
  only when some device's reach widens:
  - giving a device to a person who reaches a place;
  - putting a person who holds a device into a group;
  - a new place for a group with such a person in it;
  - moving such a person's end later, or taking it away;
  - adding a device for a person who reaches a place;
  - moving a device's own end later, or taking it away, while it reaches
    a place.

  Any change to an admin device, revoking it or moving its end, asks for
  one whichever way it goes.

  The check counts places, not ports, so it never misses a widening: a
  place outside the ceiling counts too. Narrowing never asks: removing a
  person, a group or a place, or taking someone out of a group, is never
  held back by a code. The confirm dialog takes a code from the sign-in
  key only, since a recovery code renews nothing, and names the people
  whose reach widens. A change held back for a code is not kept and not
  recorded: the admin has not made it yet.

### Devices and their grants

- **Root enrols, and so do admins.** `borte device add` enrols a device in
  root's terminal as before, and the Devices page adds one for a person
  (below). `borted` reads `borte-netd`'s devices every 30 seconds and,
  after each whole read, adopts each new one, not yet assigned, and drops
  each one root revoked, with what Borte sent it. A device is known by its
  key and address together. Each one found or gone, or whose own end root
  moved, is one audit record by "Borte". Borte keeps at most 4,096
  devices; past that the rest wait, and the journal says so.
- **A device no one holds reaches nothing.** The People page lists such
  devices, says whose admin device one is and when each was last seen, and
  gives each a person and a name in one dialog. A person's devices have
  names of their own, whatever their case. A device someone holds is not
  given again: a page loaded before it was given is refused (409) and the
  refusal recorded, so a stale page cannot move a device to someone else.
  Removing a person leaves their devices with no one, reaching nothing,
  until an admin gives them to someone.
- **`borted` is the only writer of grants.** A device's grants are the
  places its person's groups open, joined by protocol and network into one
  grant each with its whole port list, until the person's access or the
  device's own end, whichever comes first. A
  place outside `borted`'s copy of the ceiling, or of the other address
  family, is left out, as `borte-netd` would refuse it. A change after which
  one device would need more than 64 port ranges on one network is refused
  (409), not kept and not recorded.
- **What `borte-netd` took is kept.** After each change it keeps, and after
  each whole read, `borted` takes back what a device no longer reaches,
  then sends what changed, device by device, and records what `borte-netd`
  holds after each. A step that fails is tried again at the next read, and
  nothing is sent twice. A grant `borte-netd` no longer holds counts as
  taken back. The People page says how many devices still wait for
  `borte-netd`, and that until then they may still reach what they reached
  before.
- **The kernel ends access on time.** Each grant carries the earlier of the
  person's end and the device's own, so `borte-netd` ends it at that minute
  even while `borted` is down.

### The Devices page

- **Every device, in two lists.** The Devices page lists each device Borte
  keeps with its state (its tunnel on and from where, off and when it was
  last seen, or never connected), whose it is, what it reaches and when it
  stops. The admins' devices, which open these pages, come first in a list
  of their own under "Admin devices", and everyone else's follow under
  "People's devices" (amended 17 December 2026: in one list they read as
  one kind). A device is an admin device when Borte keeps an admin on it or
  `borte-netd`'s admin-device set holds it. Tabs show the devices whose
  tunnel is on and those no one holds, in both lists; a list a tab leaves
  empty has no heading, and there is no Admin tab, since that list is
  always first (`TestTheDevicesPageShowsEachDevicesStateAsMarks`).
- **The tunnel's light** (amended 16 December 2026, the owner's design):
  "Connected" read as if the device had signed in to Borte, so a device
  whose WireGuard shook hands within three minutes says "Tunnel on", its
  tile lit in green and edged in green, and one that did not
  says "Tunnel off" and when it was last seen. Whether its person has
  unlocked is the lock beside it: "Tunnel on · Locked" is a tunnel that
  works with places still shut. The tab reads "Tunnel on". With every
  configuration's keepalive (ADR 0003), an idle tunnel stays on
  (`TestTheDevicesPageShowsEachDevicesStateAsMarks`). Nothing on the page
  moves (amended 17 December 2026): a ring going out from each lit tile
  beside its dot's beat was hard on the eyes on the owner's phone, and a
  list of lit tiles that moved would never rest
  (`TestBrowserATunnelThatIsOnIsLit`).
- **In person.** An admin picks a person and a name. `borted` makes the
  device's key pair in its memory, `borte-netd` makes its preshared key in
  its answer to the enrolment, and both reach the page once, inside a QR
  code of the whole configuration, as [ADR 0003](0003-device-keys-and-enrolment.md)
  decides. That answer is the only one that carries a secret; like every
  answer it is marked `no-store`, and neither key is kept, logged or
  recorded. The page draws the code, counts down two minutes and wipes it;
  "Cancel and remove" revokes the device at once. The code is drawn at
  level M, or L when the configuration is too long for M. One too long for
  L, as many long IPv6 networks can make it, is refused before `borte-netd`
  enrols anything, and the admin adds that device by its public key.
- **By public key.** For a device not at hand, its owner creates the tunnel
  in the WireGuard app and sends the public key by any channel. The page
  then shows what the owner types, one setting a line: the address, the
  resolver, the gateway's key, the endpoint and the networks. None of it is
  secret. Such a device gets no preshared key, since one could reach it
  only outside the QR code.
- **Addresses.** `borted` offers the lowest free addresses of the tunnel
  block, skipping the devices it keeps and those `borte-netd` held at its
  last read. An address revoked within the last day waits in `borte-netd`'s
  quarantine, which `borted` does not see: `borte-netd` refuses it and
  `borted` tries the next, at most 64.
- **A page's change, then the reads.** A page changes `borte-netd`'s
  devices and the store's record of them one change at a time, never while a
  read is adopted. Each read carries a mark taken as it began, and a read
  that began before a page's change ended is left for the next one. So a read
  taken before an enrolment does not drop the new device, and one taken
  before a revocation does not bring it back.
- **One transaction.** A page keeps its change in the store, checks the
  fresh factor, asks `borte-netd`, then writes the audit record, all in one
  transaction. If `borte-netd` refuses or does not answer, nothing is kept
  or recorded. If the transaction fails after `borte-netd` enrolled the
  device, `borted` asks it to remove the device again, and logs the address
  if it cannot.
- **Lost device.** A dialog says what follows, and its "Remove device"
  revokes a device in `borte-netd`'s four steps (asked first since 11
  December 2026):
  out of the tunnel, its open connections cut, out of every place, and its
  address held for a day. What Borte sent the device goes with it, and the
  sessions on it end at once. The same button removes a device no one holds,
  and the People page's assign dialog offers it for a device no one knows.
  A device `borte-netd` no longer holds, because root revoked it meanwhile,
  is let go too. An admin device asks for a fresh factor first. The device
  the session is on cannot revoke itself (409); another admin device or
  root's terminal does it.
- **A device's own end.** An admin may give a device an end of its own, a
  minute after now and within five years, or take it away. `borte-netd`
  holds it and revokes the device then, whatever its person's end and even
  while `borted` is down. What the device reaches ends at the earlier of its
  own end and its person's. An end root sets in the terminal is adopted at
  the next read, with an audit record by "Borte".
- **The settings reach `borted` as a credential.** A configuration needs the
  gateway's public name and port, the tunnel's resolver and the networks a
  device routes, as the installer wrote them in `/etc/borte/install.json`.
  The gate's page also says the tunnel's block and the day root installed
  Borte, whose time the installer keeps there in UTC, to the second.
  systemd hands `borted` a copy with `LoadCredential=settings:`, as it does
  the ceiling. The installer writes the file just before the services start,
  and takes it away again if one does not, so it still marks a finished
  installation. `borted` takes only a regular file, read through no link,
  that no other user can read, within its size, and that names the gateway
  its flags name; otherwise it does not start. It opens nothing that is not
  a regular file: opening a pipe or a device can do something by itself.

### Who can reach what

- **The page an admin lands on.** "Who can reach what" is at `/`, and the
  gate's page moves to `/gate`. People are on one side, places on the
  other, and the one door between them is the WireGuard port the settings
  name. Choosing a person, by pointing, focus or a tap, draws a line from
  them through the lock to each place they reach, and says it in a
  sentence with when it ends, in the reader's own zone.
- **What borte-netd lets through.** A person reaches a place when one of
  their groups opens it and a device they hold reaches it: before the
  device's own end and theirs, with the place inside the ceiling and of the
  device's address family. That is the grant `borte-netd` takes, not only
  what the groups name. A place outside the
  ceiling says so, and a person who reaches nothing is told why: no device,
  no group, groups that open nothing, every device ended, their access
  ended, or nothing the gate lets through. The fresh-factor check still
  counts every place a group names, so it never misses a widening.
- **At most eight people.** The page draws from the eight people who come
  first: those connected now, then those who reach something, each by
  name. The rest are a link to the People page. On a phone the people
  scroll sideways and no lines are drawn.
- **Nothing new is exposed.** The page only reads; it has no API of its own.
  Its sentences and the places' IDs are in attributes `html/template`
  escapes, and its script writes text and builds the lines as SVG elements,
  never markup, so the Content Security Policy's Trusted Types hold.

### Everyone out

- **For the day the server's key may have leaked.** The gate's page has one
  switch for it. Every device leaves at once, the admin's own too, and the
  server gets a new key, so every configuration made so far stops working
  for good. People, groups and places stay; each device needs a new QR code.
- **A code typed in its own dialog.** The request carries a code from the
  sign-in key, typed in the dialog that says what will happen. A fresh
  factor from earlier is not enough, and a recovery code is not taken. A
  wrong code counts against the same limit as a wrong code at sign-in, and
  a code works once.
- **One change, then nothing left.** In one transaction, one change at a
  time with `borte-netd`'s reads, `borted` forgets every device with what
  `borte-netd` took for it, removes every admin, and asks `borte-netd` for
  a new server key, which first revokes every device in its four steps.
  The audit record goes in the same transaction: who, from which device,
  when, and how many devices and admins Borte forgot. A read of
  `borte-netd`'s devices that began before is not adopted after, so no
  device comes back. Every session then ends.
- **Back in from root's terminal.** With no admin left, root runs
  `sudo borte admin add` on the server, under the same name if they like,
  and each admin gets a new sign-in key: no sign-in key or recovery code from
  before remains.
- **If `borte-netd` does not do it,** Borte's records stay as they were, and
  a record says the request failed. If `borte-netd` revoked the devices but
  could not replace the key, its next read takes them out of Borte's records;
  root then removes each admin with `borte admin remove` before adding them
  again.
- **The page closes.** The device that asked is out of the tunnel too, so
  the answer cannot reach it. While it waits, the page says so and asks
  every second and a half whether Borte still answers this device; twice no
  answer within two seconds, in a row, and the dialog says everyone is out
  and how to come back.

### The audit log page

- **Newest first, a hundred to a page.** `GET /audit` shows the newest
  hundred records. "Older records" goes back by record number
  (`?before=N`, digits only), so a page never shifts as records arrive.
  Each record shows:
  - its time and its day, in the reader's own zone;
  - a mark and a word for its kind;
  - its sentence, with who acted in bold;
  - its number and where it came from: an admin device's address, root's
    terminal, or Borte itself;
  - the start and end of its hash.

  A refusal is red, and a request that failed is amber.
- **The chain is checked each time the page is drawn.** `borted` walks
  every record from the first. For each one it checks the hash and the
  place after the record before, and at the end it checks the log's head.
  One check runs at a time; a page asked for while one runs takes its
  answer. The page says one of two things over the records, beside where a copy
  of the log is ([ADR 0018](0018-a-copy-of-the-audit-log.md)):
  - the chain is whole, with how many records it holds since the first;
  - or the record where it breaks, why in plain words, and that from there
    on no record can be trusted. That record is marked in the list.

  Reading the page writes nothing.
- **A copy to keep.** "Download" gives the whole log as JSON Lines, oldest
  first. Each line holds a record's number, time, who, from where, kind,
  outcome and sentence, with its own and the previous record's SHA-256 in
  hex. `borte audit --check` says whether such a copy is whole
  ([ADR 0018](0018-a-copy-of-the-audit-log.md)).
  - The copy is taken only from the audit page itself
    (`Sec-Fetch-Site: same-origin`), so a web place under the pages' name
    cannot start one.
  - The log records who took the copy before it is read, so the copy ends
    with its own record.
  - It is read a thousand records at a time, each read in a short
    transaction of its own, so a slow download never holds the store. Each
    part has thirty seconds to leave.
  - A record that cannot be read stops the copy, so the browser says the
    download failed rather than keeping a copy that ends early without
    saying so.

### Grants until Phase 3

Until the unlock page exists, every place a person's groups name is always
open. Phase 3 adds the per-group choice between "Always open" and "Needs
unlock", together with the page that unlocks.

### The certificate

Phase 2 serves the pages with a certificate in one of two ways:

- one the organisation uploads, which is the fallback in
  [ADR 0005](0005-certificates.md);
- one `borte-certd` obtains from Let's Encrypt by DNS-01, which is the
  default.

Either way, the certificate names the pages' name and nothing else: no other
name, wildcard or address, so its key can stand in for nothing else. An
uploaded certificate is held to the same rule.

Until the admin page takes uploads, root uploads one with
`borte certificate --chain FILE --key FILE`. Root's CLI holds it to
`borted`'s own rules before anything is written, so a refused certificate
changes nothing. It then hands both files to `borted` in `borted`'s own
directory and has `borted` read them again.

Tests use a test CA of their own. Testing `borte-certd` for real needs a test
domain and a DNS token from the owner.

## Consequences

- The phase table moves the admin-device set and the admin factor from
  Phase 3 to Phase 2. Phase 3 keeps unlocking for everyone, passkeys, and
  the test with the official iOS and Android apps.
- `borte-netd` gains three verbs: `Peers`, `AddAdmin` and `RemoveAdmin`.
  Each comes with the same refusal, malformed-input and fuzz tests as the
  others.
- An admin who loses both the device and the recovery codes needs root.
  That is deliberate.
- Until Phase 3, people reach their places without unlocking. Phase 2 is
  not a release, so no one depends on that.
