# 0009 — `borte-certd`: the pages' certificate from Let's Encrypt

Date: 6 December 2026; amended 20 December 2026 (the web places'
wildcard) and 21 December 2026 (root's own wildcard). Status: proposed for
Phase 2, step 8.

## Context

[ADR 0005](0005-certificates.md) chose the path: Let's Encrypt by DNS-01,
with the narrowest DNS token the provider allows, held by `borte-certd`
alone. It left open how that works: which providers come first, how the
token is given, where the pages' key is made, how renewal is timed and what
`borte-certd` may reach.

Some facts as of 6 December 2026 shape the answer:

- Let's Encrypt has still not deployed `dns-persist-01`, so a token is still
  needed for each renewal.
- Let's Encrypt recommends that clients renew when ACME Renewal Information
  (ARI) suggests, or at about two thirds of a certificate's life without it.
  Its `tlsserver` profile already issues 45-day certificates, and the default
  profile moves to 64 days in February 2027 and to 45 days in February 2028.
- Let's Encrypt sends no expiry mail since June 2025, so an account needs no
  contact address.
- deSEC can limit a token to writing one record set, chosen by zone, name
  and type, and to the addresses it may be used from. It is free and run by
  a non-profit. Most hosted providers give tokens for a whole zone or a
  whole account.
- Go's `golang.org/x/crypto/acme` speaks RFC 8555 and order profiles, but
  not ARI.

## Decision

### One provider, and a CNAME for the rest

[ADR 0022](0022-the-dns-you-have.md) adds ways for a DNS kept elsewhere.

- **deSEC is the first and, for now, the only provider.** Its token can
  write `TXT` at `_acme-challenge.<name>` and nothing else. Root may also
  limit the token to the gate's own outgoing address.
- **Every other provider uses the CNAME route.** The owner adds one record
  once: `_acme-challenge.gate.company.example` as a `CNAME` to a name in a
  zone at deSEC. That can be a free name under deSEC's `dedyn.io` or a small
  zone of the organisation's own. Let's Encrypt follows the `CNAME`, so the
  token on the gate can write only in that small zone. No token for the
  organisation's main zone ever exists on the gate.
- **Another provider comes only if its tokens are as narrow.** Examples
  would be RFC 2136 updates with a TSIG key limited to one name, for
  self-hosted DNS, or Route 53 with a policy limited to one record name. A
  provider whose tokens reach a whole zone keeps using the CNAME route, as
  [ADR 0005](0005-certificates.md) says.

### The token

- **Root types the token into `borte`'s terminal.** It is read with no
  echo, and never taken as an argument or an environment variable, since
  other users can read those from `/proc`.
- **It is kept as a systemd encrypted credential.** It is bound to the TPM2
  when the host has one, as the sealing key is. Only `borte-certd`'s unit
  loads it, by name from `/etc/credstore.encrypted`: systemd starts a unit
  whose credential by name is missing, but not one whose file path is.
- **It never leaves `borte-certd`.** It never appears in a log, the audit
  log, a page, an answer or an error. Root replaces it the same way it was
  given.
- **`borte-certd` refuses a token that can manage deSEC tokens.** Such a
  token could give itself any other power.
- **`borte-certd` refuses a token whose policies let it write more than
  the challenge record.** deSEC's web pages make only tokens without
  policies, which may write every record set, so that token is the easy
  mistake; policies are made through deSEC's API. A token may read its own
  policies, given its ID, so root gives the ID with the token, and they are
  kept together. Once the zone is found, before anything is written, the
  token's default policy must not write, and every policy that writes must
  name that zone, the record's name and `TXT`. (Added 9 December 2026,
  from deSEC's source; its docs show policies only in the API. Since December
  2026 its web pages can narrow a token too:
  [ADR 0021](0021-the-certificate-step.md).)
- **Until root gives a token, `borte-certd` runs without one.** It can then
  read the CA's subscriber agreement for root, and every order stops at the
  token's check and says that no token was given. A token kept that
  cannot be read is not used: `borte-certd` runs on and says so in its
  journal, and every order stops at the token's check, saying to give it
  again. (Changed 9 December 2026: stopping `borte-certd` left root no way
  back, since root's command reads the CA's agreement through it.)

### The pages' key stays in `borted`

- **`borted` makes the pages' key.** It is ECDSA P-256, and a new one is
  made for each certificate. `borted` sends `borte-certd` only a certificate
  request. The key never leaves `borted`, just as the wildcard's key never
  leaves `borte-proxy` ([ADR 0006](0006-web-places.md)).
- **`borte-certd` takes only a request for the pages' name from `borted`.**
  It refuses any other name, wildcard, address or key type. From
  `borte-proxy`, over a socket of the proxy's own, it takes only one for the
  wildcard ([below](#the-web-places-wildcard)).
- **`borted` keeps a certificate only after its own checks.** It applies
  the same checks as for an uploaded certificate: the pages' name and
  nothing else, its own key, a whole chain, and in date. A whole chain also
  means each certificate was signed by the one after it. Only then does it
  write the key and then the certificate to its own directory and use them.
  If `borted` stops between the two, the files do not match at its next
  start, so it has no certificate and orders one at once. The certificate
  in use stays until a new one passes. Each issue, each failure and each
  refusal is written to the audit log in plain words.
- **`borte-certd` holds the ACME account key.** It makes the key itself
  (ECDSA P-256) and keeps it in its own directory, readable by it alone. A
  key file that holds anything else stops it, and is never replaced: the
  account would be lost.

### How `borted` and `borte-certd` talk

- **systemd makes `borted`'s socket to `borte-certd`.** It is a Unix
  seqpacket socket owned by root, of group `borted`, mode 0660.
  `borte-certd` serves only `borted`'s UID on it, checked by `SO_PEERCRED`,
  as `borte-netd` does.
- **The verbs are few:**
  - when to renew a certificate in use;
  - issue for this request, which answers with each stage and then the
    chain, or a reason in plain words;
  - the state: the CA, the account, and for one of the two certificates the
    order running and how the last one ended (the next check is `borted`'s
    own);
  - the subscriber agreement the CA names now, for root to read before
    saying yes. An order carries root's yes: the CA's directory and the
    agreement it named. `borte-certd` runs the order only when that is the
    CA it orders from, and makes an account only under exactly that
    agreement.
- **The wire form is strict.** Each verb has one binary form, and anything
  else ends the connection, as with `borte-netd`. A connection carries one
  request and its answer. An order stops when `borted` leaves, says anything
  more, or cannot be told a stage.
- **The pages' name comes from root's unit.** `borted` sends only the
  request; the name it is checked against is on `borte-certd`'s command
  line.
- **`borted` decides to renew.** When it starts, and every hour after that,
  it asks when the certificate in use should be renewed. When that time
  comes, it makes a key and a request and asks for a certificate.
  `borte-certd` never pushes anything into `borted`.
- **`borted` starts at most one order an hour.** After a failure it waits as
  the next section says, and a failure from before it restarted still
  counts, so restarting it never hurries an order.
- **`borted` keeps root's yes,** the CA and its agreement, in its own
  store. Only root's socket sets it. Until it is set, no order runs. The
  CA is kept with the agreement because Let's Encrypt's staging service
  names the same agreement as Let's Encrypt: the agreement alone does not
  say which CA root chose.

### One order, step by step

1. **Find the record to write.** Follow `_acme-challenge.<name>` through at
   most eight `CNAME`s. Ask deSEC which of the token's zones holds the
   record, and refuse if none does.
2. **Order from Let's Encrypt.** Use the `tlsserver` profile when the CA
   offers it, else its default.
3. **Write the `TXT` record at deSEC.** Then wait until every authoritative
   server of that zone answers with it, for at most ten minutes, and five
   minutes more. deSEC's servers are anycast, so `borte-certd` sees only
   the nearest copy of each, while Let's Encrypt looks from several places;
   deSEC gives no sign that every copy has the record. Without the five
   minutes, the first order on a live server failed this way
   (`TestTheCAIsToldOnlyOnceTheCopiesOutOfSightHadTimeToCatchUp`).
4. **Tell Let's Encrypt to check.** Wait for the order, then finalise it
   with `borted`'s request.
5. **Delete the record.** Always, also after a failure. On its next start,
   `borte-certd` also deletes any value it wrote that a crash left behind.

Only one order runs at a time, of either certificate.

### The web places' wildcard

Added 20 December 2026, for Phase 4. [ADR 0006](0006-web-places.md) gives
web places one wildcard, `*.<name>`, whose key `borte-proxy` makes. It is
obtained beside the pages' certificate, and root does nothing more for it:
the same record and the same narrow token prove both.

- **Each key's holder orders for its own name alone.** `borte-certd` has a
  second socket, root's and of group `borte-proxy`, and serves only
  `borte-proxy`'s UID on it. An order that comes on it is for the wildcard,
  and one on `borted`'s for the pages' name. The socket says which; nothing
  in the request does. So a compromised `borte-proxy` cannot get a
  certificate for the pages' name, nor a compromised `borted` one for a web
  place.
- **`borte-proxy`'s socket takes orders alone.** When to renew, the state
  and the agreement are `borted`'s to ask, and end a connection there
  unanswered.
- **`borted` decides when, for both.** It keeps root's yes, the audit log,
  the limits and the gate's page, so it asks when each is due. When the
  wildcard is, it has `borte-proxy` order it under root's yes. `borte-proxy`
  makes the key and the request, checks what comes back as `borted` checks
  its own, and keeps both files. `borted` hears the stages and then the
  certificate, never the key. The two holders share one small package,
  `internal/keypair`, for the key, the request, the checks and the files,
  so `borte-proxy` links none of the pages or the store. Each certificate
  has a renewer of its own in `borted`, with nothing shared between them
  but `borte-certd`'s turns: the pages' renewer never waits for the web
  places'.
- **The wildcard's order gives way without a failure.** When `borte-certd`
  begins none, since another order waits or runs or the last began too
  soon, `borted` records nothing and asks again when `borte-certd` would
  take it: a minute later, or after the wait `borte-certd` names, at least
  a minute and at most fifteen. An order that began and was stopped, by
  the pages' or anything else, is a failure like any other: no order that
  began is left out of the audit log, and the waits after a failure hold.
- **Root may give the web places a wildcard of its own,** and Borte then
  orders none for them while the pages' certificate is renewed as before.
  Root's steps below say how.
- **An account first.** Until the pages' order has made the ACME account,
  the wildcard's order fails and waits as after any failure. When the
  pages' order gets a certificate, `borted` ends that wait at once.
- **The wildcard's order makes no ACME account.** An account is made only by
  the pages' order, with the yes `borted` sends itself. Before there is one,
  the wildcard's order stops and says that the account comes with the
  pages' certificate.
- **The pages' order goes first.** It stops the wildcard's order if one
  runs, waits until that has removed its record, and lets none begin while
  it waits or runs. So `borte-proxy`, which reads what devices and apps send
  it, cannot keep the pages from their certificate.
- **The wildcard's orders begin at least fifteen minutes apart,** whatever
  `borte-proxy` asks, and across a restart of `borte-certd`. One that comes
  sooner is told how long to wait. That is 96 orders a day at most, each
  changing the record twice. On 20 December 2026 deSEC took 300 changes a
  day for one domain, and Let's Encrypt 300 new orders every three hours for
  one account. What is left is the pages'.
- **Let's Encrypt counts the two apart where it matters.** It takes five
  certificates a week for one set of names, and the two are different sets;
  its limit of five failed checks an hour is for one name. How it counts a
  wildcard there its page does not say, so `borted` gives both certificates
  the waits of the next section.
- **One `CAA` record covers both.** An `issue` record holds for a wildcard
  too when the name has no `issuewild` record. The `issuewild ";"` that
  [INSTALL.md](../INSTALL.md) advised until 22 December 2026 refuses every
  wildcard, so it left that page with the first install that can order one,
  and the gate's page says to remove it where it is the reason an order
  failed.

### Renewal and failure

- **Renewal follows ARI.** `borte-certd` reads the `renewalInfo` address
  from the CA's directory and asks about the certificate in use. `borted`
  then renews at a random time inside the window ARI suggests.
- **ARI's answer is checked again later.** That is at the time its
  `Retry-After` names, but never sooner than an hour or later than a day.
- **A window that is already past means now.** This is how a CA asks for
  early renewal before a revocation.
- **Without ARI,** renewal starts at two thirds of the certificate's life.
- **After a failure, Borte waits before trying again:** one hour, doubling
  to a day. That stays well inside Let's Encrypt's limit of five failed
  checks an hour. When the wait ends, it tries again whether or not the
  certificate in use is due, so the gate's page is right when it says
  when.
- **A certificate from another CA than root's yes names is due at once.**
  The store notes, with each certificate Borte got, the CA it came from.
  When root moves from Let's Encrypt's staging service, whose certificates
  no browser trusts, each certificate is ordered again from the new CA
  without waiting for its time. A note from before the web places names no
  CA, and then the time `borte-certd` gives holds.
- **"Renew now" on the gate's page has limits.** Any signed-in admin may
  press it, and the audit log says who did, before the order starts. It
  starts one only while root's yes is kept and no order runs, at least
  fifteen minutes after the last try and a week after the last certificate
  Borte got. That keeps Let's Encrypt's limits clear: five failed checks an
  hour, and five certificates a week for one name. Root's own order is not
  held to them.
- **"Renew now" asks for no fresh code.** It changes only the certificate,
  from the CA root said yes to, for the pages' name, with a key `borted`
  makes. Its limits bound what a stolen session could make of it: one
  certificate a week and four failed checks an hour.
- **A failed renewal shows on the gate's page and in the menu at once.** The
  warning turns urgent when fourteen days are left. Notices by mail or
  Telegram come with Phase 5.

### What `borte-certd` may reach

`borte-certd` talks to the internet beyond the resolvers, as only
`borte-notice` ([ADR 0016](0016-notices.md)) and `borte-updates` ([ADR
0019](0019-a-newer-release.md)) do besides. It is fenced twice, so a compromised
`borte-certd` reaches HTTPS and DNS on the internet and nothing inside:

- **systemd:**
  - Its own user, with no capability.
  - Address families `AF_UNIX`, `AF_INET` and `AF_INET6`.
  - `IPAddressDeny` for every network that is not the public internet:
    loopback, link-local, multicast and reserved, private addresses,
    shared-address space, unique local addresses and the rest. It also
    denies the tunnel's block and the ceiling's networks. Each IPv4 network
    is denied in its NAT64 form too, since a NAT64 gateway would reach it.
  - `IPAddressAllow` only for the host's resolvers, read at install as for
    `borte-lookup`.
- **`borte-netd`'s output chain:**
  - From `borte-certd`'s UID, DNS to the host's resolvers leaves first,
    wherever they live, even on the host.
  - Then nothing goes to an address of the gateway itself, to a network
    inside, or to the tunnel's block, an IPv4 block in its NAT64 form too.
  - Then only TCP 443 and DNS on UDP or TCP 53 leave. Every packet of
    its own connections goes to one of those ports or to a resolver's,
    so it needs no rule for replies.
  - Everything else is dropped, as the chain already does for
    `borte-proxy`.
- **Both fences take one list of what is inside,** so neither can drift
  from the other. Each alone keeps `borte-certd` from the gateway and from
  every network inside; systemd's also keeps it from the ceiling's
  networks, which `borte-netd`'s chain does not know.
- **`borte-certd` runs only when asked.** Only its two sockets are enabled,
  and it starts only once `borte-netd` is ready, so the output chain is in
  place first. `borted`'s unit never pulls it in, so whether it runs stays
  root's choice.

It contacts the Let's Encrypt API, the deSEC API, the authoritative servers
of the zone it writes in, and the host's resolvers. The gate's page lists
them.

### Root's steps

[ADR 0021](0021-the-certificate-step.md) changed these on 1 January 2027: Borte looks
the zone up, in a process without root's power; the token is made and narrowed on
deSEC's own pages and checked before it is kept; and install goes on to this. What
follows says how it was before, where the two differ.

- **Install.** `borte install` takes the pages' name, as today, and ends by
  naming the next step: `borte certificate --lets-encrypt`, or a
  certificate of root's own.
- **`sudo borte certificate --lets-encrypt` gets the certificate.** It runs
  in root's terminal only:
  1. It shows what `borte-certd` will reach, and nothing inside.
  2. It reads the CA's subscriber agreement through `borted`, which asks
     `borte-certd`, and shows it with the CA's name. Root types yes.
  3. It prints both routes for the challenge record: the narrow deSEC
     token, and the `CNAME` for a zone elsewhere. It does not look the zone
     up: that would be a DNS query from root's terminal that tells nothing
     the two short texts do not.
  4. Root types the token's ID, then the deSEC token, each with the
     terminal's echo off: the ID is no secret, but a token typed at its
     prompt by mistake must not show. Each prompt shows only once the echo
     is off, so a token pasted the moment it appears does not show either. Neither travels on the command line
     or in the environment: `systemd-creds` reads them on standard input
     and encrypts them for `borte-certd`'s credential by name, which no
     other unit can then load. With a token kept before, Enter keeps it.
  5. `borted` keeps root's yes, with its record in the audit log, and
     orders at once. Root's terminal shows each stage as it begins, then
     when the certificate ends and its SHA-256 fingerprint. If
     `borte-certd` has moved to another CA since root read the agreement,
     `borted` keeps nothing and orders nothing.
- **Until root's order goes to `borted`, nothing stays changed.** The
  command points `borte-certd` at the CA root chose and turns its sockets
  on, so root can read that CA's agreement. Typing anything but yes,
  Ctrl+C, an agreement that cannot be read, or a step that fails puts all
  back as they were: the drop-in with its text as it was, or gone, and the
  sockets off again when a certificate of root's own had turned them off. A
  drop-in root wrote without its last line's end gets one, which systemd
  reads the same.
- **Root's requests go through `borted`'s root socket,** as `borte admin`
  does. `borte-certd` never admits root. Reading the
  agreement and ordering run beside root's other requests, one at a time.
- **Ctrl+C stops the order,** and `borte-certd` removes the challenge
  record it wrote. Root's yes stays, so Borte tries again on its own; the
  command says when, and how to stop that.
- **If the first certificate fails,** the gate stays installed and says why.
  `sudo borte certificate --lets-encrypt` tries again, also with a new token.
- **`--staging` gets a test certificate.** It comes from Let's Encrypt's
  staging service, so the DNS step can be tried without using up any
  production limit. Browsers do not trust what it gives, and the command
  says so. The CA's directory is a variable of `borte-certd`'s unit, and
  `--staging` writes a drop-in that sets that variable alone. The command
  without `--staging` removes the drop-in. `borte-certd` is restarted only
  when this changes anything, and the command stops if `borte-certd` still
  orders from the other of Let's Encrypt's two services. A yes holds for
  one CA: when `borte-certd` orders from another, by a drop-in written by
  hand or any other way, it refuses `borted`'s orders until root says yes
  again, so a test certificate never replaces a trusted one on its own.
- **`borte certificate --chain FILE --key FILE` stays as it is.** It first
  checks the files, then stops and disables `borte-certd`, and `borted`
  forgets root's yes. Only then does it put the certificate in place, so
  an uploaded certificate is never replaced behind root's back. `--lets-encrypt`
  turns `borte-certd` on again. The gate's page then shows its end and
  warns at thirty days, urgently at fourteen. A note under the card shows
  both commands as root types them: the pages never take a private key.
- **`sudo borte certificate --places --chain FILE --key FILE` gives the web
  places a wildcard of root's own,** for `*.<name>`, and stops Borte
  renewing only that one:
  1. It checks the files as `borte-proxy` would, for `*.<name>`. A
     certificate for the pages' name is refused, as is a wildcard given
     for the pages.
  2. `borted` notes that the web places have root's own, with its record
     in the audit log. It does so only once no order for the web places
     runs, and while none can start. One that does not end within twenty
     seconds leaves nothing noted, and root reads why.
     From then on Borte orders no wildcard, so none replaces root's.
     `borte-certd` stays on, since the pages' certificate is still renewed
     through it under the same yes.
  3. The key, then the chain, go to `borte-proxy`'s directory. Before
     `borte-proxy` has first run, the directory is made for it alone.
     `borte-proxy` keeps its own copy of the key, so root's file can be
     deleted.
  4. A running `borte-proxy` is asked to read them. One that is not
     running reads them when it starts, and the command says so.

  No step runs after one that fails, and each failure says where things
  stand. Root's next yes, from `sudo borte certificate --lets-encrypt`, is
  for both certificates again and clears the note. Root's own certificate
  for the pages, given with `--chain` alone, forgets the yes, so then
  neither is renewed. The terminal shows what `web-gate-own.html` draws.
- **CAA is offered, not required.** Once `borte-certd` has an account, the
  gate's page shows the `CAA` record that would let only this account issue
  for the pages' name, and only by DNS-01. Adding it is the owner's choice.
  It is offered only for Let's Encrypt's production service: Borte knows no
  other CA's `CAA` name, and a record naming a staging account would refuse
  the trusted certificate. The account must be an HTTPS address at the
  directory's host that a quoted record carries as it is.
  If the domain's own `CAA` refuses this account, the order fails with that
  reason, and the page shows the record that would allow it.

### Certificate on the gate's page

Each certificate has its own card: the pages' and the web places' wildcard,
which has its own key ([ADR 0006](0006-web-places.md)). With both, the
section is "Certificates", the pages' card comes first, and each is named
above its title. `borted` gives the web places' card while a web place
exists, or once root gives a wildcard of its own; until then the pages' card
stands alone, unnamed. The cards follow their approved designs: `web-gate.html`;
`web-gate-states.html` for the web places' other states; and
`web-gate-own.html` for a wildcard of root's own.

- **It says where the certificate came from.** It names the CA by the
  issuer's organisation, else its common name, and only when that is short
  plain text. A certificate is Borte's own only when it is the last one
  Borte got from `borte-certd` for it and put in place: the store keeps that
  one's SHA-256 and the CA it came from, for each certificate apart. Any
  other is "put in place by root".
- **It says what comes next.** Borte renews when the CA suggests, and the
  card gives the day of the next try; an order running, with its step; the
  last try's failure in plain words, with when Borte tries again; or that
  root has turned renewals off. What the renewer did shows only while
  root's yes is kept. `borted` keeps this in memory and learns how the last
  order ended from `borte-certd` when it starts.
- **It warns only where something needs a person.** A certificate Borte
  renews warns once a try fails, urgently at fourteen days. Root's own warns
  at thirty days, urgently at fourteen. Any certificate that has ended is
  urgent. The menu marks the gate on every page while the card warns.
- **Its facts:** the names, the first six and how many more; how Borte
  proved them, for its own; the key's kind, and for Borte's own that it was
  made on the server and never sent anywhere; and the SHA-256 fingerprint
  as browsers show it, so an admin can compare the two.
- **The web places' card says the same of its own certificate,** and what
  only it can:
  - while there is none yet, what Borte does to get the first, and that
    browsers refuse every web place until it comes;
  - that it waits for the pages' certificate while there is no ACME account
    yet, since the account comes with that order. This is no failure, so
    the card is not red, and it offers no Renew now, which could not help;
  - when the `CAA` record refuses the account, that a record
    `issuewild ";"`, which install advised, refuses every wildcard, and
    that the `issue` record stays;
  - while `borte-proxy` does not say which certificate it holds, that it
    does not, and where its log is. The card then offers no Renew now: the
    order would go through `borte-proxy`;
  - for a wildcard of root's own, that root put it in place and Borte does
    not renew it. Its note then shows how root has Borte get one again,
    and how root gives a new one of its own.

  It offers no `CAA` record of its own: the pages' one names the account
  that orders both. Its key, for Borte's own, is made by `borte-proxy` and
  never sent anywhere, not even to Borte's other parts.
- **The menu marks the gate for the card that needs a look most,** and says
  which certificate. A web places' card waiting for its first needs none:
  nothing is wrong yet.
- **"Renew now" sits beside each card** while Borte renews it, and asks for
  that certificate alone; the audit record names which. When it may not
  start yet, the card says from when, to a whole minute, and the button
  turns on by itself then. The order runs in `borted` itself, not in the
  page's request, so leaving the page does not stop it. While an order
  runs, the page asks again every two seconds, and loads anew when the
  order's step changes or it ends.
- **After a new certificate,** until the loop next asks `borte-certd`, the
  next try is said as it would be without the CA's word: two thirds into
  the certificate's life.

### Tests

- **Unit tests** cover:
  - the request rules;
  - the `CNAME` walk;
  - the deSEC client against a fake deSEC, with its error answers;
  - reading ARI, as a fuzz target;
  - the timing of tries after failures, and when the web places' order
    gives way;
  - the wire forms, fuzzed;
  - both certificates through `borte-certd`'s two real sockets on Linux,
    each holder with its own files.
- **A lab in CI runs whole orders.** It uses Pebble, Let's Encrypt's test CA,
  and its DNS test server, at pinned versions that the freshness check
  follows, with a fake deSEC writing into that DNS server. The orders cover:
  - success;
  - the web places' wildcard, through the pages' record;
  - a record that never appears;
  - the CA refusing;
  - a crash between writing and deleting the record.
- **The VM** runs Pebble beside the real units, with a lab name server and
  a fake deSEC, at TEST-NET addresses in a network namespace of their own.
  It proves the fence: `borte-certd` reaches no internal address and no
  port but 443 and 53. It also runs root's steps from end to end with that
  lab CA, through a terminal as root types.
- **The live test** uses the owner's test domain. It runs against Let's
  Encrypt's staging service, then production, as part of the first test on
  a live server.

## Consequences

- **Only the token's scope limits what a stolen token can do.** With a
  deSEC token, that is one `TXT` record set. On the CNAME route, it is a
  zone that holds nothing else.
- **A certificate for the pages' name is of little use to anyone else.**
  The name leads somewhere only inside the tunnel, and WireGuard keeps the
  tunnel closed to everyone without a key.
- **Some organisations need a second account.** Those whose DNS is not at
  deSEC open a free deSEC account for the CNAME route. One record and one
  account are the price of never keeping a zone-wide token.
- **x/crypto/acme does not say which certificate a renewal replaces.** So
  Let's Encrypt cannot tie a renewal to the certificate it replaces, though
  ARI still times it. If x/crypto/acme gains this, Borte uses it.
- **`dns-persist-01` would remove the token.** When Let's Encrypt deploys
  it, it becomes the default, as [ADR 0005](0005-certificates.md) says, and
  the token step goes away.
