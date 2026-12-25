# 0012 — `borte-proxy`: serving web places

Date: 21 December 2026; amended the same day by parts (b), the look's limits,
(c), the wire and how a stop is told, (d), what the pages carry, what
gets no page, and the connection limits built with the listeners, and (e),
what a request keeps and loses on its way to the app, which connections
carry it, and how access that ends reaches it; and on 22 December by part
(f), how `borted` keeps the table and the stops, and systemd's fence, and by
part (g), a device with nothing to unlock and the reset when access ends,
and by step 7's exit suite, a space in a query, a length that is no number
and the marks in a header's name; and on 25 December by an iPhone, one
connection for several names.
Status: accepted for Phase 4, step 6.
[ADR 0006](0006-web-places.md) decided what web places are and how they
look; this record decides how the process that serves them is built, and
how it and `borted` work together. The owner asked on 7 December 2026 for
the safest choice in each case. The choices below follow that rule.

## Context

Steps 1 to 5 of Phase 4 left `borte-proxy` everything but itself:

- `borte-netd` answers its question, `May`, on a socket only its UID may
  open, and holds its output rule: it may connect only to the apps of web
  places someone may open.
- The places address takes 443 and 80 from `wg0` alone.
- `borte-certd` takes its order for the wildcard, on a socket of its own.
- `internal/keypair` makes its key and request and keeps its files.
- `appcert.Look` reads an app's certificate.
- `borted` keeps the web places, the stops and the cards.

What is missing is the process itself, and the link between it and `borted`:

- who tells the proxy which web places exist;
- who asks it to look at an app's certificate or to order the wildcard;
- how `borted` hears which certificate it holds, and that an app showed
  another one.

`borted` runs with no network at all and connects only to Unix sockets.

## Decision

### The process

- **One process, its own user, no capability.** `borte-proxy` is written
  with Go's standard library: no nginx, no configuration file. Its unit
  has the same sandbox as `borte-certd`'s, with network families for the
  apps.
- **It is held to the ceiling twice.** `borte-netd`'s output rule lets it
  connect only to the apps of web places someone may open. Apart from that
  rule, systemd lets it reach only the networks the ceiling opens for TCP,
  and only over their address families, so an nftables table someone
  removed by mistake does not let it out.
- **It starts only once `borte-netd` is ready,** so the output rule that
  holds it is in place before it can connect anywhere. Like
  `borte-certd`, it requires `borte-netd` and stops with it.
- **systemd binds its listeners:** the places address on 443 and on 80,
  free-bound like the pages' listeners, and taking only the tunnel's block.
- **Its directory is its own,** `/var/lib/borte-proxy`, kept by its unit,
  for the wildcard and its key. It reads them at start and again when
  systemd reloads it, as root's `borte certificate --places` asks.

### `borted` asks, the proxy answers

- **`borted` is the only one that asks.** The proxy serves one more socket,
  made by systemd, `/run/borte-proxy/borted.sock`, root's and of group
  `borted`. It admits `borted`'s UID alone, and `borted` admits only a
  socket that root made.
  - So no helper ever connects to `borted`. `borted` asks `borte-netd`,
    `borte-certd`, `borte-lookup` and `borte-proxy`, as before. The proxy
    asks only `borte-netd` and `borte-certd`.
  - A compromised proxy can then only answer: its answers are checked like
    any other input, and it cannot reach the store, the audit log or the
    pages.
- **One request to a connection,** with its answer, in a protocol of its
  own, `internal/proxywire`. Its shape is like `borte-netd`'s and
  `borte-certd`'s:
  - a version, the verb, and exactly the verb's fields, each in one
    canonical form;
  - anything else is refused before it is read;
  - every message is bounded.
- **The verbs:**
  - **The web places.** `borted` sends the whole table: each web place's
    number, its name in the browser, the name people see, its icon, its
    app's address, how the app's certificate is held, and whether it is
    stopped.
    - The table goes in parts, since 256 places do not fit one message:
      32 places to a part, at most eight parts, cut one way only. The
      proxy takes a new table only once its last part has come, so it
      never serves half of one.
    - `borted` sends it at every change, and again whenever the proxy
      says it has another one, as after a restart.
    - Each table has a number, a newer one's larger. The proxy takes only
      a newer one than it serves, and its answer says which one that is,
      so after its own restart `borted` numbers its tables above it.
  - **Wait.** `borted` keeps one question open. The proxy answers it when
    it has news, or after half a minute with none. The news is:
    - an app that showed another certificate, with what it showed;
    - that the proxy holds an older table than `borted` last sent.

    `borted` keeps a stop with `pages.StopPlace`, as an admin's card then
    shows it, and tries again while the store does not take it. The proxy
    has already stopped opening the place: it never waits for `borted` to
    agree. Whatever the proxy answers, `borted` waits at least a second
    before it asks again, so none can keep it busy.
    - A stop is told again until the telling has been sent, then no more.
    - The place stays stopped until `borted`'s next table, which then
      rules, since an admin may have trusted a certificate meanwhile. A
      table that comes before `borted` was told keeps the place stopped
      while it holds it to the certificate it was stopped under: `borted`
      cannot know yet.
    - So a table can at worst open a place too early, and its app's next
      connection, checked like every other, stops it again.
  - **Look.** The proxy runs `appcert.Look` at the address `borted`
    gives, under the place's name in the browser below the pages' name,
    and answers what the app showed. `borted` sends the label alone, so
    the proxy looks only under names of its own. Before it asks,
    `borted` has `borte-netd` let the proxy reach that one address for a
    few seconds (below).
  - **Holds.** The proxy answers the wildcard it serves, without its key.
    `borted` takes it only if it is a certificate for `*.<name>`; anything
    else is "borte-proxy does not say which certificate it holds", as the
    card already says.
  - **Order.** The proxy orders the wildcard from `borte-certd` under the
    yes `borted` gives, with a new key, and passes each stage on as it
    begins.
    - It keeps the certificate only after `keypair`'s checks, and answers
      it without the key.
    - A failure comes back in the classes `borted`'s renewer already
      tells apart: the CA's failure with its stage and reason, a malformed
      answer, a key that could not be made, a certificate that could not
      be kept, a certificate refused, and `borte-certd` not answering.
      Only the class travels: why a certificate was refused stays in the
      proxy's journal, so no text of the proxy's reaches the audit log.
    - The proxy never orders on its own. It runs one order at a time, and
      stops it when `borted` leaves or says anything more.

### The look goes through `borte-netd`

- **`borte-netd` gains one verb on `borted`'s socket: let the proxy reach
  this address and port for a look.** It refuses an address outside the
  ceiling or inside the tunnel's block, as for a web place's app.
- **It puts the address in a set of its own,** with a kernel timeout of
  ten seconds, which the proxy's output rule also accepts. So the address
  is open for that look alone, and closes even if no one takes it back.
  - At most four are open at once; a fifth waits until one closes. A
    second look at an open address opens it anew for ten seconds: the
    kernel keeps an element's first timeout, so the element is replaced.
  - Nothing of a look is saved. A restart makes a fresh table with none
    open.
- **`borted` asks only once it has found the address inside the ceiling,**
  and only for an admin's look. Looks run one at a time, as the Places
  page already holds them.

### Each request

- **The device is the connection's source address.** The places listener
  takes packets only from `wg0`, and WireGuard takes a peer's packets only
  from its own address.
- **TLS 1.3 only,** with the same settings as the pages. The wildcard
  answers only a name one label under the pages' name, so a connection
  with no name, the pages' own name or any other is refused in the
  handshake. So is one that resumes an earlier connection under such a
  name: Go picks no certificate then, so the name is checked apart.
- **The `Host` names the place.** Over HTTP/1.1 it must be the connection's
  TLS name, written the same way, with no port but 443. Over HTTP/2 it may
  also be any other name one label under the pages' name. Anything else, an
  IP address and the pages' own name included, gets `421`.
  - **Why another name may come** (25 December 2026). Over HTTP/2 a browser
    may send requests for several names on one connection, when one
    certificate covers them and they lead to one address, as every web place
    does. Until then such a request got `421` too, after which most browsers
    ask again on a connection of its own. An iPhone's do not: a person who
    had Keybash open and went to Gitea saw only that answer. WebKit, which
    every browser there is built on, has a
    [report](https://bugs.webkit.org/show_bug.cgi?id=219939) of the same.
  - **It opens nothing more.** The TLS name never decided who may enter. The
    device's address and the place asked for do, for each request, and the
    place is now always read from the request itself: for the question to
    `borte-netd`, the app, the headers and the page shown.
  - **Not taken:** a certificate for each name, which would put every place's
    name in the public logs, and HTTP/1.1 alone, which would make every page
    of many files slower and limit an app open in several tabs.
- **The proxy asks `borte-netd` for every request,** under the place's
  number. For a name no web place has, it asks under a number none has.
  So the answer and its time are the same for an unknown place and one
  the device may not open.
  - **Locked:** the Locked page, at every name. `borte-netd` says it only of
    a device that holds something a code opens. A device with nothing to
    unlock hears no at every name, so no one is sent to a page that has
    nothing to unlock. The unlock page tells that device the same.
  - **No:** "No place here", at every name.
  - **Yes:** the app, unless the place is stopped, which gets its page.
  - **No answer from `borte-netd`:** refused, with the "No place here"
    page. Nothing is opened without a yes.
- **Port 80 only sends the browser to HTTPS,** with `308`, at the same
  name, path and query, and only for a name one label under the pages'
  name. Any other
  `Host` gets `400`, so the redirect cannot send a browser elsewhere. It
  asks `borte-netd` nothing, so it tells nothing.
- **Headers.** The proxy removes `Forwarded`, `X-Forwarded-*` and
  `X-Real-IP` as the request comes in. It then sets `X-Forwarded-For` to
  the device's address, `X-Forwarded-Host` to the name, and
  `X-Forwarded-Proto` to `https`. The app gets the name the browser asked
  for as its `Host`, so one server can hold several places. No header
  names the person.
  - A name with an underscore or another mark for a hyphen, as in
    `X_Forwarded_For` or `X.Forwarded.For`, is removed too: many servers
    hand an app the first as they do a hyphen, and some, as lighttpd, all
    of them.
  - Everything else goes as it came: the path and the query to the
    letter, cookies and the app's own headers. HTTP/2 lets a space into a
    query, where it would end the address on the app's request line, so
    such a request gets `400`, as over HTTP/1.1. So does one over HTTP/2
    whose length is no number, which Go would pass on without its body.
  - The app's answer goes back as the app gave it, without
    `borte-proxy`'s own headers and without `Alt-Svc`, which would lead a
    browser to a port no device can reach.
  - One thing of a page's answer is Borte's to say: that no browser keeps it
    (`Cache-Control: no-store`), as [below](#the-pages-it-shows).
- **Limits:**
  - 64 KiB of headers;
  - a body of 1 GiB at most;
  - ten seconds to send the headers;
  - two minutes idle;
  - 100 streams on one HTTP/2 connection, which closes when the device
    takes no byte of it for half a minute;
  - 64 connections from one device, and 2,048 in all;
  - 512 requests of one device's at apps at once, since each holds a
    connection to an app. One more gets `429`.

  An app's traffic has no time limit of its own: a download, an upload or a
  WebSocket may take as long as access lasts.

  Go's server already refuses ambiguous framing, and the request to the
  app is written anew by the proxy, never passed on as bytes.
- **WebSocket works,** through Go's reverse proxy. It is the only protocol a
  connection may change to: any other would carry requests the proxy never
  reads, so the app never hears of it.
- **Access that ends closes its connections within one second.** Every
  request still running, a WebSocket included, is asked about again every
  three quarters of a second, once for each device and place among them.
  When the answer is not yes, the proxy ends them at once. An idle
  connection carries no request, and its next request is asked about anew.
  - It holds for the table too: requests end when `borted` stops, moves or
    removes the place, or holds its app to another certificate.
  - When the app's answer has begun, the device's connection is reset,
    whether or not the device reads. A connection closed in the ordinary way
    would go on sending what a slow device had yet to take, megabytes of
    it. Before the answer has begun, the device gets the page that says why.
  - A browser that shares the connection between places loses what still ran
    there at the others. It opens a new one for the next request.
  - A `borte-netd` that gives no answer within two seconds has not said
    yes, so the requests end then.
- **Every answer carries `Strict-Transport-Security`** for its own name,
  for a year, unless the app set its own.

### The app behind a place

- **The proxy connects only to the place's app,** at the address `borted`
  sent. `borte-netd`'s output rule holds it to the apps of places someone
  may open.
- **An `https://` app is checked on every connection.** The proxy sends
  the same name the look sent.
  - A certificate from a public authority must verify for the name the
    admin took, against the system's roots.
  - Any other certificate must be the very one the admin trusted, by
    its SHA-256.

  When the app shows another certificate, the proxy opens nothing on that
  connection, stops opening the place, and tells `borted` with what it
  showed. An app that does not answer stops nothing: the page says it is
  not answering.
  - A public certificate for the right name that has ended, or is not yet
    valid, opens nothing and stops nothing, and the journal says so: it is
    the certificate the admin took, or this server's clock is wrong. So is
    a public one when the server's roots cannot be read.
- **A device's connections to an app are its own.** Each connection of a
  device's has its own to each place's app, over HTTP/1.1, and they end with
  it. No two places share one, even when one server holds both. One
  waits a second for the same device's next request, since a page's files
  come together. So no answer meant for one device can reach another,
  whatever an app does with its connections.
- **Five seconds to connect,** ten for the app's TLS handshake, and two
  minutes for its first answer. Past these, the app is not answering. Nor is
  one whose answer has more than 256 KiB of headers.

### The pages it shows

- **The four approved pages:** Locked, "No place here", not answering and
  stopped, from `design/web-locked.html` and `design/web-pages.html`.
- **Each page is one document and fetches nothing.** At every name, any
  path of a place it does not open gets the same page, so a stylesheet or
  font it asked for would be that page again. So:
  - its style sheet is inside it, allowed by its hash in its Content
    Security Policy. It holds only the pages' own rules the four pages
    need, taken from `web/borte.css` by a test, so it cannot drift;
  - its font and tab icon are `data:` addresses in it, and its icons are
    drawn where they stand;
  - it has no script;
  - it links only to the pages' own name, and no address in it comes from
    a parameter.
- **Only a browser that opens a page gets one.** A page is about 70 KB with
  its font, and an app left open in a tab asks for its data again and
  again. So a request whose `Sec-Fetch-Dest` says it is for anything but a
  page gets the same status with one line of plain text. The header is the
  browser's own, which a page cannot set, and it changes nothing but the
  form: what is asked of `borte-netd`, and what is told, are the same.
- **Status codes:**
  - Locked: `403`;
  - "No place here": `404`;
  - not answering: `502`;
  - stopped: `503`.

  None of them is cached.
- **No browser keeps an app's page** (24 December 2026). One it kept, it
  shows again without asking the gate: at "back", and when it is started
  again with its old tabs. So an app's answer to a browser that opens a page
  goes out with `Cache-Control: no-store`, whatever the app says of it, and
  the page is not left in the browser's cache on the device.
  - What a page is made of, its scripts, styles and pictures, and the data it
    asks for, stay kept as the app says until Locked is shown, so an app is
    as quick as before.
  - "Back" to an app's page asks the app for it again. If the page answered
    a form, the browser asks first whether to send the form again, as at
    every app that says `no-store` itself.
  - An app that keeps pages with a service worker still shows those. Borte
    does not reach into an app's own store in the browser.
- **The browser forgets the app** when it is shown Locked or "No place here":
  - the page carries `Clear-Site-Data: "cache"`, so the pictures and data
    the browser may keep go too, and any page from before;
  - it sets a cookie that says nothing and is gone after a second. Chrome
    keeps the page just left whole in its memory, and does so after it
    cleared the rest. It drops a `no-store` page there once a cookie of its
    name changed.

  The app's cookies stay, so a person who unlocks is still signed in there.
  Only the page asks for this, not the one line, or an app left open in a
  tab would have the browser do it at every try.
- **What is left:** Chrome may keep the pages opened last whole for three
  minutes. "Back" pressed in that time, before the browser was shown Locked,
  brings one up as it was left. It gets nothing new.
- **A page already open stays on the screen** until it next loads something,
  and nothing on it is new after the lock. Borte leaves it there: it changes
  no app's pages, and what the person had typed is still there to be sent
  once they unlock.

### The wildcard

- **The proxy serves the wildcard it holds,** read from its directory. It
  orders a new one only when `borted` asks.
- **`borted` runs the web places' renewer** with the proxy as its holder:
  - Holds is the renewer's view of the current certificate;
  - Order is its order;
  - root's yes for it is `renew.AgreedFor`.
- **Borte orders the wildcard only while a web place exists.** An owner who
  adds none never has a wildcard in the public logs. Neither does one
  whose `CAA` record allows no wildcard.
  - The first web place wakes the renewer, and so does the pages' first
    certificate, which brings the account the wildcard's order needs. So
    does a proxy that stops answering, or answers again, so the card says
    either within a minute.
  - The card shows the wildcard the proxy last named. `borted` asks which
    one it holds after every wait, so at least every half a minute, and no
    page waits for the proxy.
  - The gate's page shows the web places' card from the first web place
    on, or once root gives a wildcard of its own.
  - The Places page and an unlocked device's page say from the same word
    that a web place is not open yet. Until the proxy first said what it
    serves, after `borted` started, they say nothing of it: a missing answer
    is not a missing certificate
    (`TestBortedSaysWhetherItHeardOfTheWildcard`).
- **`INSTALL.md`'s `issuewild ";"` record goes:** the `issue` record then
  governs wildcards too, and the narrower one the gate's page offers names
  Borte's own account for both.

### Logs

- **Per connection, in the proxy's journal:**
  - the device's address;
  - each place asked for on it, in that order, and no name that is no web
    place's;
  - when it began, and by the line's own time when it ended;
  - the bytes each way.
- **When an app does not answer,** the place and why, in the proxy's own
  words, and when it shows another certificate, both certificates' names or
  fingerprints. Never what the app sent.
- **Never** a path, a query, a header, a body, or a name that is no web
  place's, which would show what a person typed.
- The audit log keeps only what `borted` decides: stops, trust and the
  certificate's records.

### Installing and turning it on

- **Install writes the proxy's units:**
  - the service;
  - the two listeners, on 443 and 80;
  - the socket `borted` asks on.

  `borted`'s unit gains the socket's path. The proxy runs from the start,
  with no web place and no wildcard, so the first web place needs nothing
  from root.
- **The systemd fence holds the ceiling as install wrote it.** Root who
  later adds a network for an app also adds it to `IPAddressAllow=` in the
  proxy's unit, with `systemctl edit borte-proxy`, and `AF_INET6` to
  `RestrictAddressFamilies=` when it is the first over IPv6; without them,
  the app is not answering. A network root takes out needs nothing more: `borte-netd`
  reads the ceiling itself.
- **An install from before has no proxy.** `borte install` refuses a server
  that has Borte, so web places come with a new install, as `INSTALL.md`
  says. Upgrading in place comes with the packages of a later phase.
- **The Places page offers web places only while `borted` has the proxy,**
  through `AdminConfig.Look`.

### Tests

- **The wire:** each verb's one form, every malformed message refused,
  fuzzed.
- **The proxy, in Go:**
  - the `Host` against the TLS name, and several places on one connection;
  - the same answer for an unknown place and one not granted, in
    status, body and the question asked;
  - the Locked page at every name;
  - the headers removed and set;
  - each limit;
  - WebSocket;
  - a connection ended within one second of a lock;
  - an app's certificate held on every connection, and a stop reported;
  - a table taken only whole.
- **`borte-netd`:** the look's address open for ten seconds and refused
  outside the ceiling, in the kernel tests on the VM.
- **`borted`:**
  - the table sent at a change and after a restart;
  - a stop kept;
  - a look only inside the ceiling;
  - the renewer through the proxy, with each failure class;
  - a held certificate that is not the wildcard refused.
- **Deliberate breaks in both directions** for each rule above.
- **On the VM:** a real app behind a name, from a device in its own
  network namespace, locked and unlocked; then step 7's exit suite.

## Order of work

Each part is one pull request, in this order:

1. **This decision.**
2. **`borte-netd`'s look:** the verb, the set with its timeout, and the
   output rule.
3. **The wire and the proxy's control socket:** `internal/proxywire`, the
   proxy's side of the socket and `borted`'s client, not yet wired.
4. **`borte-proxy` serving:** the listeners, TLS with the wildcard, the
   table, the question per request, the four pages, `421`, the redirect,
   the log, and every limit but the body's.
5. **The way to the app:** the headers, the body's limit, WebSocket, the
   app's certificate on every connection and the stop, and closing within
   one second.
6. **`borted` and install,** in two pull requests: `borted`'s side, then
   the units, the installer and `INSTALL.md`:
   - the web places' renewer and card;
   - the look through the proxy;
   - stops kept;
   - web places turned on;
   - the proxy's units;
   - `INSTALL.md`.
7. **The VM:** a real app behind a name, end to end.

## Consequences

- **A fourth long-running process,** and the one most exposed: it parses
  every request a device sends to a web place. It holds no privilege, no
  store and no secret but the wildcard's key. Its only ways out are
  `borte-netd`'s question, `borte-certd`'s order and the apps the output
  rule allows.
- **The proxy can serve without `borted`.** It keeps the last table it took,
  and `borte-netd` still answers for access, so web places keep working
  while `borted` restarts. A proxy that restarts while `borted` is down
  holds no table, so it opens nothing until `borted` is back.
- **A stop can be lost** if the proxy restarts before `borted` heard it.
  The app will show the other certificate again on the next connection,
  so the proxy finds it again.

## Limits

- **No identity headers to apps,** as ADR 0006 says. An app knows only the
  device's tunnel address.
- **No paths in the log** until an admin asks for them.
- **What an app had answered whole goes on to a slow device.** The gate's
  system then holds its last part, about 4 MB at most as Linux comes, and no
  request runs any more. The app gave it while the device was open.
- **1 GiB a request body.** Real apps, in step 8, may show the need for a
  per-place option, which would come as its own decision.
