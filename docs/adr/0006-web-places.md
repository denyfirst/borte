# 0006 — Web places: a name and HTTPS inside the tunnel, never on the internet

Date: 2026-11-30; amended 18 December 2026 (the details Phase 4's design
needed), 22 December 2026 (a device with nothing to unlock) and 25 December
2026 (one connection for several names). Status: accepted, the owner's
decision of 30 November 2026. How
`borte-proxy` is built is [ADR 0012](0012-borte-proxy.md).

## Context

Behind a VPN, people reach internal web apps as `http://10.0.0.5:8080`, or
over HTTPS with a self-signed certificate they learn to click through. The
owner asked whether Borte should also do what Nginx Proxy Manager does: give
each service a name, a certificate and access rules.

Nginx Proxy Manager does two things. It publishes internal services on the
internet's ports 80 and 443, which [ADR 0001](0001-one-udp-port.md) forbids:
a web listener that answers before authentication is how the commercial
appliances were broken. And it gives services names, certificates and access
rules, which is just as useful inside the tunnel. Its own record shows what to
avoid: the DNS-provider credentials an admin types reached a shell three times
(CVE-2024-39935, CVE-2024-46257, CVE-2026-40519), and its advanced field takes
raw nginx configuration, so whoever holds the admin login can make the proxy
serve the box's files or reach any address the box can.

## Decision

- **Never on the internet.** Publishing a service to the internet is not a
  Borte feature, now or later. ADR 0001 is unchanged.
- **A web place** is a place with a short name. The admin types a name
  (`wiki`) and the internal address (`http://10.0.0.5:8080`); Borte serves it
  at `https://wiki.gate.company.example`, under the pages' name from
  [ADR 0005](0005-certificates.md). Install asks nothing more: the challenge
  name `_acme-challenge.gate.company.example` that proves the pages'
  certificate also proves the wildcard, so the same DNS step or CNAME
  delegation covers both.
- **One wildcard certificate,** `*.gate.company.example`. Certificate
  Transparency then shows only a name that is already public, and the places'
  names stay private. The wildcard does not cover `gate.company.example`
  itself and the pages' certificate covers no place, so neither key can stand
  in for the other.
- **`borte-proxy`** is a fourth process with no capability, as its own user.
  It serves web places on a tunnel address of its own (443, and 80 only to
  redirect to HTTPS), bound by systemd sockets like the pages. It makes its
  own key and gives `borte-certd` only a certificate request: the key never
  leaves `borte-proxy`, and the DNS token never reaches it. It is written with
  Go's standard library: no nginx, no configuration file, no field for raw
  configuration.
- **Who is asking is known.** WireGuard accepts a peer's packets only from its
  own tunnel address, and the places listener accepts connections only from
  `wg0`, so a connection's source address names the device. For each request
  the proxy asks `borte-netd`, over a socket only its UID may open, one
  read-only question: may this address reach this place now, and until when?
  The answer comes from the same grants, unlock state and expiry that hold for
  direct places, so access still ends with `borted` stopped. Without an answer
  the proxy refuses. People and Groups replace access lists and basic auth.
- **Devices get no route to a web place's backend.** They reach only the
  places address, and the proxy reaches the backend. An nftables output rule
  on the proxy's UID lets it connect only to the backends of registered web
  places, each inside the ceiling, so a compromised proxy reaches nothing
  else, the gateway's own listeners included.
- **The same answer for unknown and not yours.** The resolver answers every
  name under the pages' name with the places address, and the proxy answers an
  unknown name and a place the device may not reach with the same page, so
  neither DNS nor HTTP tells a device which places exist.
- **Locked devices** reach the places address only to get one page, "Locked —
  unlock to continue", with a link to the unlock page. No request of theirs
  reaches a backend.
- **Per request:** the `Host` must be a name one label under the pages' name,
  otherwise the answer is `421 Misdirected Request`. The place it names is the
  one asked about and opened. A browser may share one HTTP/2 connection across
  names; `421` was to make it open a separate one per place, but an iPhone's
  show that answer to the person instead. Client-sent
  `Forwarded`, `X-Forwarded-*` and `X-Real-IP` are removed and Borte sets its
  own. Header size, body size and idle time are bounded; ambiguous message
  framing is refused. WebSocket works. A long-lived connection closes within
  one second when its grant ends or its device is locked or revoked.
- **HTTPS backends are verified,** against the public roots or pinned to the
  certificate the admin saw and accepted when adding the place. No switch
  turns verification off.
- **Logs** keep, per connection, the device, the place, the times and the byte
  totals. Never by default: URLs, query strings, headers or bodies. Paths
  without query strings may become an opt-in later (see below).
- **Direct stays.** Per place the admin chooses "Borte opens it" or "Direct".
  A service with its own HTTPS, or one the gateway must not read, stays
  Direct: routed through the ceiling as before, and Borte never sees inside.
  SSH, RDP and databases are always Direct, so TCP and UDP "streams" are not
  needed.
- **Not in the first version:** identity headers to backends. A backend could
  then trust Borte's word for who is asking, which is safe only where the proxy
  is the backend's only way in. They may come later as a per-place option
  that checks exactly that.

### The details, decided 18 December 2026

Phase 4's design needed these before any page was drawn:

- **Two names.** A web place has the name people see, like every place, and
  its name in the browser: one label of 1 to 40 lowercase letters, digits and
  hyphens, neither first nor last a hyphen, unique among the web places. The
  form offers it from the first name, and the admin may change it. It may
  not start with `xn--`, which a browser shows as another name, nor look
  like a key or a code, as no name in Borte may.
- **An icon,** one of Borte's own, for every place. Borte's guess is chosen
  already, from the port for a place reached directly and the globe for a
  web place, and the admin may pick another with one tap. The row holds ten:
  the web, documents, Git, a dashboard, a screen, a database, files, a
  terminal, a printer, and a plain one, which a place over LDAP gets.
  Never the app's own icon or an uploaded image: Borte would have to fetch
  or keep a file no admin looked at, and an image is one more thing to
  parse.
- **The app's address** is `http://` or `https://`, an IP address, and a port
  if it is not 80 or 443; the ceiling must cover that address and port. No
  host name, path, user or query: the proxy's output rule holds addresses,
  and a name would let DNS move the backend after the admin looked. Two
  web places may share one app's address, since one server may hold several
  sites and tell them apart by the name asked for.
- **An HTTPS app's certificate** is looked at when the admin types the
  address, before the place is added. A certificate from a public authority
  is checked as a browser checks it, by the name it was made for, which the
  form shows. Any other is shown with what it was made for, by whom, until
  when and its SHA-256 fingerprint, and is trusted only as that exact
  certificate, once the admin ticks "Trust this certificate". When the app
  shows another one, Borte stops opening the place, its card says so, and
  trusting the new one asks for a fresh code and is in the audit log.
  - `borte-proxy` is the one that looks, with `borte-netd` letting it reach
    the address for that look alone, and only once `borted` found it inside
    the ceiling. `borted` still connects to nothing inside.
  - A look ends inside the TLS handshake, at the app's certificate. It
    trusts no authority, so the handshake never completes, the app hears
    nothing but the name asked for, and no verification is turned off.
  - Borte looks again as the place is added and keeps it only if the app
    still shows the certificate the admin took.
  - A public certificate is known by its first name of at most 128
    characters. One with no such name is known by its fingerprint, like any
    other certificate.
  - An app's own certificate that has ended is still that certificate: the
    form says it ended, and the admin decides.
  - `borte-proxy` checks the certificate on every connection to the app, so
    it opens none under another one. When it meets one, it tells `borted`,
    which keeps the stop: the first certificate that was not the one held
    to, and when.
  - A stopped place stays stopped until an admin decides, even when the app
    shows the trusted certificate again: something may have stood between
    Borte and the app, and an admin should know. An app that does not
    answer stops nothing.
  - "Look at it" shows the certificate trusted and the one the app shows
    now. "Trust the new one" asks for a fresh code, then Borte looks once
    more and opens the place only if the app still shows the certificate
    the admin took. When the app shows the trusted one again, the admin
    opens the place the same way, with "Open it again".
- **Web places always need a code,** as `borte-netd` has held them since
  Phase 1: `May` answers yes only inside an open unlock window. A group's
  "Always open" offers only places reached directly.
- **`borte-netd` knows an app only while someone may open it.** A group
  opens a web place to the devices of its people by the place's number, the
  first 32 bits of its random ID; no grant ever names the app's address.
  - `borted` tells `borte-netd` of the app before it gives the first device
    the place, and takes the app back, with one request, once no device may
    open it. So `borte-proxy`'s output rule holds no app no one uses.
  - `borted` keeps the app in its store before it asks, so it never loses
    sight of one `borte-netd` holds, whatever answer is lost.
  - A new web place never takes the number of another, nor one of a place
    since removed whose app `borte-netd` may still hold.
- **What the proxy shows** instead of a place:
  - a locked device: "Locked" at every name under the pages' name, with the
    address it asked for and a link to the unlock page, whether or not a
    place has that name. `May`'s refusal says whether the device is locked;
    that is the same for every name, so it tells nothing of which places
    exist;
  - a device that holds nothing a code opens: "No place here" at every name,
    since it has nothing to unlock. The unlock page tells it the same
    (22 December 2026);
  - an unlocked device: "No place here" for an unknown name and for a place
    it may not reach alike, with the address it asked for;
  - a place the device may reach whose app did not answer: "not answering",
    with the place's name;
  - a place stopped because its certificate changed: "stopped", with the
    place's name.
- **The way back.** Once unlocked, the unlock page links each web place the
  person may open. The locked page links only to the unlock page, and no
  address comes back through a parameter, so neither page can be made to
  send a browser elsewhere.
  - Until the code opens the device, its page names a web place and not its
    name in the browser; the link comes with the window and goes with it.
  - A link only leads there: what `borte-netd` answers for the request still
    decides. A stopped place is linked too, so its own page says why it
    does not open.
  - While the first certificate is not there, a browser shows an error at
    every web place's name, not a page of Borte's. So until it comes the
    unlock page links none (24 December 2026): it says they are ready in a
    few minutes, or not ready yet. The Places page shows their names as text
    and says the same, with the way to the reason. One that ended is left to
    the gate's page and the menu's mark.
- **The wildcard** is obtained beside the pages' certificate, from a request
  `borte-proxy` makes, and the gate's page shows both. Root may put a
  wildcard of its own in place, as for the pages.
- **Paths in the log** wait until an admin asks for them; until then no path
  is kept, for any place.
- **Places that exist stay Direct.** How a place is reached is chosen when it
  is added; to change it, the admin removes it and adds it again, as with
  every other part of a place today.

## Consequences

- Borte reads the traffic of web places it opens. A compromised `borte-proxy`
  can read and change it, and the threat model says so; Direct is the answer
  for a place that must not be read.
- Web places are same-site with the admin pages (`wiki.gate.company.example`
  and `gate.company.example`), so a hostile internal app can make a browser
  send same-site requests to them. The pages accept a state-changing request
  only with `Sec-Fetch-Site: same-origin` and the exact `Origin`, and a place
  cannot set or replace their `__Host-` cookies.
- Web places are same-site with each other too. A hostile app's page can set
  a cookie for the parent name, which every other web place then gets, and
  send them requests with the person's cookies. An app that names its own
  cookies `__Host-` and checks where a request comes from is safe from both.
  An app that nobody trusts beside the others is better reached Direct, by
  its address.
- `borte-netd` grows: the read-only question on a socket of its own, a
  backend set and an output rule for the proxy's UID, and a third tunnel
  listener next to the pages' two, each accepting packets only from `wg0`.
  They are part of Phase 1, so Phase 1 is built with them in mind.
- The proxy itself is a phase of its own after lock and unlock (Phase 4);
  Phases 1–3 do not wait for it.
- Some apps misbehave behind a new name (absolute redirects, fixed cookie
  domains). The place form grows only the few options real apps need, found
  by testing real apps behind it.
