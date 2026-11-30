# 0006 — Web places: a name and HTTPS inside the tunnel, never on the internet

Date: 2026-11-30. Status: accepted, the owner's decision of 30 November 2026.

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
- **Per request:** the `Host` must be the connection's TLS name, otherwise the
  answer is `421 Misdirected Request`, so a browser that shares one HTTP/2
  connection across names opens a separate one per place. Client-sent
  `Forwarded`, `X-Forwarded-*` and `X-Real-IP` are removed and Borte sets its
  own. Header size, body size and idle time are bounded; ambiguous message
  framing is refused. WebSocket works. A long-lived connection closes within
  one second when its grant ends or its device is locked or revoked.
- **HTTPS backends are verified,** against the public roots or pinned to the
  certificate the admin saw and accepted when adding the place. No switch
  turns verification off.
- **Logs** keep, per connection, the device, the place, the times and the byte
  totals. Never by default: URLs, query strings, headers or bodies. Opt-in:
  paths without query strings.
- **Direct stays.** Per place the admin chooses "Borte opens it" or "Direct".
  A service with its own HTTPS, or one the gateway must not read, stays
  Direct: routed through the ceiling as before, and Borte never sees inside.
  SSH, RDP and databases are always Direct, so TCP and UDP "streams" are not
  needed.
- **Not in the first version:** identity headers to backends. A backend could
  then trust Borte's word for who is asking, which is safe only where the proxy
  is the backend's only way in. They may come later as a per-place option
  that checks exactly that.

## Consequences

- Borte reads the traffic of web places it opens. A compromised `borte-proxy`
  can read and change it, and the threat model says so; Direct is the answer
  for a place that must not be read.
- Web places are same-site with the admin pages (`wiki.gate.company.example`
  and `gate.company.example`), so a hostile internal app can make a browser
  send same-site requests to them. The pages accept a state-changing request
  only with `Sec-Fetch-Site: same-origin` and the exact `Origin`, and a place
  cannot set or replace their `__Host-` cookies.
- `borte-netd` grows: the read-only question on a socket of its own, a
  backend set and an output rule for the proxy's UID, and a third tunnel
  listener next to the pages' two, each accepting packets only from `wg0`.
  They are part of Phase 1, so Phase 1 is built with them in mind.
- The proxy itself is a phase of its own after lock and unlock (Phase 4);
  Phases 1–3 do not wait for it.
- Some apps misbehave behind a new name (absolute redirects, fixed cookie
  domains). The place form grows only the few options real apps need, found
  by testing real apps behind it.
