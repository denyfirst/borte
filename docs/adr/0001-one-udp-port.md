# 0001 — The internet sees one WireGuard UDP port and nothing else

Date: 2026-11-30. Status: accepted, the owner's decision of 29 November 2026.

## Context

Remote-access appliances have been broken the same way for seven years.
Fortinet, Ivanti, Citrix, Palo Alto, SonicWall, Cisco and Check Point all put
a feature-heavy web portal on the internet that parses an attacker's input
before anyone has logged in. The exploited bugs (CVE-2018-13379,
CVE-2019-11510, CVE-2019-19781, CVE-2023-4966, CVE-2024-3400, CVE-2025-5777
and many more) were all in that portal. Verizon's 2025 report found edge
devices and VPNs in 22% of breaches that began with an exploited
vulnerability, up from 3% a year earlier.

The self-hosted WireGuard products studied in November 2026 repeat the
pattern in a smaller form: Defguard needs a public "Edge" on TCP 443 for
enrolment and MFA; NetBird needs TCP 443 and UDP 3478; Pritunl's WireGuard
login shares its admin console's HTTPS port; Netmaker serves its dashboard on
443; wg-easy listens on every interface and suggests a reverse proxy for its
admin page.

WireGuard answers nothing to a packet without a valid MAC. A port that answers
nothing cannot be fingerprinted, and has no parser before authentication for
an attacker to reach.

## Decision

- On the public side Borte listens on exactly one WireGuard UDP port. Nothing
  else: no HTTP or HTTPS listener, no ACME HTTP-01 or TLS-ALPN-01 challenge,
  no metrics or health endpoint, no binding to `0.0.0.0` or `::`.
- Every page — admin and unlock — and the DNS resolver listen only on tunnel
  addresses, bound by systemd sockets with `FreeBind=yes` so they can exist
  before `wg0` does.
- The install self-check and the namespace lab both scan the public side and
  fail on anything but the one UDP port.
- UDP 443 may later be offered as a second WireGuard port for networks that
  pass QUIC. A TCP listener of any kind is not offered.

## Consequences

- Certificates cannot be obtained by HTTP-01 or TLS-ALPN-01
  ([ADR 0005](0005-certificates.md)).
- Enrolment and MFA cannot happen on a public page
  ([ADR 0003](0003-device-keys-and-enrolment.md),
  [ADR 0004](0004-lock-and-unlock.md)).
- Networks that pass only TCP cannot reach Borte in the first version. The
  docs say so.
- The risk does not vanish; it moves inside the tunnel. Authorisation bugs in
  the admin API (mass assignment, IDOR, secrets in answers, configuration
  injection) are still reachable by any enrolled device, so the admin page
  has its own listener reachable only from the admin-device set, and the
  authorisation test suite is a Phase 2 exit condition.
