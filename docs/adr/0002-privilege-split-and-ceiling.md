# 0002 — Two processes, and a ceiling only root can move

Date: 2026-11-30. Status: accepted, the owner's decision of 29 November 2026.

## Context

In every product studied, the admin web interface decides which networks a
device may reach. A stolen admin session, or a bug in the web process, can
therefore open the whole network. Several 2026 advisories show how short that
path is: wg-easy CVE-2026-72603 turned a newline in a client name into a root
command through `wg-quick`; NetBird's unauthenticated daemon socket gave local
root; Netmaker CVE-2026-29196 let a low-privilege user pull every private key
through the API.

Keybash already answers the same question for its own gateway: the networks
it may reach are set by root at install (`--target-networks`), and a stolen
admin account cannot widen them.

## Decision

- **`borte-netd`** owns `wg0`, routes, the `inet borte` nftables table and
  conntrack. It runs with `CAP_NET_ADMIN` only (systemd
  `AmbientCapabilities=`), not as root. It programs the kernel over netlink:
  no `wg-quick`, no shell, no configuration file built from user text.
- **`borted`** serves the pages and the API with no capability at all, as its
  own user in a systemd sandbox. It asks `borte-netd` for changes over a Unix
  seqpacket socket that only its UID may open (`SO_PEERCRED`).
- **The ceiling** is a root-owned file written at install: the networks and
  ports devices may ever reach. `borte-netd` reads it; `borted` can neither
  read nor write it. Every request outside it is refused and audited. The
  gateway's loopback, link-local and cloud metadata addresses can never be
  inside it, and masquerading applies only inside it.
- The helper's API is a few idempotent verbs (add peer, remove peer, set
  expiry, unlock, lock, statistics, rotate the server key) and reconciles
  desired state with the kernel, so a crash leaves no stale peer.
- Expiry is enforced in `borte-netd`, and again by nftables set timeouts in
  the kernel, so access ends even with both daemons stopped. It ends in both
  directions ([ADR 0010](0010-unlocking.md#the-window)).

## Consequences

- A compromised `borted` can enrol devices and grant places, but only inside
  the ceiling; it never sees the server's private key, and it cannot read the
  preshared key of any device already enrolled. It sees a new device's
  preshared key once, as it sees that device's private key, to put both in
  the QR code ([ADR 0003](0003-device-keys-and-enrolment.md)).
- Widening the ceiling is a root operation on the server, by design. The page
  explains this when an admin asks for a place outside it.
- The helper's API becomes the most important code in the product; each verb
  gets success, refusal, malformed-input and abuse tests, and fuzzing.
