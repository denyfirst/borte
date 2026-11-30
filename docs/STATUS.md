# Where Borte stands

## 30 November 2026 — Phase 1 begins

Done in Phase 1:

- The ceiling file (`internal/ceiling`): its strict format, the addresses it
  can never hold, the coverage check `borte-netd` will run on every request,
  and the ownership and mode checks on the file and the directories above it.
  The rows it holds are in [SECURITY-INVARIANTS.md](SECURITY-INVARIANTS.md).
- CI fuzzes every parser for 30 seconds on each run.
- The message format of `borte-netd`'s two sockets (`internal/netwire`):
  one bounded binary form per verb, replies that carry a secret only where
  the verb needs one, and a proxy question that cannot tell an unknown place
  from a refused one. Writing it found a wording error, now corrected: a
  device's preshared key does reach `borted` once, inside its QR code
  ([ADR 0003](adr/0003-device-keys-and-enrolment.md)).
- The socket server (`internal/netd`, `internal/activation`): systemd
  creates both sockets as root and hands them over by name; each admits only
  its one peer UID by `SO_PEERCRED`; a verb on the wrong socket, a malformed
  or oversized message or a passed file descriptor ends the connection;
  connections are bounded per socket. The first dependency arrived with it,
  `golang.org/x/sys` ([third-party](third-party/README.md)).

Next in Phase 1, in order:

1. The handler behind the sockets: every request checked against the
   ceiling and the tunnel block, desired state kept so a restart reconciles.
2. The `inet borte` nftables table: device-to-device drop, the allow sets with
   kernel timeouts, `wg0`-only tunnel listeners, the proxy's output rule.
3. Kernel WireGuard over netlink: the interface, peers, preshared keys,
   revocation in four steps.
4. The root CLI: install, a QR code in the terminal, revoke.
5. The network-namespace lab in CI that proves the Phase 1 exit.

## Phase 0 — done 30 November 2026

- The plan, the threat model and ADRs 0001–0006.
- The repository's rules, signed commits, CI gates and the weekly version
  check.
- The name, colour and tab icon ([brand.md](brand.md)).

Still open from Phase 0:

- The tab icon's `b` is Schibsted Grotesk's `p` mirrored top to bottom, as an
  interim; it is replaced by the font's own `b` outline once a glyph tool
  exists.
- Trademark and domain checks for "borte".
- The default unlock window and which places need unlocking by default.
