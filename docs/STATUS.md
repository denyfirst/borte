# Where Borte stands

## 30 November 2026 — Phase 1 begins

Done in Phase 1:

- The ceiling file (`internal/ceiling`): its strict format, the addresses it
  can never hold, the coverage check `borte-netd` will run on every request,
  and the ownership and mode checks on the file and the directories above it.
  The rows it holds are in [SECURITY-INVARIANTS.md](SECURITY-INVARIANTS.md).
- CI fuzzes every parser for 30 seconds on each run.

Next in Phase 1, in order:

1. The request protocol between `borted` and `borte-netd` over a Unix
   seqpacket socket with `SO_PEERCRED`, and the read-only question socket for
   `borte-proxy` ([ADR 0006](adr/0006-web-places.md)).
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
