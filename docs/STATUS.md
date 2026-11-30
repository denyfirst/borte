# Where Borte stands

## 30 November 2026 — Phase 0

Done:

- The plan, the threat model and ADRs 0001–0006.
- The repository's rules, signed commits, CI gates and the weekly version
  check.
- The name, colour and tab icon ([brand.md](brand.md)).

Open in Phase 0:

- The tab icon's `b` is Schibsted Grotesk's `p` mirrored top to bottom, as an
  interim; it is replaced by the font's own `b` outline once a glyph tool
  exists.
- Trademark and domain checks for "borte".
- The default unlock window and which places need unlocking by default.

Next: Phase 1, `borte-netd` and the network ceiling in a namespace lab, built
with the parts of [ADR 0006](adr/0006-web-places.md) that live in
`borte-netd`: the proxy's output rule, its read-only question, and tunnel
listeners that accept only `wg0`.
