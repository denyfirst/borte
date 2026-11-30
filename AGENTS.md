# Working on Borte

Read [docs/PRODUCT-PLAN.md](docs/PRODUCT-PLAN.md),
[docs/THREAT-MODEL.md](docs/THREAT-MODEL.md) and
[docs/SECURITY-INVARIANTS.md](docs/SECURITY-INVARIANTS.md) before changing code.

Borte is self-hosted. Security comes first, at the highest level we can hold.
Ease of use comes second and is designed with it, never added afterwards: a
person is asked something only when a real choice exists, in plain words.
Prefer removing a feature to adding a step or an exposed surface.

- The internet sees one WireGuard UDP port and nothing else. Never add a
  listener on the public side: no HTTP, no ACME HTTP-01 or TLS-ALPN-01, no
  metrics, no health check.
- The web process holds no privilege. Only the network helper touches
  WireGuard and nftables, and it refuses anything outside the ceiling root
  wrote at install. Nothing reachable from the web may widen the ceiling.
- Devices' private keys are never stored or shown twice. The server's private
  key never reaches the web process. A device's preshared key reaches it once,
  inside that device's QR code with its private key, and no stored preshared
  key can be read back.
- No secret in any log, API answer, URL or error text. User text never
  reaches a configuration file or a command: WireGuard and nftables are
  programmed over netlink.
- Nothing calls a denyfirst address, and nothing calls anywhere by default.
- No cryptography of our own: WireGuard, Go's standard library and
  `golang.org/x/crypto`.
- Security changes need success, refusal, malformed-input and abuse tests.
  Break the code on purpose in both directions, show the tests catch it, then
  restore it. A claim in the docs names the test that holds it.
- Everything in the repository is in English.

Branches are `topic/borte-<purpose>-<YYYY-MM-DD>` from `main`. Stage explicit
paths, inspect the index, and sign every commit with the Denyfirst identity.
No attribution trailers. Merge commits only; never `git add -A`, squash,
rebase, auto-merge or an admin bypass. Run `scripts/check.ps1` before a commit.

Porch, Keybash, Rootwell and Mohur are read-only references: never edit their
files, branches or settings. Keep caches, downloads, lab state and builds in
`.work/`.
