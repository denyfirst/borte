# Contributing

Read [docs/PRODUCT-PLAN.md](docs/PRODUCT-PLAN.md),
[docs/THREAT-MODEL.md](docs/THREAT-MODEL.md) and
[docs/SECURITY-INVARIANTS.md](docs/SECURITY-INVARIANTS.md) before changing
code. These rules hold for everyone who works on Borte.

## What Borte must stay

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

## A change

1. **Branch** from an up-to-date `main` as
   `topic/borte-<purpose>-<YYYY-MM-DD>`, and see that you are on it before
   you commit.
2. **Make the change with its tests.** A security change needs success,
   refusal, malformed-input and abuse tests. Break the code on purpose in
   both directions, see a test fail each time, then restore it. A break that
   nothing catches needs a test, or a comment that says why the code is
   right. A claim in the docs names the test that holds it.
3. **Run `scripts/check.ps1`** (add `-Analysis` when staticcheck, gosec and
   govulncheck are installed). It runs the browser tests in Edge or Chrome
   where one is installed; `BORTE_BROWSER` names another Chromium-family
   browser's program.
4. **Stage by name,** never with `git add -A`, and read `git status --short`
   and `git diff --cached`.
5. **Sign every commit** with the Denyfirst identity. The subject says why, in
   the imperative, in at most 72 characters. The message holds the reason for
   the change and nothing else: no attribution trailers, no session or
   account identifiers, no link a reader cannot follow.
6. **Open a pull request** with the template's sections: Why, What changes,
   Evidence, Limits and recovery.
7. **Merge** once every check on the head is there and green, and the
   maintainer has said it may land. Merge commits only: never squash, rebase,
   force-push, auto-merge or an admin bypass. Then bring `main` into your
   branch before the next change.

Branch names, commit messages and pull requests are public for ever. They
name no tool that helped to write them, and neither does any file.

Everything in the repository is in English.

## What stays out of the repository

- Keys, databases, `.env` files, lab state and real addresses.
- Facts of a real server: its paths, accounts, addresses and unit names.
- Caches, downloads, lab state and builds, which stay in `.work/`.

Porch, Keybash, Rootwell and Mohur are read-only references: never edit their
files, branches or settings from here.

## Dependencies

They stay few: the Go standard library, the `golang.org/x` modules, bbolt,
and the WireGuard and netlink libraries the network helper needs. A new one
needs a reason, an exact version, and its licence and the licence's text in
`docs/third-party/`.

Workflows use no third-party actions, name their runner by version, and start
from `permissions: {}`: each job asks for what it needs. Tools are pinned to
an exact version.

## Releases

Borte has none yet. Only the maintainer creates, signs and pushes a release
tag, `v*`, and signs a release. Two keys are never mixed:

- **The commit and tag key,** in `.github/commit-signers`.
- **The release key,** in `.allowed_signers`. It signs `SHA256SUMS` and
  nothing else, in Borte's own namespace, `borte-release@denyfirst.dev`. It is
  never a GitHub secret, and never in a repository, a log, a test, CI or an
  `ssh-agent`.

[docs/RELEASING.md](docs/RELEASING.md) is the procedure and
[docs/adr/0013-releases.md](docs/adr/0013-releases.md) the reasons. A change
to a release script, to a release workflow or to the lines people paste runs
the script's own test first, `scripts/test-*.sh`, and breaks what it changes
on purpose to see that test fail. `scripts/build.sh` holds the one build
command: never write a second one.
