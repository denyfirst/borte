# Contributing

1. Branch from `main` as `topic/borte-<purpose>-<YYYY-MM-DD>`.
2. Make the change with its tests. For a security change, also break the code
   on purpose and confirm a test fails, then restore it.
3. Run `scripts/check.ps1` (add `-Analysis` when staticcheck, gosec and
   govulncheck are installed). It runs the browser tests in Edge or Chrome
   where one is installed; `BORTE_BROWSER` names another Chromium-family
   browser's program.
4. Stage exact paths, read `git diff --cached`, and commit signed. The subject
   says why, in the imperative, in at most 72 characters.
5. Open a PR with the template's sections: Why, Evidence, Limits and recovery.

Dependencies stay few: the Go standard library, the `golang.org/x` modules,
bbolt, and the WireGuard and netlink libraries the network helper needs. A
new one needs a reason, an exact version and its licence in
`docs/third-party/`.

Never commit keys, databases, `.env` files, lab state or real addresses.
