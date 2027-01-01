# borte.

**One door. Nothing else on the internet.**

Borte hides a small organisation's internal services (web apps, the wiki,
Git, file servers, databases, SSH, RDP) from the internet. They stay where
they are; Borte becomes the only way in. People reach them through one
WireGuard port, from the devices the organisation enrolled, for as long as it
allows.

- **Only one UDP port faces the internet.** No web page, no login portal, no
  certificate challenge, no metrics: the admin and unlock pages live inside
  the tunnel. A packet without a valid key gets no answer at all.
- **A stolen admin account cannot widen access.** Only root sets which networks
  devices may ever reach, on the server itself. The web process runs without
  privileges and cannot change them.
- **Devices' private keys are never stored.** A QR code is shown once; a
  remote device makes its own key and sends only the public half.
- **Plain words.** Every screen answers one question: who can reach what,
  from which device, until when.
- **Nothing reaches us.** No telemetry, accounts or licence checks. The
  organisation's own logs stay on its own server.

Borte works with the official WireGuard apps for iOS, Android, Windows, macOS
and Linux; there is no client of ours to install.

## Status

Not released yet. [docs/INSTALL.md](docs/INSTALL.md) installs it to try it, on a
server with nothing sensitive behind it. The design is in
[docs/PRODUCT-PLAN.md](docs/PRODUCT-PLAN.md), what it defends against in
[docs/THREAT-MODEL.md](docs/THREAT-MODEL.md), the rules every change keeps in
[docs/SECURITY-INVARIANTS.md](docs/SECURITY-INVARIANTS.md), and where the work
stands in [docs/STATUS.md](docs/STATUS.md). When there is a release,
[docs/VERIFY.md](docs/VERIFY.md) says how to check it.

## Run the checks

Needs Go 1.27.5 (fetched by the toolchain line in `go.mod`).

```powershell
./scripts/check.ps1
```

Add `-Analysis` when staticcheck, gosec and govulncheck are installed.

## Licence

AGPL-3.0. See [LICENSE](LICENSE). Borte is a [denyfirst](https://denyfirst.dev/)
product.
