# 0003 — Devices' private keys are never stored

Date: 2026-11-30. Status: accepted, the owner's decision of 29 November 2026.

## Context

wg-easy, wg-portal and Netmaker keep clients' private keys on the server so a
QR code can be shown again later. That convenience became the 2026 advisories:
wg-easy CVE-2026-63089 (guessable one-time links that returned a client's
private and preshared keys without a login) and Netmaker CVE-2026-29196 and
CVE-2026-115325 (keys pulled through the API). PiVPN's `pivpn -qr` reprints a
stored key at any time. Defguard's own pentest found preshared keys and
private keys in debug logs.

The official WireGuard apps import a tunnel from a QR code or a file, or
create one from scratch with a generated key pair whose public key can be
copied.

## Decision

- Borte stores only devices' public keys.
- **In the same room:** the key pair is made in `borted`'s memory, shown once
  as a QR code for at most two minutes, and dropped. It is never written to
  disk, the database or a log, and cannot be shown again; re-enrolment is one
  click instead.
- **Remote:** the person creates the tunnel in the app, generates the key and
  sends only the public key, by any channel. No secret moves.
- **A per-device preshared key** is generated for the QR path and kept by
  `borte-netd`, not in `borted`'s database. `borte-netd` makes it and returns
  it once, in its answer to the enrolment request; `borted` puts it in the QR
  code with the device's private key and drops both. No request can read it
  back. (Corrected on 30 November 2026: an earlier wording said the web
  process never sees a preshared key, which the QR path cannot keep.) It
  protects against an attacker
  who records traffic now to decrypt it with a future quantum computer, and
  who never saw the QR code or the configuration. The docs claim nothing more.
- Imported configurations never carry `PreUp`, `PostUp` or any other command
  line, and device names are refused if they hold control characters.

## Consequences

- A lost QR code cannot be recovered; that is the point.
- Remote enrolment is more typing for the person. A QR code without a
  `PrivateKey` line would remove it; whether the official apps accept one is a
  prototype question.
- Backups never contain devices' private keys, because the server never had
  them.
