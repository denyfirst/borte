# 0003 — Devices' private keys are never stored

Date: 2026-11-30; amended 16 December 2026 (a keepalive in every
configuration). Status: accepted, the owner's decision of 29 November 2026.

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
- **Every configuration keeps its tunnel seen** (amended 16 December 2026,
  the owner's decision): `PersistentKeepalive = 25`, in the QR code and in
  what a remote device's owner types, the interval wg(8) calls sensible
  behind most firewalls. A device whose tunnel is on then sends the gate a
  small packet every 25 seconds when it has nothing else to send, which
  keeps its NAT mapping open and renews its keys every two minutes, so the
  Devices page can say "Tunnel on" for a tunnel that is on but idle.
  Without it, such a tunnel looked off after three minutes. It opens
  nothing: the gate still lets a device reach only what its rules allow,
  and learns nothing new, only more often what each handshake says: that
  the tunnel is on. A phone pays for it in its radio waking every 25
  seconds while the tunnel is on, about a third of a megabyte a day. A device
  added before keeps its configuration until it is added again, or until
  its owner sets "Persistent keepalive" to 25 in the app
  (`TestDeviceConfigurationIsExactlyWhatTheAppsImport`,
  `TestRemoteWritesNoSecretAndRefusesOne`).
- **Every configuration says how large the tunnel's packets are** (amended 28
  December 2026, [ADR 0017](0017-why-it-does-not-connect.md)): `MTU = 1280`, in the
  QR code and in what a remote device's owner types. Told none, the desktop apps
  take 1,420, and a network that carries less loses every large packet.

## Consequences

- A lost QR code cannot be recovered; that is the point.
- Remote enrolment is more typing for the person. A QR code without a
  `PrivateKey` line would remove it; whether the official apps accept one is a
  prototype question.
- Backups never contain devices' private keys, because the server never had
  them.
