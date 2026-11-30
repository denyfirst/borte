# 0004 — MFA as a locked state inside the tunnel, with the official apps

Date: 2026-11-30. Status: accepted, the owner's decision of 29 November 2026;
to be proved in Phase 3 with real phones.

## Context

WireGuard has no session and no user, only keys. Every product that adds MFA
does it outside the protocol, and all of them with a client of their own:
Defguard adds the peer and a per-session preshared key only after MFA in its
client; Tailscale, NetBird and Firezone 1.x likewise. A client of our own
means store distribution, platform code and a new class of bugs: NetBird's
daemon IPC privilege escalation, Pritunl's client CVEs, Defguard's
unauthenticated local gRPC. Rotating a preshared key per session does not
work with the official apps, which keep a static one: the handshake fails
until the person re-imports the configuration.

## Decision

- Borte uses the official WireGuard apps and ships no client in the first
  version.
- A device's peer exists for its whole enrolment. Until it is unlocked, its
  tunnel address is allowed only to the gateway's DNS and the unlock page;
  every place is dropped in nftables. Since [ADR 0006](0006-web-places.md) it
  may also reach the web places' address, which shows a locked device only
  the locked page.
- Unlocking with a TOTP code (default) or a passkey moves the device's address
  into an "unlocked" set for a window the admin chooses, with a kernel
  timeout. The unlock is bound to the device's public key and tunnel address:
  unlocking from another device unlocks nothing here.
- Per group, places are either always open or need unlocking.
- Passkeys need a real domain and a trusted certificate (WebAuthn refuses IP
  addresses), so they come with [ADR 0005](0005-certificates.md).
- The first admin device enrols from the root CLI, which prints its QR code in
  the terminal.

## Consequences

- MFA is per unlock window, not per connection. The docs say so.
- The app always shows "active". The unlock page and the admin page carry the
  truth: "Locked — unlock to continue", "Removed by your admin".
- No competitor documents this design, so it is unproven: Phase 3 must test it
  with the official iOS and Android apps, including their captive-portal
  detection.
