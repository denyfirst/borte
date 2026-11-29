# Borte threat model

Date: 2026-11-30. This is the model the design answers; nothing in it is
implemented yet. [SECURITY-INVARIANTS.md](SECURITY-INVARIANTS.md) lists what is
held by code and tests, and grows as code lands.

## What Borte protects

- The organisation's internal services, by keeping them unreachable except
  through the door.
- The server's WireGuard private key and the per-device preshared keys.
- Unlock and admin factors: TOTP secrets, passkey credentials, recovery codes.
- Sessions on the admin and unlock pages.
- The network ceiling.
- The audit log's completeness.
- The DNS provider token and the ACME account key held by `borte-certd`.

## Who attacks, and from where

| Adversary | Reaches | Must not be able to |
|---|---|---|
| Anyone on the internet | The one UDP port | Learn that Borte runs; reach any parser before WireGuard authentication; reach any page |
| A network on the path (café Wi-Fi, ISP) | Encrypted WireGuard packets | Read or change traffic; learn which places are used beyond packet sizes and timing |
| An enrolled device, locked | The gateway's DNS and unlock page | Reach any place; reach the admin page; reach another device |
| An enrolled device, unlocked | Its own allowed places | Reach other places, other devices, the admin page, the gateway's own addresses |
| A lost or stolen device | What the device could reach, until revoked | Keep any access after revocation, including connections already open |
| A hostile page on an internal web service | The browser of a person inside the tunnel | Drive an admin's browser into an admin action (CSRF, clickjacking) |
| A stolen admin session or account | The admin page from an admin device | Widen the ceiling; read any private key, preshared key or token; act on the ceiling, the server key or admin devices without a fresh factor |
| A compromised `borted` | Its database and the helper socket | Widen the ceiling; read the server key, preshared keys or the DNS token; make access outlive its expiry |
| A compromised `borte-certd` | The DNS token and ACME account key | More than that token's scope allows |
| A stolen disk or backup | Files at rest | Use the DNS token (TPM-bound credential); find any device private key |
| A malicious update or dependency | The build | Ship unnoticed: builds are reproducible, signed by a key GitHub does not hold, and rebuilt by a second party |

## Outside the boundary, said plainly

- Root on the gateway can do anything Borte can.
- Borte does not protect the internal services from a person who is allowed
  to reach them, nor the services' own vulnerabilities.
- A compromised device that is allowed somewhere can act there until it is
  revoked.
- The official WireGuard apps are trusted as published; Borte cannot see or
  fix a bug in them.
- MFA covers an unlock window, not each connection.
- Traffic analysis (sizes, timing) is not hidden.
- Certificate Transparency makes the pages' host name public.

## Lessons this model is built on

From the commercial appliances (2019–2026): pre-authentication web portals,
memory-unsafe parsers, sessions that survived patches, integrity checkers the
attacker controlled, slow or silent fixes. Hence one UDP port, Go, revocation
that ends sessions too, integrity checked from another machine, and an
advisory for every fix of medium severity or above.

From the self-hosted products (2025–2026): admin pages on the internet,
private keys stored on servers, user text written into `wg-quick` files,
mass assignment and IDOR in admin APIs, default passwords, web setup wizards,
secrets in debug logs, vendor calls by default, security features behind a
paywall. Hence ADRs 0001–0005 and the planned invariants.
