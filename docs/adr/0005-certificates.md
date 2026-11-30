# 0005 — The pages' certificate: DNS-01 with the narrowest token, then dns-persist-01

Date: 2026-11-30. Status: accepted, the owner's decision of 30 November 2026.

## Context

The admin and unlock pages open in a browser, which needs a trusted
certificate to show the lock, keep `Secure` cookies and allow passkeys. The
pages are invisible from the internet ([ADR 0001](0001-one-udp-port.md)), so
HTTP-01 and TLS-ALPN-01 are impossible. What a certificate authority checks is
control of the domain name, not the organisation; DNS-01 proves it with a TXT
record that the CA reads from public DNS, without ever contacting Borte.

DNS-01 needs a new TXT record at every renewal, so Borte must hold a token for
the organisation's DNS provider. That token is the most valuable secret on the
box: a zone-wide token can change the organisation's mail and web records.

`dns-persist-01` replaces the per-renewal record with one permanent record
naming the ACME account, so no token is needed. On 30 November 2026 Let's
Encrypt has not deployed it: its February 2026 plan targeted production in
Q2 2026, and in June it said it would not deploy until an open question in the
draft is resolved. Google Trust Services supports it since 28 September 2026,
but registration there needs a Google Cloud project and an EAB key.

Plain HTTP inside the tunnel would be encrypted by WireGuard, but the browser
would call it "Not secure", passkeys would not work, and people would learn to
ignore the warning.

## Decision

- **Name:** a subdomain of the organisation's domain, such as
  `gate.company.example`. No public A record: Borte's own resolver answers the
  name inside the tunnel, so the internal address is never published. The
  name appears in Certificate Transparency logs, so a neutral name is
  suggested. The wildcard under it belongs to web places and their own key
  ([ADR 0006](0006-web-places.md)); the pages' certificate names only the
  pages' name.
- **Now:** Let's Encrypt with DNS-01. At install Borte reads the domain's NS
  records, recognises the provider, and shows how to make the narrowest token
  it allows (one record, else one zone). If the provider only offers zone-wide
  tokens, Borte recommends pointing `_acme-challenge.<name>` by CNAME into a
  separate small zone, so a stolen token cannot touch the main zone.
- **`borte-certd`** alone holds the token and the ACME account key, as its own
  user; `borted` never sees them. The token is stored as a systemd encrypted
  credential, bound to the TPM2 when the host has one. Renewal follows ACME
  Renewal Information; a failed renewal notifies the admin well before
  expiry.
- **Later:** when Let's Encrypt deploys `dns-persist-01`, it becomes the
  default: the admin adds one TXT record once and presses Check, as in Mohur,
  and no token is kept.
- **Fallbacks:** uploading the organisation's own certificate, with expiry
  notices; for organisations without a domain, a name-constrained private CA
  of Borte's own, offered as an advanced option because every device must
  trust it; Rootwell delivery once Rootwell has ACME and delivery.

## Consequences

- Choosing this path makes Borte contact Let's Encrypt and the organisation's
  DNS provider. Nothing goes to denyfirst, and Borte's page lists both.
- The token's scope, not Borte's code, limits the damage if `borte-certd` is
  compromised; the install flow pushes hard for the narrowest scope.
- A provider integration is needed per DNS provider; the first version starts
  with a short list and the CNAME route covers the rest.
