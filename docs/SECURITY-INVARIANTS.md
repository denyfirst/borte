# Borte security invariants

The first table lists only what code holds today, each with the tests that
prove it; CI fails if a test named in it does not exist. The second lists what
the design promises and the phase that must prove it. A row moves up only with
its tests.

## Held by code

None yet. Phase 0 ships no product code.

| Invariant | Enforcement | Evidence |
|---|---|---|

## Promised by the design

| Invariant | Phase | How it will be proved |
|---|---|---|
| The public side has one WireGuard UDP port; keyless UDP gets no answer; no TCP listener | 1 | Namespace lab scanning every TCP port and sending random UDP |
| Nothing reachable from `borted` can widen the ceiling | 1 | Requests outside the ceiling straight to the helper socket; a simulated compromised `borted` |
| The helper socket accepts only `borted`'s UID | 1 | Connections from other UIDs refused |
| No device-to-device traffic | 1 | Ping and TCP between two peers |
| Revocation stops traffic within one second, open connections included | 1 | Revocation during a live TCP stream; conntrack checked |
| Expiry holds with `borted` stopped | 1, 3 | Stop `borted`, move the clock, check traffic |
| The gateway's own loopback, link-local and metadata addresses are never reachable | 1 | Probes to each from a peer |
| No user text reaches a configuration file or command | 1, 2 | Names with control characters refused; no `wg-quick` or shell anywhere |
| Devices' private keys are never stored, logged or shown twice | 2 | Database, log and answer scans after QR enrolment |
| No API answer carries a secret | 2 | Every response schema checked |
| Every object is checked against its owner (no IDOR) | 2 | Each endpoint called with another person's object |
| Only allow-listed fields are accepted (no mass assignment) | 2 | Requests with extra fields such as `admin` |
| The admin page is reachable only from admin devices | 2 | Requests from an ordinary device dropped by nftables |
| Changing the ceiling, server key or admin devices needs a factor proved within ten minutes | 2 | Stale and fresh factor cases |
| A locked device reaches only DNS and the unlock page | 3 | Probes to every place before and after unlock |
| An unlock is bound to its device's key and address | 3 | Unlock from one device, traffic from another |
| No log holds a key, preshared key, TOTP secret or token | 1–4 | Every test's log output scanned for key formats |
| A default install opens no outbound connection | 4 | A namespace without a route out; egress counters |
