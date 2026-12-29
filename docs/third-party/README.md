# Third-party code

Every module Borte depends on, why, and what it may do. A new dependency is
added here in the same pull request that adds it. The weekly version check
watches each direct one ([STAYING-CURRENT.md](../STAYING-CURRENT.md)),
indirect ones are raised to their newest release when a direct one changes,
and `govulncheck` runs on every pull request and every night.

[licences/](licences) holds the licence texts of everything here, and of Go,
whose standard library is in every program. A release carries them all in one
file, `THIRD-PARTY-LICENSES.txt`. `TestAReleaseCarriesEveryLicence` asks Go
what the eight programs contain, compares each text with the one the module
comes with, and checks the versions and licences below. Some of Go's files
were written by others and carry a notice of their own: those are in
[licences/go/NOTICES](licences/go/NOTICES)
(`TestAReleaseCarriesTheNoticesInsideGo`). When an update changes a text,
these tests fail until a person has read the new one and copied it.

## Direct

| Module | Version | Licence | Used by | Why | Reaches the network |
|---|---|---|---|---|---|
| `golang.org/x/sys` | v0.51.0 | BSD-3-Clause | `internal/netd`, `internal/activation`, `internal/firewall`, `internal/seqpacket` | `SO_PEERCRED`, socket type checks, `SCM_RIGHTS` parsing, netfilter constants | No |
| `github.com/google/nftables` | v0.3.0 | Apache-2.0 | `internal/firewall` | Programs the `inet borte` table over netlink, so no `nft` command or rules file is ever written | No: netlink to the local kernel only |
| `golang.zx2c4.com/wireguard/wgctrl` | v0.0.0-20241231184526-a9ab2273dd10 | MIT | `internal/wireguard`, `cmd/borte` | WireGuard's own control library, by WireGuard's author: the server key, listen port and peers over generic netlink; in root's CLI, `wgtypes` makes a new device's key pair as `wg genkey` does | No: netlink to the local kernel only |
| `github.com/jsimonetti/rtnetlink/v2` | v2.3.0 | MIT | `internal/wireguard` | Creates the `wg0` link, sets its MTU, its addresses and brings it up | No |
| `github.com/ti-mo/conntrack` | v0.6.0 | MIT | `internal/wireguard` | Deletes a revoked device's conntrack entries, the last step of revocation | No |
| `github.com/mdlayher/netlink` | v1.11.2 | MIT | `internal/firewall` | The netlink socket and message encoding under the four modules above. Borte itself only gives its connection to the firewall room for the kernel's answers | No |
| `go.etcd.io/bbolt` | v1.5.1 | MIT | `internal/store` | `borted`'s one database: a single file with transactions, so a change and its audit record land together or not at all. The family's other products keep their data in it too | No: a local file only |
| `golang.org/x/net` | v0.65.0 | BSD-3-Clause | `internal/dnswire` | `dns/dnsmessage` only: reads devices' DNS queries and the answers that come back, and builds Borte's own. The Go team's parser, which the standard library's resolver uses too. `mdlayher/netlink` uses its `bpf` too | No: it only reads and builds messages |
| `golang.org/x/crypto` | v0.62.0 | BSD-3-Clause | `internal/issuer`, `cmd/borte-certd` | `acme`, the Go team's client for certificates, and `cryptobyte`, which reads what a certificate's renewal is asked about by. `wgctrl` uses its `curve25519` too: a key's public half | Yes: in `borte-certd`, the certificate authority alone |

## Compiled in through them

| Module | Version | Licence | Brought by | Part used |
|---|---|---|---|---|
| `github.com/mdlayher/genetlink` | v1.4.0 | MIT | `wgctrl` | Generic netlink, which WireGuard's control interface uses |
| `github.com/mdlayher/socket` | v0.8.0 | MIT | `mdlayher/netlink` | Non-blocking socket wrapper |
| `github.com/ti-mo/netfilter` | v0.5.3 | MIT | `ti-mo/conntrack` | Netfilter netlink messages |
| `github.com/pkg/errors` | v0.9.1 | BSD-2-Clause | `ti-mo/conntrack` | Error wrapping (archived upstream; its last release) |
| `golang.org/x/sync` | v0.25.0 | BSD-3-Clause | `mdlayher/netlink` | `errgroup` only |

`google/nftables` also requires `vishvananda/netlink`, `vishvananda/netns`
and `google/go-cmp` for its own tests, and `wgctrl` requires WireGuard's
userspace module for other systems; none of them is compiled into Borte on
Linux. The newest tagged `google/nftables` is v0.3.0 (February 2025), and
Borte pins tagged releases where a module has them. `wgctrl` has never been
tagged, so it is pinned to its newest commit as a Go pseudo-version, which
the weekly check understands ([STAYING-CURRENT.md](../STAYING-CURRENT.md)).

## Served with the pages

| File | Version | Licence | Used by | Why | Reaches the network |
|---|---|---|---|---|---|
| Schibsted Grotesk, [web/schibsted-grotesk.woff2](../../web/schibsted-grotesk.woff2) | variable, weights 400–900; SHA-256 `4c8b93f431d462c696e12b9d6a033feb3394d36e66e781357c496b95d8a75e05` | SIL Open Font License 1.1 ([licence](licences/schibsted-grotesk/LICENSE)) | the admin pages and their [mockups](../../design/README.md) | The family's typeface. The file is byte for byte the one Keybash serves, so every denyfirst product reads the same | No: Borte serves it itself, and the style sheet loads nothing else (`TestTheStyleSheetLoadsOnlyTheFont`). `TestTheFontIsTheFamilysFile` holds the hash |
