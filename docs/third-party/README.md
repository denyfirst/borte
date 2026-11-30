# Third-party code

Every module Borte depends on, why, and what it may do. A new dependency is
added here in the same pull request that adds it. The weekly version check
watches each direct one ([STAYING-CURRENT.md](../STAYING-CURRENT.md)),
indirect ones are raised to their newest release when a direct one changes,
and `govulncheck` runs on every pull request and every night.

## Direct

| Module | Version | Licence | Used by | Why | Reaches the network |
|---|---|---|---|---|---|
| `golang.org/x/sys` | v0.50.0 | BSD-3-Clause | `internal/netd`, `internal/activation`, `internal/firewall` | `SO_PEERCRED`, socket type checks, `SCM_RIGHTS` parsing, netfilter constants | No |
| `github.com/google/nftables` | v0.3.0 | Apache-2.0 | `internal/firewall` | Programs the `inet borte` table over netlink, so no `nft` command or rules file is ever written | No: netlink to the local kernel only |

## Compiled in through them

| Module | Version | Licence | Brought by | Part used |
|---|---|---|---|---|
| `github.com/mdlayher/netlink` | v1.11.2 | MIT | `google/nftables` | The netlink socket and message encoding |
| `github.com/mdlayher/socket` | v0.8.0 | MIT | `mdlayher/netlink` | Non-blocking socket wrapper |
| `golang.org/x/net` | v0.63.0 | BSD-3-Clause | `mdlayher/netlink` | `bpf` only |
| `golang.org/x/sync` | v0.25.0 | BSD-3-Clause | `mdlayher/netlink` | `errgroup` only |

`google/nftables` also requires `vishvananda/netlink`, `vishvananda/netns`
and `google/go-cmp` for its own tests; none of them is compiled into Borte.
The newest tagged `google/nftables` is v0.3.0 (February 2025); its newer
commits are untagged, and Borte pins tagged releases only.
