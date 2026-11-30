# Third-party code

Every module Borte depends on, why, and what it may do. A new dependency is
added here in the same pull request that adds it. The weekly version check
watches each one ([STAYING-CURRENT.md](../STAYING-CURRENT.md)), and
`govulncheck` runs on every pull request and every night.

| Module | Version | Licence | Used by | Why | Reaches the network |
|---|---|---|---|---|---|
| `golang.org/x/sys` | v0.50.0 | BSD-3-Clause | `internal/netd`, `internal/activation` | `SO_PEERCRED`, `SO_DOMAIN`, `SO_TYPE`, `SO_ACCEPTCONN` and `SCM_RIGHTS` parsing on Unix sockets; later WireGuard and netlink calls | No |

Maintained by the Go project, so it shares Go's own release and security
process.
