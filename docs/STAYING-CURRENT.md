# Staying current

Borte pins every version it builds or tests with: Go, its modules and the
analysis tools CI installs. A pin keeps builds exact, so it also has to be
moved on purpose. This is the family's method, begun in Porch's security
watch and extended in Keybash. Scheduled checks say when to move one:

- **Nightly, 03:23 UTC** (`.github/workflows/security-watch.yml`):
  govulncheck, at the pin CI uses, scans the module on `main`. Pull requests
  run the same scan; the nightly run catches advisories published after a
  change merged.
- **At the same time, the newest release,** with the Go it was built with.
  Servers run a release, not `main`: a fault fixed on `main` is still on every
  server until the next one. Where nothing is released, it says so and passes.
- **Weekly, Monday 04:41 UTC** (`.github/workflows/freshness.yml`):
  `cmd/borte-freshness` compares every pin with its newest upstream release and
  prints a table.

A scan that finds something ends red, so no release is tagged on that commit
([RELEASING.md](RELEASING.md)), and so does one that could not look. The weekly
check passes when a pin is only behind. It owns one issue, "Pinned versions
behind upstream": a run that finds something opens it, or adds its report to it
while it is open, and a run that finds nothing closes it.

The version check also runs locally, from the repository root:

```sh
go run ./cmd/borte-freshness
```

It exits 0 when every pin is current, 3 when one is behind and 1 when a pin or
a lookup failed (`go run` shows any non-zero exit as 1).

## Who hears of a red check

Nobody waits for what runs on `main` by itself: CI and CodeQL after a merge,
and the checks above. `.github/workflows/main-checks.yml` looks each time CI or
one of those checks ends, and keeps one issue open, "A check on main is not
green", while any of them is not (`TestEveryCheckOnMainIsWatched`). The newest
answer of each job counts, and one that has said nothing for nine days is not
green either. The issue names the check and links to it. It says nothing of
what was found, which may be a fault nobody has fixed yet. It is the only place
where a red check opens an issue, and its token is beside no code that reads
somebody else's input.

GitHub switches off the schedules of a repository after 60 days without
activity. Then nothing ends and nobody is told; the look before a release's tag
still finds that the scan has not run.

## Where each newest version comes from

| Pin | Pinned in | Newest from |
|---|---|---|
| Go | `go.mod` | the highest stable release at go.dev |
| Direct Go modules | `go.mod` | the Go module proxy's latest release |
| Analysis tools | the `go install` lines of every workflow | the Go module proxy's latest release |

## What the check trusts

It reads the repository's own files and asks only fixed endpoints. Every
version, pinned or fetched, must be two to four dotted numbers; anything else
fails the check rather than reaching the report. The one exception is a Go
module that publishes no tags, such as WireGuard's `wgctrl`: its pin is a Go
pseudo-version (`v0.0.0-<commit time>-<12 hex digits>`, or `vX.Y.Z-0.<time>-<hex>`
after a tag), checked against exactly those two forms and ordered by commit
time. The Go toolchain and the analysis tools are always pinned to tags. Answers are capped at 8 MiB
and must be HTTP 200. Error text never enters the table. The GitHub token goes
to the GitHub API only. Nothing fetched is run or stored.

A pin that disappears from its file, or appears twice with different
versions, fails the check, so a changed file cannot silently stop being
watched.

## Moving a pin

1. Read the release notes and advisories between the two versions.
2. Verify the new source: its published checksum or the module proxy's
   checksum database.
3. Change the pin and the docs that name it in one signed pull request.
4. Run the local gates; CI decides.

A security release is adopted within days. Other releases follow when the
weekly issue shows them, after the same review. When the fault is in Borte's
newest release too, moving the pin is half of it: the other half is Borte's
next release.
