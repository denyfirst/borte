# 0019 — Hearing of a newer release

Date: 29 December 2026.
Status: accepted. The steps at the end say what is built.

## Context

A gate keeps every hole of its release until somebody upgrades it, and nobody
upgrades to a release they have not heard of. Borte sends nothing anywhere by
itself, so today an admin has to look at GitHub.

The plan asks for a check that is off by default and sends no identifier. The
questions are who may turn it on, which process speaks to GitHub, what it
believes, and what the admin is to do then.

## Decision

### An admin turns it on, on the gate's page

- **"Check now"** looks once. **A switch has the gate look every day.** It is off
  until an admin turns it on, and turning it either way takes a fresh code or
  passkey and stands in the audit log. So a stolen admin session cannot end it
  quietly, as it could end notices if those were on a page. "Check now" changes
  nothing on the gate, so it takes no fresh code and is not in the audit log.
- **The page never waits for GitHub.** `borted` keeps that a look is asked for and
  does it as soon as it can, also when it was restarted meanwhile. The page says
  that it asks, and shows by itself what came of it.
- Unlike notices and the audit log's copy it needs no secret and no address, and
  it sends nothing of the gate's. That is why it may be on a page and they may
  not. Porch, Keybash and Mohur have it there too.
- **Off until then.** Nothing asks GitHub on a gate where nobody asked for it.
- Root looks with `sudo borte updates`, which also gives the lines to upgrade.
  The daily look is the page's alone: one thing is set in one place.
- After a restore it is as it was: there is no secret to give again.

### A process of its own asks GitHub

- **`borte-updates`** runs as its own user, with no capability, no file and no
  secret, and only while it is asked something. It is fenced as `borte-notice` is
  ([ADR 0016](0016-notices.md)): nothing inside, nothing of the gate itself, and
  out only DNS to the host's resolvers and port 443 of the internet.
- It fetches two public files of the newest release, `SHA256SUMS` and
  `SHA256SUMS.sig`, from github.com, over TLS checked against the system's
  authorities. It follows a redirect only to the hosts where GitHub keeps
  releases, and reads a bounded answer.
- **It asks GitHub at most once a minute,** whoever asks it, and gives the last
  answer again until then. So a `borted` that was taken over cannot have the gate
  knock without end. It ends by itself once nobody has asked for three minutes:
  the next one, which knows of no answer, asks no sooner than that.
- **One socket, for `borted` and root,** there from the start. Each of the two has
  places of its own at it, so a `borted` that was taken over cannot hold them all
  and keep root from hearing of the release that would cure it.
- **The request holds nothing about the gate:** no version, no name, no cookie.
  GitHub sees the server's address and the time, and the resolver that somebody
  asked for GitHub. denyfirst sees nothing.
- **It checks the signature itself,** with denyfirst's release key, which is
  compiled into it, and for Borte's own namespace. A list signed for another
  product, or for a candidate, names no release.
- **What came from the internet stays in that process.** `borted` and root's
  command hear a release's name, `vX.Y.Z`, or one of a few reasons why there is
  none. Taken over, it could name a release that is none, or hide one. It could
  install nothing: the lines that upgrade check the signature again, and `borte
  upgrade` refuses an older release.

### Borte says it, and root upgrades

- **Nothing is downloaded or installed by itself.** [ADR
  0015](0015-upgrade-and-remove.md) says why: everybody's way in would change
  with nobody there to see it fail.
- `sudo borte updates` prints the lines of INSTALL.md with the release filled in,
  ready to paste. They come from root's own program. **The page never shows lines
  to paste as root:** a web process that was taken over would only have to change
  them. It names the one command.
- Root's command asks `borte-updates` itself, not `borted`. So it works while
  `borted` is broken, which is when a newer release may be the cure, and a
  `borted` that was taken over cannot hide one from root.
- The gate's page says which release runs here, which is the newest, since when
  that is known, and when Borte last looked. The menu marks the page while a
  newer one is out. A look counts for four days: after that the page says what was
  the newest, and no longer what is.
- **A notice says "A newer Borte is out",** for those who turned notices on, and
  again every seven days until the gate runs it. It names no release.

### What it does not take for good news

- **A list that denyfirst did not sign** is a warning in red: do not upgrade now.
  Nothing in it is read. GitHub falling silent does not end the warning, only a
  look that hears of a release denyfirst signed, or that there is none.
- **An older release than one seen before,** or none at all. A signature says who
  made a release, not that it is the newest. So `borted` keeps the newest it has
  heard of, and the one that runs here counts as heard of. When GitHub names an
  older one, the page says that the newer was taken back, or that somebody keeps
  it from this gate. Root's command keeps nothing, and compares with the one that
  runs.
- **What another release key signed.** `borted` keeps which key it held all that
  to. With another one the memory counts for nothing, and the gate looks at once:
  whoever stole the old key could have put a release there that is newer than all
  of ours.
- **No answer** is tried again every hour. After three days the page and the menu
  say so.
- A Borte built from source is not said to be older or newer.

## Consequences

- With it on, the gate speaks to GitHub once a day, and GitHub can tell that a
  Borte runs at that address. The internet sees no more of the gate than before.
- A ninth program, with a user and two units, to install, upgrade, remove and
  test, and one more line in the firewall.
- The release key stands in one more place. A test holds them all equal.

## Limits

- **Whoever has denyfirst's release key is believed.** The gate would announce a
  false release as a true one. Borte cannot tell; the page links to the release
  on GitHub, and what to do on that day is said there and not here.
- Whoever sits between the gate and GitHub, with a certificate for github.com,
  can keep a newer release from it. The page says when Borte looked and what it
  heard, and cannot say what it did not hear.
- The list does not say whether a release closes a hole. Borte says of each that
  the gate should take it.

## Rejected

- **Root's alone, as notices are.** Drawn so first. A session that was stolen can
  do nothing with a public list, and an admin without the server's password would
  not learn how the gate stands.
- **Lines to paste on the page.** See above: they belong to root's own program.
- **Letting `borte-notice`, `borte-certd` or `borte-log` ask.** The first two hold
  secrets, and the third reaches one address alone.
- **The admin's browser asking GitHub.** The pages load nothing from elsewhere,
  and nobody would look on a gate that nobody opens.
- **GitHub's API.** It gives more than is needed, unsigned, and counts requests by
  address.
- **Fetching the release too, and one command that upgrades.** The gate would put
  in place what it fetched itself. The lines are pasted once per release, and
  each step is there to be seen.

## Steps

1. *Done 29 December 2026.* The list's signature and what it names, and the
   asking, against servers of the tests' own.
2. *Done 30 December 2026.* `borte-updates` on a server: its user, socket, unit
   and firewall rule, for `install`, `upgrade`, `restore` and `remove`, with the
   lab.
3. *Done 30 December 2026.* `sudo borte updates` with its lines, the daily look,
   and what `borted` keeps of it. No page turned the daily look on yet.
4. *Done 30 December 2026.* The gate's page with the button and the switch, the
   menu's mark, the notice, and the guide.
