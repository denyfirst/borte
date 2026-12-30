# 0013 — Releases

Date: 24 December 2026.
Status: accepted. Nothing has been released with it yet: the first release is
Phase 7 and waits for the owner's word.

## Context

People will run Borte as root, at the one door to a company's network. They
get it from GitHub, which is not the party they need to trust: whoever took
over the account, or a build machine, could put anything there.

All Denyfirst products release the same way, with one release key. Rootwell's
files are the model, and Borte's were written from them. This record says
which rules Borte keeps and where it differs.

## Decision

### Two parties make a release

- **A public workflow builds** from the signed tag, in a log anyone can read
  (`build-release.yml`). It holds no key and leaves a draft.
- **The maintainer builds the same bytes again** on their own machine,
  compares every file and signs the list (`scripts/release.ps1`).
- **A second workflow builds it once more** after publishing and compares
  (`reproduce.yml`).

Whoever takes over one of the two has either a build nobody signed, or a
signature over bytes that the public source does not make.

### What a release holds

`BUILD`, `borte_<tag>_linux_amd64.tar.gz`, `borte_<tag>_linux_arm64.tar.gz`,
and `SHA256SUMS` over those three with its signature. Nothing else:
`scripts/check-release-list.sh` refuses a draft with a file more or less, and
the workflow, the maintainer and `reproduce.yml` run that same check.

Each archive holds Borte's programs, its licence, and one file with the
licence texts of everything else the programs contain, laid out for
`/usr/local`. A small program of Borte's own writes it
(`internal/release/borte-archive`), because `tar` and `gzip` differ from one
machine to the next and so would the bytes. Every file is root's, with a fixed
mode and time (`TestAnArchiveFollowsFromItsFilesAlone`), and an archive can
hold nothing but those nine programs and two files
(`TestAnArchiveOfAnythingElseIsRefused`). The [third-party
page](../third-party/README.md) says where the texts come from and what checks
that none is missing.

### The same bytes on every machine

- **One build command,** in `scripts/build.sh`, which the workflows, the
  maintainer and CI all run (`TestTheReleaseBuildCommandIsWrittenOnce`).
- **The machine's own Go settings have no say:** no `go.work`, no `go env -w`,
  no flags or processor level from the environment, and the toolchain
  `go.mod` names. CI builds twice, the second time with all of those set, and
  once more on Windows, and compares. The settings that switch off the check of
  what is fetched change no byte there and then, so another test looks at every
  setting Go knows (`scripts/test-build-settings.sh`).

### One key, a namespace for each product

The release key signs for every product, so a signature alone does not say
which. Borte's lists are signed in `borte-release@denyfirst.dev`, and
`.allowed_signers` accepts the key for that namespace alone: another
product's list, signed by the same key, is refused
(`TestAListSignedForAnotherProductIsRefused`,
`TestEveryReleaseCommandNamesBortesNamespace`).

### The tag

- **Only the maintainer makes one.** Repository rules refuse everybody else's
  and refuse to move or delete one.
- **It is checked where it can do no harm.** `main`'s copy of
  `scripts/check-release-tag.sh` runs in a job that holds no token: an
  annotated tag, signed by the maintainer, on `main`, and named on the pages
  people paste from. The job that builds waits for it, builds the commit it
  named, and runs nothing of `main`
  (`TestTheReleaseWorkflowsRunOnlyWhatTheyMust`).
- **Nothing is built from a pushed tag while a pull request waits,** so a
  fix that was meant to be in a release is not forgotten.
- **A release's tag is made only where every check on its commit is green.**
  A pull request is merged on its own checks; `main` then runs them again, and
  the scans run at night, and nobody waits for either. A tag stays for ever, so
  the statement that makes one reads them first (`scripts/main-checks.sh`): CI,
  CodeQL and the scan for known vulnerabilities, each on that commit. No answer
  from GitHub is no tag. A check a release must not go out with therefore ends
  red, and does not only open an issue
  (`TestAKnownVulnerabilityIsRed`). The scan of the newest release is left out,
  since the next one is its cure (`TestWhatAReleaseCuresIsNamedAsItIs`).

### The machine that signs

`release.ps1` runs beside the release key, so it runs only the tag's own
files: `main` is read as data, for who may sign. It works in a folder that
holds the tag and nothing else, not even a file git ignores but its own two
output folders, and looks twice, before anything runs and again before the
rebuild (`TestTheSigningScriptReadsOnlyTheTag`,
`scripts/test-release-script.sh`). Where the model allows some ignored files,
Borte allows none: it is signed in a worktree made for that.

### What a person pastes

The lines in [INSTALL.md](../INSTALL.md) write the key out, name one release
and never "the latest", require the list to name the archive exactly once, and
remove it when anything does not verify. `scripts/test-install-lines.sh` runs
them as they stand on the page against a good release and every wrong one.

## Consequences

- A release takes the maintainer about half an hour, and cannot be made by
  anybody else, or by a workflow alone.
- Whoever controls the maintainer's machine while the release key's
  passphrase is typed can release what they like. That is not solved here.
  What to do when the key is lost or stolen is the owner's to decide, for
  every product at once.
- A mistake in a published release is answered with the next number: its
  files and its tag cannot change.
- The nightly vulnerability scan reads the newest release too, since that is
  what servers run ([STAYING-CURRENT.md](../STAYING-CURRENT.md)).
- An SBOM and provenance attestation are still planned. Neither replaces the
  signature. `.deb` packages are not part of the first version (30 December
  2026): the archive is the one form, checked in one way.
