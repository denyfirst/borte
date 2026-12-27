# Cutting a release

The maintainer's procedure, the same for every Denyfirst product. Why it is
so is in [ADR 0013](adr/0013-releases.md).

Two parties make a release. A workflow builds from the signed tag, on a
machine the maintainer does not control, in a public log, and cannot sign.
The maintainer builds the same bytes again on their own machine, compares
and signs. Do not make one party of the two because one is inconvenient.

The two are not worth the same to an attacker. Whoever takes over the
workflow gets nothing signed. The maintainer's machine holds the key that
signs commits and tags, a GitHub login that administers this repository, and
the release key behind its passphrase. Whoever controls it while that
passphrase is typed can release what they like. The source would be public
and would rebuild, so it could be seen, but nothing would stop it.

**Nothing has been released.** The first release waits for its phase and for
the owner's word ([PRODUCT-PLAN.md](PRODUCT-PLAN.md)).

Everything here is typed in Windows PowerShell, in the repository.

## Before the first time

- **The release key,** at `%USERPROFILE%\.ssh\id_ed25519_denyfirst_release`
  or wherever `-SigningKey` points. Its public half is in `.allowed_signers`.
  It keeps its passphrase and is never added to `ssh-agent`: any program that
  runs as the same user could sign with a key loaded there.
- **`gh`,** signed in as somebody who can edit releases.
- **Go,** any recent version. `go.mod` names the toolchain and Go fetches it.
- **Git for Windows,** whose `bash` runs the checks and the build.
- **The repository's settings:**
  - *Released tags are immutable:* a ruleset on `refs/tags/v*` that refuses
    updates and deletions, with no bypass.
  - *Only admins create release tags:* a second ruleset on `refs/tags/v*`
    that refuses creations, with Repository admin let through. They are two
    because a bypass holds for every rule in its ruleset. GitHub runs the
    workflow file of the pushed tag itself, so this one, and not the
    workflow's own check, stops somebody else's tag.
  - *Release immutability:* a published release's files and tag never change.

## The dry run

On a tag that is not a release, before the first release and after any change
to the release scripts or workflows:

```powershell
git checkout main
git pull
git tag -s v0.1.0-rc2 -m "Dry run of the release procedure. Not a release."
if ("$(git remote get-url --push --all origin)" -notmatch '^(https://github\.com/|git@github\.com:|ssh://git@github\.com/)denyfirst/borte(\.git)?$') {
Write-Host "STOP: this is not borte's repository; nothing was pushed. Take the tag away here: git tag -d v0.1.0-rc2"
} elseif ("$(git ls-remote origin refs/heads/main)" -cne "$(git rev-parse 'v0.1.0-rc2^{commit}')`trefs/heads/main") {
Write-Host "STOP: v0.1.0-rc2 is not on the commit GitHub's main is on; nothing was pushed. Take the tag away here: git tag -d v0.1.0-rc2"
} else { git push origin v0.1.0-rc2 }
do { Start-Sleep 5; $id = gh run list --workflow=build-release.yml --limit 1 --branch v0.1.0-rc2 --json databaseId --jq '.[].databaseId' } until ($id)
gh run watch $id
git worktree add --detach ..\borte-release v0.1.0-rc2
Set-Location ..\borte-release
powershell.exe -ExecutionPolicy Bypass -File .\scripts\release.ps1 -Tag v0.1.0-rc2
```

After a `STOP`, end the wait for a build with Ctrl+C: there will be none. Each
dry run takes a number that is still free, in every line above; `v0.1.0-rc1` was
the first, on 27 December 2026. Once one is done, the lines above get the next.

This tag is made without the look at the checks on `main` that a release's tag
begins with, since it releases nothing.

It ends with a good signature for `borte-release@denyfirst.dev`. Stop there:
upload and publish nothing. Delete the draft, without `--cleanup-tag`, and the
folder. The tag stays for ever; that is the rule working.

```powershell
Set-Location ..\borte
gh release delete v0.1.0-rc2 --yes
git worktree remove ..\borte-release
```

## The release

First a pull request that names the release on the pages people paste from:
both `V=` lines of [INSTALL.md](INSTALL.md) and that of [VERIFY.md](VERIFY.md), and
what they say about there being none. The tag check refuses a release whose
own pages name another one, or none, and a refused tag exists for ever. A dry
run's tag may stand on any. Between that merge and the publish, the lines on
`main` print `STOP`: there is nothing to download yet.

```powershell
git checkout main
git pull

# Every line here has to say V=v0.1.0. Another number is a stop.
Select-String -Path docs\INSTALL.md, docs\VERIFY.md -Pattern '^V=' | ForEach-Object { $_.Line }

# Asks today's question of this commit: does it hold a known vulnerability?
gh workflow run security-watch.yml

# Nothing may be waiting. Any output here is a stop.
gh pr list --state open

# The commit this will release.
git log --oneline -1
```

Then the tag. It is made only where every check on this commit is green: CI and
CodeQL after the merge, and the scan started above. The statement waits for the
ones still running, up to forty minutes, and says which one is not green. It is
pushed only from this repository, and only on the commit GitHub's `main` is on
at that moment. The `main` here is not asked: a commit made on it by mistake is
on no branch of GitHub, and `git pull` does not say so. A tag that is there
already is a stop: cut the next number.

```powershell
if ("$(git -c 'alias.checks=!sh scripts/main-checks.sh' checks HEAD)" -ceq 'green') {
git tag -s v0.1.0 -m "borte v0.1.0"
} else { Write-Host 'STOP: a check on main is not green, or gave no answer; no tag was made' }
if ("$(git remote get-url --push --all origin)" -notmatch '^(https://github\.com/|git@github\.com:|ssh://git@github\.com/)denyfirst/borte(\.git)?$') {
Write-Host "STOP: this is not borte's repository; nothing was pushed. Take the tag away here: git tag -d v0.1.0"
} elseif ("$(git ls-remote origin refs/heads/main)" -cne "$(git rev-parse 'v0.1.0^{commit}')`trefs/heads/main") {
Write-Host "STOP: v0.1.0 is not on the commit GitHub's main is on; nothing was pushed. Take the tag away here: git tag -d v0.1.0"
} else { git push origin v0.1.0 }
do { Start-Sleep 5; $id = gh run list --workflow=build-release.yml --limit 1 --branch v0.1.0 --json databaseId --jq '.[].databaseId' } until ($id)
gh run watch $id
```

After a `STOP`, end the wait with Ctrl+C. Where it says that a check is not
green, open what it names. A fault is fixed first, in a pull request. A run that
failed for a reason that is not this code, such as a download that never came,
is run again, and the lines are pasted again: the newest answer counts. Two do
not hold a release up: `Known vulnerabilities in the newest release`, since this
release is its cure, and the weekly look at pinned versions.

The run can wait in GitHub's queue for several minutes, with one job listed and
no steps. That is no error: do not push the tag again, and do not cancel the
run.

The workflow builds the archives, runs `go vet`, the tests and `govulncheck`
on the tagged source, writes `SHA256SUMS` and `BUILD`, and leaves a draft
nobody else can see. Check that both of its gates ran:

```powershell
gh run view $id --log | Select-String "Refuse to stage"
```

If it stopped because a pull request was open against `main`, read which one:

- **One this release needs:** merge it, then cut the next number. The tag
  holds none of it.
- **One it does not need:** close it if nobody wants it, and start the build
  by hand. A build started by hand passes over that one check.

```powershell
gh workflow run build-release.yml -f tag=v0.1.0
```

### Sign

In a folder of its own, beside the one you work in:

```powershell
git worktree add --detach ..\borte-release v0.1.0
Set-Location ..\borte-release
powershell.exe -ExecutionPolicy Bypass -File .\scripts\release.ps1 -Tag v0.1.0
```

A folder somebody works in gathers files git ignores, such as old builds, and
the script refuses it. This one holds the tag and nothing else.

The script checks the tag, reads `SHA256SUMS` line by line against the draft,
reads `BUILD`, builds both archives again and compares, every time. Expect
every file to match, on Windows too. Anything it refuses is a stop: it says
why and signs nothing. Do not work around it.

### Publish

Still in `..\borte-release`, write `NOTES.md`, in UTF-8 without a byte-order
mark: what changed, what somebody who upgrades has to do, and how to verify
the release. Then paste this whole:

```powershell
$dir = 'dist\v0.1.0'; $sig = 'dist\v0.1.0\SHA256SUMS.sig'; $got = Join-Path $env:TEMP ('release-' + [guid]::NewGuid())
if (-not (Test-Path NOTES.md)) { Write-Host 'STOP: NOTES.md does not exist; nothing was uploaded' } elseif (Test-Path $sig) {
gh release upload v0.1.0 dist\v0.1.0\SHA256SUMS.sig --clobber
gh release edit v0.1.0 --notes-file NOTES.md
$body = (gh release view v0.1.0 --json body --jq .body) -join "`n"
$noted = ($body.Length -gt 0) -and ($body -notmatch 'no signature yet')
gh release download v0.1.0 --dir $got
$mine = @(Get-ChildItem -Force -File $dir | ForEach-Object { $_.Name + ' ' + (Get-FileHash $_.FullName).Hash } | Sort-Object) -join "`n"
$theirs = @(Get-ChildItem -Force -File $got -ErrorAction SilentlyContinue | ForEach-Object { $_.Name + ' ' + (Get-FileHash $_.FullName).Hash } | Sort-Object) -join "`n"
$ok = ($mine -match 'SHA256SUMS\.sig ') -and ($theirs -ceq $mine)
Remove-Item -Recurse -Force $got -ErrorAction SilentlyContinue
if ($ok -and $noted) {
gh release edit v0.1.0 --draft=false
Remove-Item NOTES.md
} elseif (-not $noted) { Write-Host 'STOP: the notes are not on the release; it stays a draft' } else { Write-Host 'STOP: the draft does not hold exactly the files release.ps1 checked and signed; it stays a draft' }
} else { Write-Host "STOP: $sig does not exist, so release.ps1 signed nothing; nothing was uploaded" }
```

Until it is published a draft can still change, so the block downloads the
whole draft once more. It publishes only if every file is, by name and hash,
what `release.ps1` left in `dist\v0.1.0`, with nothing missing and nothing
added, and only under the notes that were written.

It is one statement: PowerShell reads it to its last brace before it runs any
of it, so nothing that fails is followed by the publish. That holds while
every `elseif` and `else` stays on the line its brace closes. On a line of its
own it would run as a command that does not exist.

### Reproduce

Publishing starts `reproduce.yml`. It checks the tag, the signature and the
list, builds the release once more and compares. Nobody is told of a release,
and no server gets it, before that run is green:

```powershell
do { Start-Sleep 5; $id = gh run list --workflow=reproduce.yml --limit 1 --branch v0.1.0 --json databaseId --jq '.[].databaseId' } until ($id)
gh run watch $id
```

Then the folder can go:

```powershell
Set-Location ..\borte
git worktree remove ..\borte-release
```

`Permission denied` means that a window is still open in that folder. Close
it, and delete the empty folder that is left.

Last, look at the release as a stranger would, from an empty folder, with what
[VERIFY.md](VERIFY.md) says, and read the notes on its page.

**If something is wrong after publishing,** make the next number. A published
release and its tag never change.

## What CI tries

CI runs these on every pull request, so that a mistake in one of them does not
wait for the day of a release:

| Script | What it tries |
|---|---|
| `scripts/test-reproducible-build.sh` | Two builds of one commit are the same bytes, the second under other Go settings. Another job builds the same on Windows |
| `scripts/test-build-settings.sh` | The build takes no Go setting of the machine's that says what is built, or whether what it fetches is checked |
| `scripts/test-main-checks.sh` | The look at the checks on `main`, the issue it keeps, and the statement above that makes a release's tag |
| `scripts/test-release-tag.sh` | The tag check, against every kind of tag it has to refuse |
| `scripts/test-release-list.sh` | The list check, against every way a list or a draft can be wrong |
| `scripts/test-release-script.sh` | `release.ps1` itself, with throwaway keys and a stand-in for GitHub, and the lines above that sign in a folder of their own |
| `scripts/test-tag-push.sh` | Both statements above that push a tag, from this repository and from others |
| `scripts/test-publish-block.sh` | The block above that publishes, against a draft in every state |
| `scripts/test-install-lines.sh` | The lines of [INSTALL.md](INSTALL.md) and [VERIFY.md](VERIFY.md), against a good release and every wrong one |

`TestTheReleaseWorkflowsRunOnlyWhatTheyMust` reads what cannot be run there,
the workflows themselves.
