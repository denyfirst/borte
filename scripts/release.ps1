<#
.SYNOPSIS
    Checks a release that was built in public, rebuilds it here and signs it.

.DESCRIPTION
    The archives are not built here. A workflow builds them from the tagged
    source on a machine the maintainer does not control, in a log anyone can
    read. This downloads that result, checks it and signs its list of hashes.

    A signature says who made a release. It does not say that the release
    comes from the source. Were one machine to build and sign, whoever took it
    over could sign programs that do not match the source, and nothing would
    show it. So the workflow builds and cannot sign, and this machine signs
    only what it can build again itself, byte for byte. reproduce.yml builds
    every release once more, in public.

    Before it signs, it always:
      - checks the tag: signed by a key in the default branch's
        .github/commit-signers, on the default branch, named as it was made;
      - reads the list line by line against the draft's files;
      - rebuilds every file from the tag and compares.

    It runs only the tag's own files. The default branch is read as data, for
    its signers and its history: a commit merged after the tag must not run on
    the machine that holds the key.

    It needs the tag checked out, with nothing changed or added, and bash (Git
    for Windows has one).

.PARAMETER Tag
    The release to sign, such as v0.1.0, or a candidate, such as v0.1.0-rc1.

.PARAMETER SigningKey
    The private key that signs releases. It is not the key that signs commits
    and tags: losing one must not cost the other.

.PARAMETER Compare
    Accepted, and changes nothing: the comparison always runs.

.EXAMPLE
    powershell.exe -ExecutionPolicy Bypass -File .\scripts\release.ps1 -Tag v0.1.0

    Windows refuses to run script files by default. This runs one in a child
    process and leaves the machine's own policy as it is.

.NOTES
    The whole procedure, with the dry run that comes before a first release
    and after any change to this script, is docs/RELEASING.md. Why it is so is
    docs/adr/0013-releases.md.
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidatePattern('^v\d+\.\d+\.\d+(-rc\d+)?$')]
    [string]$Tag,

    [string]$SigningKey = "$env:USERPROFILE\.ssh\id_ed25519_denyfirst_release",

    [string]$Identity = 'releases@denyfirst.dev',

    [switch]$Compare
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

# What the signature is for. The same key signs other Denyfirst products, so
# Borte's lists are signed for Borte alone. Fixed, not a parameter: a list
# signed for anything else is one no install takes.
$Namespace = 'borte-release@denyfirst.dev'

$repoRoot = Split-Path -Parent $PSScriptRoot
Push-Location $repoRoot

try {
    # Emptied before anything can stop this script, and kept by tag. A run
    # that stops early then leaves nothing to upload, and a signature made for
    # another tag is not where the upload looks.
    $distRoot = Join-Path $repoRoot 'dist'
    if (Test-Path $distRoot) { Remove-Item -Recurse -Force $distRoot }
    $dist = Join-Path $distRoot $Tag

    if (-not (Test-Path $SigningKey)) {
        throw "No signing key at $SigningKey."
    }

    # for-each-ref says nothing where there is none. rev-list writes an error
    # then, and under 'Stop' that ends the script before it can say what to do.
    if (-not (git for-each-ref "refs/tags/$Tag")) {
        throw "There is no tag $Tag here. docs/RELEASING.md says how to make and push one."
    }
    $tagged = "$(git rev-list -n 1 "refs/tags/$Tag")".Trim()

    # -- The checkout, bash and the tag, before anything is downloaded --------
    #
    # The checks and the rebuild below are read from this checkout, so it has
    # to hold the tag and nothing else. git diff is not enough: it does not
    # see a file somebody added, and the build compiles one all the same. Nor
    # is git status alone: it says nothing of a file .gitignore hides, or of a
    # changed one that git update-index --assume-unchanged or --skip-worktree
    # was used on. Those two marks are kept in git's index, so it asks with an
    # index of its own, made from the tag, which has none and makes git read
    # every file. Only the two folders this script writes may lie here. It asks
    # again just before the rebuild, after every check has run.
    $itsOwn = '^!! (dist|dist-local)/$'
    function Assert-TagCheckout([string]$when) {
        $index = Join-Path ([System.IO.Path]::GetTempPath()) "borte-index-$([System.IO.Path]::GetRandomFileName())"
        $env:GIT_INDEX_FILE = $index
        try {
            git read-tree HEAD
            # With no index at all git would call every file new, and the count
            # below would stop this too.
            if ($LASTEXITCODE -ne 0) { throw "git could not list the files of $Tag $($when). Nothing was signed." }
            $changes = @(git -c core.fsmonitor=false status --porcelain --untracked-files=all --ignored=matching)
            if ($LASTEXITCODE -ne 0) { throw "git status could not read the checkout $($when). Nothing was signed." }
        }
        finally {
            Remove-Item Env:GIT_INDEX_FILE
            Remove-Item -Force $index -ErrorAction SilentlyContinue
        }
        $changes = @($changes | Where-Object { $_ -cnotmatch $itsOwn })
        if ($changes.Count -gt 0) {
            throw "The checkout of $Tag has changes $($when):`n  $($changes -join "`n  ")`nThe checks and the build are read from it, so it has to hold the tag and nothing else. A line with !! is a file git ignores and the build may not. Sign in a folder of its own, as docs/RELEASING.md says. Nothing was signed."
        }
    }

    # cmd, used below for its redirection, looks for a program in the current
    # folder before it looks on PATH, and the current folder is the checkout.
    $env:NoDefaultCurrentDirectoryInExePath = '1'

    $head = (git rev-parse HEAD).Trim()
    if ($head -ne $tagged) {
        throw "HEAD is $head but $Tag points at $tagged. Sign in a folder that holds the tag and nothing else:`n  git worktree add --detach ..\borte-release $Tag`n  Set-Location ..\borte-release`nNothing was signed."
    }
    Assert-TagCheckout 'before anything runs'

    # Git for Windows has a bash and puts only its cmd folder on PATH, so an
    # ordinary PowerShell window does not find it.
    $bash = Get-Command bash -ErrorAction SilentlyContinue
    if (-not $bash) {
        foreach ($candidate in @(
                "$env:ProgramFiles\Git\bin\bash.exe",
                "${env:ProgramFiles(x86)}\Git\bin\bash.exe",
                "$env:LOCALAPPDATA\Programs\Git\bin\bash.exe")) {
            if (Test-Path $candidate) {
                $bash = Get-Command $candidate
                Write-Host "  bash is not on PATH; using $candidate" -ForegroundColor DarkGray
                break
            }
        }
    }
    if (-not $bash) {
        throw 'This script needs bash, to check the tag and the list and to run scripts/build.sh. None is on PATH or where Git for Windows installs one. Nothing was signed.'
    }

    # The tag's own copy of the check, from this checkout. The default branch
    # is fetched for its signers and its history, which the check reads as
    # data, and by its full name: "main" alone would fetch a tag of that name
    # if the server had one, and leave origin/main where it was.
    Write-Host 'Checking the tag' -ForegroundColor Cyan
    git fetch --quiet --no-tags origin '+refs/heads/main:refs/remotes/origin/main'
    if ($LASTEXITCODE -ne 0) { throw "Could not fetch the default branch to check $Tag against. Nothing was signed." }
    & $bash.Source scripts/check-release-tag.sh $Tag refs/remotes/origin/main
    if ($LASTEXITCODE -ne 0) { throw "$Tag is not a tag this script signs for, as said above. Nothing was signed." }

    # -- What the workflow built ----------------------------------------------
    #
    # It waits in a draft release, which nobody but the maintainer sees.

    Write-Host "Downloading the draft release for $Tag" -ForegroundColor Cyan

    New-Item -ItemType Directory -Path $dist -Force | Out-Null
    gh release download $Tag --dir $dist --clobber
    if ($LASTEXITCODE -ne 0) {
        # A download can fail with the release right there. Ask before saying
        # that there is none. try/catch, because under 'Stop' what a program
        # writes to its error stream throws.
        $exists = $false
        try {
            $null = gh release view $Tag --json tagName 2>$null
            $exists = ($LASTEXITCODE -eq 0)
        } catch {
            $exists = $false
        }
        if ($exists) {
            throw "The release for $Tag is there, but downloading it failed, usually a dropped connection. Run this script again."
        }
        throw "No release found for $Tag. Push the tag and wait for build-release.yml, or start it with:`n  gh workflow run build-release.yml -f tag=$Tag"
    }

    $published = Join-Path $dist 'SHA256SUMS.sig'
    if (Test-Path $published) {
        Write-Warning 'This release carries a signature already. Signing again replaces it.'
        # Removed now, so the only signature this folder can hold is one this
        # run made.
        Remove-Item -Force $published
    }

    $checksums = Join-Path $dist 'SHA256SUMS'
    $buildInfo = Join-Path $dist 'BUILD'
    if (-not (Test-Path $checksums)) { throw 'The draft has no SHA256SUMS. Nothing was signed.' }
    if (-not (Test-Path $buildInfo)) { throw 'The draft has no BUILD record. Nothing was signed.' }

    # -- Check what is about to be signed -------------------------------------
    #
    # The list first, line by line, against every file in the draft: nothing
    # skipped or trimmed, nothing listed twice, nothing in the draft off the
    # list, every file there with its hash. It also holds BUILD, which nothing
    # rebuilds, to the eight lines the workflow writes; only after that is it
    # printed here and read by field. reproduce.yml runs the same script.
    Write-Host "`nChecking the list against the draft's files" -ForegroundColor Cyan
    & $bash.Source scripts/check-release-list.sh "dist/$Tag" $Tag
    if ($LASTEXITCODE -ne 0) { throw "The draft's list does not say exactly what the draft holds, as said above. Nothing was signed." }

    Write-Host "`nBuild record" -ForegroundColor Cyan
    Get-Content $buildInfo | ForEach-Object { Write-Host "  $_" -ForegroundColor DarkGray }

    function Read-BuildField([string]$name) {
        $match = Select-String -Path $buildInfo -Pattern "^$name\s+(\S+)"
        if (-not $match) {
            throw "The build record has no '$name' field. Nothing was signed."
        }
        return $match.Matches.Groups[1].Value
    }

    $recordedCommit = Read-BuildField 'commit'
    if ($recordedCommit -ne $tagged) {
        throw "The build records commit $recordedCommit but $Tag points at $tagged. Nothing was signed."
    }

    # The commit says the workflow built the right source. How it built it is
    # in scripts/build.sh, which decides the bytes too, so the record has to
    # name the tag's own copy, and no other is taken.
    $recordedScript = Read-BuildField 'buildscript'

    function Get-BlobSha256([string]$rev) {
        # Through a file and cmd's redirection. PowerShell's own pipeline
        # decodes and encodes text, which would change the bytes.
        $temporary = [System.IO.Path]::GetTempFileName()
        try {
            cmd /c "git show `"$rev`" > `"$temporary`" 2>nul" | Out-Null
            if ($LASTEXITCODE -ne 0) { return $null }
            if ((Get-Item $temporary).Length -eq 0) { return $null }
            return (Get-FileHash -Algorithm SHA256 $temporary).Hash.ToLower()
        }
        finally {
            Remove-Item $temporary -ErrorAction SilentlyContinue
        }
    }

    $scriptRev = "${Tag}:scripts/build.sh"
    $tagScript = Get-BlobSha256 $scriptRev
    if (-not $tagScript -or $tagScript -ne $recordedScript) {
        throw @"
The release was not built by $Tag's own scripts/build.sh.

  recorded in BUILD: $recordedScript
  the tag's script:  $(if ($tagScript) { $tagScript } else { 'absent' })

That script decides the bytes, so a release built another way is one nobody
can account for. Nothing was signed.
"@
    }
    Write-Host "  build script matches the tag's" -ForegroundColor DarkGray

    # -- Rebuild and compare, always ------------------------------------------

    Assert-TagCheckout 'after the checks, before the rebuild'

    Write-Host "`nRebuilding locally to compare" -ForegroundColor Cyan

    $local = Join-Path $repoRoot 'dist-local'
    if (Test-Path $local) { Remove-Item -Recurse -Force $local }
    New-Item -ItemType Directory -Path $local | Out-Null

    $buildScript = Join-Path ([System.IO.Path]::GetTempPath()) "borte-build-$([System.IO.Path]::GetRandomFileName()).sh"
    try {
        cmd /c "git show `"$scriptRev`" > `"$buildScript`" 2>nul" | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "Could not read $scriptRev. Nothing was signed." }

        # Hashed again: the check above says the tag holds that script, this
        # one that the bytes about to run are it.
        $extracted = (Get-FileHash -Algorithm SHA256 $buildScript).Hash.ToLower()
        if ($extracted -ne $recordedScript) {
            throw "The extracted build script hashes $extracted, not the $recordedScript in BUILD. Nothing was signed."
        }

        & $bash.Source $buildScript $Tag 'dist-local'
        if ($LASTEXITCODE -ne 0) { throw 'The local rebuild failed. Nothing was signed.' }
    }
    finally {
        Remove-Item $buildScript -ErrorAction SilentlyContinue
    }

    # By name, not only by number: which file differs says where to look.
    $same = 0; $different = @()
    Get-ChildItem $local -File | ForEach-Object {
        $theirs = Join-Path $dist $_.Name
        if (-not (Test-Path $theirs)) { $different += "$($_.Name) (not in the release)"; return }
        $mine = (Get-FileHash -Algorithm SHA256 $_.FullName).Hash.ToLower()
        if ($mine -eq (Get-FileHash -Algorithm SHA256 $theirs).Hash.ToLower()) { $same++ }
        else { $different += $_.Name }
    }

    # And the other way round: everything the list names was rebuilt here,
    # but for BUILD, which is a record and is read by field above.
    $rebuilt = @(Get-ChildItem $local -File | ForEach-Object { $_.Name })
    foreach ($line in Get-Content $checksums) {
        if ($line -notmatch '^[0-9a-f]{64}  (.+)$') { throw 'SHA256SUMS changed while this script read it. Nothing was signed.' }
        $name = $Matches[1]
        if ($name -ne 'BUILD' -and $rebuilt -notcontains $name) { $different += "$name (not rebuilt here)" }
    }

    Write-Host "  $same identical, $($different.Count) different" -ForegroundColor DarkGray
    foreach ($name in $different) { Write-Host "    differs: $name" -ForegroundColor Yellow }
    Remove-Item -Recurse -Force $local

    # A refusal, not a line to read: the prompt for the passphrase comes next.
    if ($different.Count -gt 0) {
        throw "$($different.Count) file(s) built here are not the release's. Compare the toolchain and goroot lines in BUILD with go version and go env GOROOT before reading this as tampering. Nothing was signed."
    }

    # -- Sign -----------------------------------------------------------------
    #
    # The list alone: one signature then covers every file, and the list is
    # the record of what was released.

    Write-Host "`nSigning SHA256SUMS" -ForegroundColor Cyan
    ssh-keygen -Y sign -f $SigningKey -n $Namespace $checksums
    if ($LASTEXITCODE -ne 0) {
        Remove-Item -Force "$checksums.sig" -ErrorAction SilentlyContinue
        throw 'Signing failed.'
    }

    $allowed = Join-Path $repoRoot '.allowed_signers'
    if (Test-Path $allowed) {
        Write-Host 'Verifying the signature as a user would' -ForegroundColor Cyan

        # cmd's redirection again, so the bytes checked are the bytes signed.
        cmd /c "ssh-keygen -Y verify -f `"$allowed`" -I `"$Identity`" -n `"$Namespace`" -s `"$checksums.sig`" < `"$checksums`""
        if ($LASTEXITCODE -ne 0) {
            Remove-Item -Force "$checksums.sig" -ErrorAction SilentlyContinue
            throw 'The signature did not verify against .allowed_signers. It was removed, so there is nothing to upload.'
        }
    }
    else {
        Remove-Item -Force "$checksums.sig" -ErrorAction SilentlyContinue
        throw '.allowed_signers is missing from the tag, so the signature could not be checked the way a user would. It was removed. Nothing was signed.'
    }

    Write-Host "`nSigned." -ForegroundColor Green
    Write-Host 'Publish with the block in docs/RELEASING.md, under Publish. It uploads the' -ForegroundColor Green
    Write-Host 'signature and the notes, and publishes only if the draft still holds' -ForegroundColor Green
    Write-Host "exactly the files in dist\$Tag, the ones checked and signed here." -ForegroundColor Green
}
finally {
    Pop-Location
}
