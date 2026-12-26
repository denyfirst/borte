param([switch]$Analysis)
# Borte's local gates: Go format, module check, vet, shuffled tests, builds
# for Linux (where Borte runs) and Windows, and the check that every test the
# docs cite exists. -Analysis adds staticcheck, gosec and govulncheck, run for
# Linux and Windows as CI runs them.
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
# The browser tests drive Edge or Chrome where one is installed, unless
# BORTE_BROWSER names a browser already.
$browser = $null
if (-not $env:BORTE_BROWSER) {
    $browser = @("${env:ProgramFiles(x86)}\Microsoft\Edge\Application\msedge.exe",
        "$env:ProgramFiles\Microsoft\Edge\Application\msedge.exe",
        "$env:ProgramFiles\Google\Chrome\Application\chrome.exe") |
        Where-Object { $_ -and (Test-Path -LiteralPath $_) } | Select-Object -First 1
    if ($browser) { $env:BORTE_BROWSER = $browser }
}
Push-Location $root
try {
    $unformatted = @(gofmt -l cmd internal web)
    if ($LASTEXITCODE -ne 0 -or $unformatted.Count -ne 0) { throw "format check failed: $unformatted" }
    go mod verify
    if ($LASTEXITCODE -ne 0) { throw 'module verification failed' }
    go vet ./...
    if ($LASTEXITCODE -ne 0) { throw 'vet failed' }
    go test -shuffle=on -count=1 ./...
    if ($LASTEXITCODE -ne 0) { throw 'Go tests failed' }
    foreach ($arch in 'amd64', 'arm64') {
        $env:GOOS = 'linux'; $env:GOARCH = $arch
        try {
            go vet ./...
            if ($LASTEXITCODE -ne 0) { throw "vet for linux/$arch failed" }
            go build -trimpath ./...
            if ($LASTEXITCODE -ne 0) { throw "build for linux/$arch failed" }
        } finally { Remove-Item Env:GOOS, Env:GOARCH }
    }
    # CI fuzzes each target by name, so a name may live in one package only.
    $fuzz = @(Get-ChildItem -Path cmd, internal, web -Recurse -Filter '*_test.go' |
        Select-String -Pattern '^func (Fuzz[A-Za-z0-9_]+)\(' |
        ForEach-Object { [pscustomobject]@{ Name = $_.Matches[0].Groups[1].Value; Dir = Split-Path -Parent $_.Path } } |
        Sort-Object Name, Dir -Unique | Group-Object Name | Where-Object Count -gt 1)
    if ($fuzz.Count -ne 0) { throw "fuzz targets named in more than one package: $($fuzz.Name -join ', ')" }
    $cited = @(Select-String -Path docs/*.md, docs/adr/*.md -Pattern '`((Test|Fuzz)[A-Za-z0-9_]+)`' -AllMatches |
        ForEach-Object { $_.Matches } | ForEach-Object { $_.Groups[1].Value } | Sort-Object -Unique)
    foreach ($name in $cited) {
        $defined = Get-ChildItem -Recurse -Filter '*_test.go' | Select-String -Pattern "^func $name\(" -Quiet
        if (-not $defined) { throw "docs cite $name, which no test defines" }
    }
    if ($Analysis) {
        foreach ($platform in 'linux', 'windows') {
            $env:GOOS = $platform
            try {
                staticcheck ./cmd/... ./internal/... ./web/...
                if ($LASTEXITCODE -ne 0) { throw "staticcheck for $platform failed" }
                gosec -quiet -severity medium -confidence medium ./cmd/... ./internal/... ./web/...
                if ($LASTEXITCODE -ne 0) { throw "gosec for $platform failed" }
            } finally { Remove-Item Env:GOOS }
        }
        # The pinned Go first on the PATH, for the reason in ci.yml.
        $path = $env:PATH
        $env:PATH = "$(go env GOROOT)\bin;$path"
        try { govulncheck ./cmd/... ./internal/... ./web/... } finally { $env:PATH = $path }
        if ($LASTEXITCODE -ne 0) { throw 'govulncheck failed' }
    }
}
finally {
    Pop-Location
    if ($browser) { Remove-Item Env:BORTE_BROWSER }
}
