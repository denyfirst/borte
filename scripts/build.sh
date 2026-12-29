#!/bin/bash
# Builds what a release holds into a folder: one archive for each processor,
# with Borte's nine programs, its licence and the licence texts of everything
# else the programs contain.
#
#   bash scripts/build.sh v0.1.0 dist
#
# This is the one copy of the release's build command. build-release.yml,
# reproduce.yml, release.ps1 on the maintainer's machine and CI all run it:
# with a second copy the two drift apart, every hash differs, and the
# difference looks exactly like a release somebody changed (ADR 0013).
#
# The Go toolchain is not installed here. go.mod names its version and Go
# fetches that one.
set -euo pipefail

tag=${1:?usage: build.sh TAG OUTPUT_DIR}
out=${2:?usage: build.sh TAG OUTPUT_DIR}

# Only go.mod and go.sum say which modules are built. A go.work file in the
# checkout, or in any folder above it, would otherwise point the build at
# other copies of them.
export GOWORK=off

# Nor has this machine's own Go a say, in the environment or kept by
# `go env -w`. Each of these settings can change the bytes or stop the build,
# and the rebuild before a signature would then differ from the runner's for a
# reason that looks like tampering. The toolchain is the one go.mod names,
# also where the Go on PATH is a newer one.
export GOENV=off GOFLAGS='' GOEXPERIMENT='' GOFIPS140=off
export GOAMD64=v1 GOARM64=v8.0
unset GOOS GOARCH GOROOT GODEBUG GO111MODULE GOCACHEPROG
# What arrives is checked, whatever mirror GOPROXY names: go.sum holds the
# modules' hashes, and the public checksum database the toolchain's. These
# settings switch that database off, for everything or for a part of it.
export GOSUMDB=sum.golang.org GONOSUMDB='' GOPRIVATE='' GONOPROXY='' GOINSECURE=''
GOTOOLCHAIN="go$(sed -n 's/^go //p' go.mod | tr -d '\r')"
export GOTOOLCHAIN

mkdir -p "$out"
work="$(mktemp -d)"
trap 'rm -rf -- "$work"' EXIT

# A gate runs Linux, on these processors.
for arch in amd64 arm64; do
    mkdir "${work}/${arch}"
    # -trimpath takes this machine's folders out of the programs,
    # CGO_ENABLED=0 its C compiler, -buildvcs=false how the source was
    # fetched, and -s -w the symbols. -X links in the release's tag, so
    # `borte --version` says which release it is.
    CGO_ENABLED=0 GOOS=linux GOARCH="$arch" \
        go build -trimpath -buildvcs=false \
            -ldflags "-s -w -X github.com/denyfirst/borte/internal/version.value=${tag}" \
            -o "${work}/${arch}/" ./cmd/borte ./cmd/borte-certd ./cmd/borte-log \
            ./cmd/borte-lookup ./cmd/borte-netd ./cmd/borte-notice ./cmd/borte-proxy ./cmd/borte-updates ./cmd/borted
    # Written by a program of Borte's own: tar and gzip differ from one
    # machine to the next, and so would the bytes.
    go run ./internal/release/borte-archive -programs "${work}/${arch}" \
        -licence LICENSE -others docs/third-party/licences \
        -out "${out}/borte_${tag}_linux_${arch}.tar.gz"
done

ls -la "$out"
