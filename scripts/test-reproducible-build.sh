#!/usr/bin/env bash
# Runs the release's own build script twice on the committed source and
# requires the same bytes (ADR 0013): in two folders, each with an empty
# cache, the second with the Go settings a maintainer's machine might carry
# and a go.work above the checkout. A second copy of the build command here
# would be a second answer to what a release hashes to, so there is none.
#
#   bash scripts/test-reproducible-build.sh OUTPUT_DIR
#
# The first build stays in OUTPUT_DIR, for the tests that need a release. It
# signs, tags and publishes nothing.
set -euo pipefail

keep=${1:?usage: test-reproducible-build.sh OUTPUT_DIR}
if [[ "$(uname -s)" != Linux || "$(uname -m)" != x86_64 || -e "$keep" ]]; then
  echo "It needs Linux on amd64 and an output folder that is not there yet" >&2
  exit 1
fi
cd "$(git rev-parse --show-toplevel)"
git diff --quiet
git diff --cached --quiet
commit="$(git rev-parse --verify HEAD)"

proof="$(mktemp -d)"
trap 'rm -rf -- "$proof"' EXIT

# The toolchain and the modules first: the builds may fetch nothing.
root="$(GOTOOLCHAIN="go$(sed -n 's/^go //p' go.mod)" go env GOROOT)"
modules="$(go env GOMODCACHE)"
go mod download
git archive --format=tar "$commit" >"$proof/source.tar"

build() { # $1 which build it is
  mkdir -p "$proof/$1/source" "$proof/$1/cache"
  tar -xf "$proof/source.tar" -C "$proof/$1/source"
  (
    cd "$proof/$1/source"
    export PATH="${root}/bin:${PATH}" GOPROXY=off GOSUMDB=off
    export GOCACHE="$proof/$1/cache" GOMODCACHE="$modules"
    if [[ "$1" == second ]]; then
      # Each of these changes the bytes, or breaks the build, if the script
      # lets it through. Go 1.21.0 stands for any Go but go.mod's.
      mkdir -p "$proof/config/go"
      printf 'GOARM64=v9.0\nGOFIPS140=latest\n' >"$proof/config/go/env"
      printf 'go 1.21\n' >"$proof/second/go.work"
      unset GOENV GOWORK
      export XDG_CONFIG_HOME="$proof/config" GOAMD64=v3 GOARM64=v9.0 GOFIPS140=latest
      export GOEXPERIMENT=cgocheck2 GOTOOLCHAIN=go1.21.0 CGO_ENABLED=1 GOFLAGS=-gcflags=-l GOOS=plan9
    fi
    bash scripts/build.sh v0.0.0-ci ../output >/dev/null
  )
}
# Side by side: neither reads what the other writes.
build first &
first=$!
build second &
second=$!
wait "$first"
wait "$second"

compare() {
  local name
  if [[ "$(ls -A "$proof/first/output")" != "$(ls -A "$proof/second/output")" ]]; then
    echo "The two builds made different sets of files" >&2
    return 1
  fi
  for name in $(ls -A "$proof/first/output"); do
    if ! cmp -s -- "$proof/first/output/$name" "$proof/second/output/$name"; then
      echo "The two builds differ: $name" >&2
      return 1
    fi
  done
}
compare

want="borte_v0.0.0-ci_linux_amd64.tar.gz borte_v0.0.0-ci_linux_arm64.tar.gz"
if [[ "$(ls -A "$proof/first/output" | tr '\n' ' ')" != "$want " ]]; then
  echo "The build did not make the release's two archives and nothing else" >&2
  exit 1
fi

# The comparison itself, tried both ways: one byte more and a file missing.
other="$proof/second/output/borte_v0.0.0-ci_linux_amd64.tar.gz"
cp "$other" "$proof/kept"
printf '\000' >>"$other"
if compare 2>/dev/null; then
  echo "A changed file passed the comparison" >&2
  exit 1
fi
rm "$other"
if compare 2>/dev/null; then
  echo "A missing file passed the comparison" >&2
  exit 1
fi
mv "$proof/kept" "$other"
compare

# A program out of the archive says which release it is, as anybody and before
# it asks for root.
tar -xzf "$proof/first/output/borte_v0.0.0-ci_linux_amd64.tar.gz" -C "$proof"
for program in borte borte-certd borte-log borte-lookup borte-netd borte-notice borte-proxy borte-updates borted; do
  if [[ "$("$proof/bin/$program" --version)" != "$program v0.0.0-ci" ]]; then
    echo "$program does not say which release it is" >&2
    exit 1
  fi
done

cp -R "$proof/first/output" "$keep"
echo "Two builds of ${commit} by scripts/build.sh are the same. Nothing was released."
