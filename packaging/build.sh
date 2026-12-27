#!/usr/bin/env bash
# Builds the release binaries. The same commit and tag give the same bytes.
set -euo pipefail
cd "$(dirname "$0")/.."
out=${1:-dist}

# Go stamps a changed tree into the binaries, they would not match the release.
[ -z "$(git status --porcelain)" ] || { echo "build: the working tree has changes" >&2; exit 1; }
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT

# Exactly the toolchain of go.mod, and nothing from the caller's Go settings.
GOTOOLCHAIN=$(awk '$1 == "toolchain" { print $2 }' go.mod)
unset GONOPROXY GONOSUMDB GOPRIVATE GOINSECURE GOAUTH
export GOPROXY=https://proxy.golang.org GOSUMDB=sum.golang.org
export GOTOOLCHAIN GOENV=off GOFLAGS='' GOWORK=off GOEXPERIMENT='' CGO_ENABLED=0 GOAMD64=v1 GOARM64=v8.0

for target in linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64; do
  os=${target%/*} arch=${target#*/} ext=
  [ "$os" = windows ] && ext=.exe
  GOOS=$os GOARCH=$arch go build -trimpath -buildvcs=true \
    -o "$work/firmware-signer_${os}_${arch}${ext}" ./cmd/firmware-signer
done
for f in "$work"/firmware-signer_*; do
  info=$(go version -m "$f")
  [[ $info == *vcs.modified=false* ]] || { echo "build: $f is not from a clean tree" >&2; exit 1; }
done
(cd "$work" && sha256sum firmware-signer_* >SHA256SUMS)
mkdir -p "$out"
rm -f "$out"/firmware-signer_* "$out"/SHA256SUMS
cp "$work"/* "$out"/
