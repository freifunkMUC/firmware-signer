#!/usr/bin/env bash
# Starts firmware-signer only after checking from outside that it is the release file of the tag you name.
#
#   run-verified.sh v1.2.3@<commit> /path/to/firmware-signer_linux_amd64 ui
#
# The commit is optional but recommended: tags can be moved, a commit hash cannot.
# Uses "gh attestation verify" (needs "gh auth login"). With FIRMWARE_SIGNER_BUNDLE set to the
# firmware-signer.sigstore.json of the release it uses cosign instead.
# Keep this script from a checkout you have read, do not download it next to the program.
set -euo pipefail

repo=freifunkMUC/firmware-signer
workflow=$repo/.github/workflows/release.yml

die() {
  echo "run-verified: $*" >&2
  exit 2
}

[ $# -ge 2 ] || die "usage: run-verified.sh <tag>[@<commit>] <binary> [arguments]"
tag=$1 binary=$2
shift 2
commit=
if [[ $tag == *@* ]]; then
  commit=${tag#*@} tag=${tag%%@*}
  [[ $commit =~ ^[0-9a-f]{40}$ ]] || die "not a full commit hash: $commit"
fi
[[ $tag =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]] || die "not a release tag: $tag"
[ -f "$binary" ] || die "no such file: $binary"

# Verify and run a private copy: the original may be swapped between the two.
umask 077
dir=$(mktemp -d "${TMPDIR:-/tmp}/run-verified.XXXXXX") || die "cannot create a private directory"
trap 'rm -rf -- "$dir"' EXIT
copy=$dir/firmware-signer
cp -- "$binary" "$copy"
chmod 500 "$copy"

if [ -n "${FIRMWARE_SIGNER_BUNDLE:-}" ]; then
  command -v cosign >/dev/null || die "cosign is not installed"
  [ -f "$FIRMWARE_SIGNER_BUNDLE" ] || die "no such bundle: $FIRMWARE_SIGNER_BUNDLE"
  cosign verify-blob-attestation \
    --bundle "$FIRMWARE_SIGNER_BUNDLE" --new-bundle-format --type slsaprovenance1 \
    --certificate-identity "https://github.com/$workflow@refs/tags/$tag" \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com \
    ${commit:+--certificate-github-workflow-sha "$commit"} \
    "$copy" >&2 || die "verification failed, not starting"
else
  command -v gh >/dev/null || die "neither gh nor FIRMWARE_SIGNER_BUNDLE with cosign: cannot verify"
  gh attestation verify "$copy" --repo "$repo" --signer-workflow "$workflow" \
    --source-ref "refs/tags/$tag" --deny-self-hosted-runners \
    ${commit:+--source-digest "$commit"} >&2 || die "verification failed, not starting"
fi

# Ctrl-C is for the program. Waiting for it lets the copy be removed afterwards.
trap : INT
status=0
"$copy" "$@" || status=$?
exit "$status"
