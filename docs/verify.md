# Checking a download

**A manipulated copy of this program gets your key.** So check the file before you start it.

Releases carry `SHA256SUMS` and a build attestation. The checksum alone only detects a broken download. The
attestation shows that the release workflow of this repository built the file from that tag; it does not show that the
source is good.

## Before every start: run-verified.sh

On Linux and macOS, start the program only through [`packaging/run-verified.sh`](../packaging/run-verified.sh). Keep the
script from a checkout you have read. It checks the attestation before every start and refuses to start anything else:

```sh
run-verified.sh v1.0.0 ~/Downloads/firmware-signer_linux_amd64 ui
```

It uses `gh`, or cosign if `FIRMWARE_SIGNER_BUNDLE` names the bundle file.

## Updating

`firmware-signer ui` says when there is a newer release, unless it runs with `-no-self-check` or is not an unchanged
release itself. Nothing is installed by itself: an update that nobody looked at
would carry a bad release to every signing key. Once the installed program is checked, it can check the next one:

```sh
firmware-signer update
```

It exists since v0.1.1; get that version by hand. It loads the release, makes the check below with `gh` or cosign, and
refuses anything that does not continue the source of the installed version. Then it links the changes and asks. **Read them before you answer.** The version before stays next to the program as
`firmware-signer.old`; to go back, move it to the old name. `-check` only looks.

With `run-verified.sh`, name the file with `-file`. Afterwards use the new tag and commit in your call, and write the
[starter](signing.md#start-it-from-the-menu) again:

```sh
run-verified.sh v1.0.0 ~/bin/firmware-signer_linux_amd64 update -file ~/bin/firmware-signer_linux_amd64
```

On a firmware server install the receiver with your configuration management instead, with a fixed version and checksum.

The list of manifests is part of your configuration, so an update does not change it, see
[configuration](configuration.md#manifests-of-your-community).

## By hand, or on Windows

With the GitHub CLI (`gh auth login` once):

```sh
gh attestation verify firmware-signer_linux_amd64 --repo freifunkMUC/firmware-signer \
  --signer-workflow freifunkMUC/firmware-signer/.github/workflows/release.yml \
  --source-ref refs/tags/v1.0.0 --deny-self-hosted-runners
```

With cosign and no GitHub account, using `firmware-signer.sigstore.json` from the release:

```sh
cosign verify-blob-attestation --bundle firmware-signer.sigstore.json --new-bundle-format --type slsaprovenance1 \
  --certificate-identity https://github.com/freifunkMUC/firmware-signer/.github/workflows/release.yml@refs/tags/v1.0.0 \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com firmware-signer_linux_amd64
```

## First start on macOS and Windows

The programs are not signed with a certificate of Apple or Microsoft, so both systems warn about them. **Check the
attestation first**, then allow this one file:

- macOS: `xattr -d com.apple.quarantine firmware-signer_darwin_arm64 && chmod +x firmware-signer_darwin_arm64`
  (`amd64` for Intel)
- Windows, in PowerShell: `Unblock-File firmware-signer_windows_amd64.exe`

The program runs in a terminal, a double click on the file only shows its help. For clicking there is
[the starter](signing.md#start-it-from-the-menu).

## Which source?

A tag is only a name: whoever may push tags can point one at other source. Name the commit you have looked at as well,
`run-verified.sh v1.0.0@<full commit hash> …`, or add `--source-digest <commit>` to the `gh` command.

Without trusting GitHub's build: the builds are reproducible. Check out the tag in a clean clone, run
`packaging/build.sh` and compare `dist/SHA256SUMS`.

## What the program says about itself

`firmware-signer ui` compares itself with the checksums of its release on GitHub when it starts (`-no-self-check` turns
that off, `firmware-signer self-check` prints the result). **This only finds accidents, local builds and damaged files.** A
manipulated program can claim whatever it likes.
