# Signing firmware

## How Gluon uses signatures

A router looks for updates in a *manifest*, a text file that lists the image and checksum for every model. Below a line
`---` follow the signatures. The router installs an update only if enough of the keys built into its current firmware have
signed the manifest: `good_signatures` in `site.conf` says how many, `pubkeys` which ones. See
[Gluon's documentation of the autoupdater](https://gluon.readthedocs.io/en/latest/features/autoupdater.html).

So your signature says: *I want every router of this branch to run these images.*

## Your key

You need a key made with `ecdsautils` (package `ecdsautils` in Debian and Ubuntu, otherwise
[from source](https://github.com/freifunk-gluon/ecdsautils)). If you already sign with Gluon's `contrib/sign.sh`, use the
same key file, for example `~/.ecdsa/id_y25519`.

A new key:

```sh
( umask 077; mkdir -p ~/.ecdsa; set -C; ecdsautil generate-key > ~/.ecdsa/id_y25519 )
ecdsautil show-key < ~/.ecdsa/id_y25519
```

The first command writes the secret and refuses to overwrite one that exists. The second prints the public key. Send
only the public key, with your name, to whoever maintains `site.conf`, and confirm it by phone or in person: whoever can
swap it on the way signs in your place.

- The file must be readable by you only, otherwise the tool refuses it. On Linux and macOS that is `chmod 600`. On Windows a
  file in your own user directory is fine; if not, the tool shows the command that fixes it.
- `ecdsautils` does not run on Windows itself. Make the key in WSL and move it to your Windows user directory.
- Keep a copy offline. A lost key can only be replaced by a new firmware release.
- Your key counts for a router only after that router runs a firmware that contains your public key.
- To keep the key in a password manager, use [`key_command`](configuration.md#your-key).

### Not the other "signing keys"

Gluon's *Getting Started* has a section
[Signing keys](https://gluon.readthedocs.io/en/latest/user/getting_started.html#signing-keys). Those are different keys:

| | manifest keys (this tool) | build keys |
|-|---------------------------|------------|
| belong to | a person | the build |
| made by | you, with `ecdsautil` | OpenWrt, during the first build |
| file | for example `~/.ecdsa/id_y25519` | `openwrt/private-key.pem`, `openwrt/key-build` |
| sign | the manifest: which images routers install | the package repository: which modules can be installed later |
| listed in | `site.conf`, `pubkeys` | the image, for example `/etc/apk/keys` |

This tool never needs the build keys. Whoever builds your firmware should keep them and reuse them for the next release,
and guard them as well.

## Sign a release

1. `firmware-signer ui` opens your browser and prints a code. Enter the code there. If no browser opens, use the address
   above the code. Both are new at every start.
2. The overview shows what waits for your signature. Pick a release.

   ![Overview](images/ffmuc-overview.png)

3. Look at the review page, see [below](#what-to-look-at).

   ![Review of a release](images/ffmuc-review.png)

4. Confirm. The tool signs exactly the manifest you saw, adds the signature on every server, reads it back and checks it.

   ![Result](images/result.png)

If a server cannot be reached, press "Retry" later. If your servers only offer plain downloads, the page shows the
line to add. Send it to somebody who can edit the manifest, then press "Check again". The line is not secret, and it is
worth nothing for any other manifest.

End the program with "Quit" or Ctrl+C when you are done.

## Start it from the menu

`firmware-signer launcher` adds "Firmware Signer" to the application menu (macOS: to `~/Applications`). It opens a
terminal, because the code is shown there and nowhere else. Run it again after moving the program.

Better, on Linux and macOS: let the starter [check the program](verify.md) every time. Use full paths, and run it again for
each new version:

```sh
firmware-signer launcher /home/alice/bin/run-verified.sh v1.0.0 /home/alice/.local/bin/firmware-signer ui
```

To remove it, delete the files it names.

## A new version of the program

The overview says when there is one. See [updating](verify.md#updating).

## What to look at

- **The checksums, against a build you trust.** This is the only check of the images themselves. Build the same
  tag yourself or ask somebody who did. If nobody compares, ten signatures are worth no more than one.
- **Branch and version.** Is this the release you talked about, for the right branch?
- **Changes.** Removed models get no update any more. New ones should be expected.
- **The Gluon version.** With a `source_repo` the review names it, if `Makefile` or `site.mk` set `GLUON_GIT_REF`, and says
  so if it changed. Is that the version you expect in this release?
- **Red warnings.** Different signers, fewer signatures needed, another update server, another default branch, a changed `Makefile` or other
  images under a known version are what somebody has to change to take over your routers. Ask the other signers outside of
  the repository, by phone or in a chat you know, before you confirm.

A manifest may mix versions, for example an older release for older hardware. Each group of models is then compared
with the version it had before.

If your configuration names manifests of several lines with the same branch names, they are not compared with each other. Without an
earlier release of the same line the page says that there is nothing to compare with.

## On the command line

`firmware-signer status` lists missing signatures, for all releases and per person. It needs no key. The exit code is 0
if nothing is missing, 1 if signatures are missing and 2 after an error; `-json` is for scripts.

## Questions

**Does this replace `contrib/sign.sh`?** It creates the same signatures and both can be mixed in one manifest.

**A signature is not counted.** The key must be in `pubkeys` of that branch, in the `site.conf` you configured. If the
manifest was changed or uploaded again after signing, all earlier signatures are void.

**Can I take a signature back?** No. Remove the manifest from the servers at once and publish a newer release. Whoever
copied the signed manifest still has it.

**My key was stolen.** Tell the other signers at once. Then publish a release without that key in `site.conf`, signed by
the others. Routers accept the old key until they run it.
