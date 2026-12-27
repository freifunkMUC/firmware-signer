# firmware-signer

Sign [Gluon](https://gluon.readthedocs.io/) firmware for the autoupdater in a web interface that runs on your own device.

- **Shows what you sign:** models, versions, changes since the last release, and who has signed already.
- **Warns before a takeover:** if signers, thresholds, update servers or the default branch differ from before.
- **Puts the signature in place** on every firmware server and checks that it arrived.
- **Lists what is missing**, per release and per person, also on the command line.
- **Your private key stays on your device.** It is never sent to the browser or to a server.

![Overview of the Freifunk München stable releases: version, date, number of images, signatures and who is missing, with a Review button each. Signer names are examples.](docs/images/ffmuc-overview.png)

## Never give your key to a page

This tool never asks for your key. There is no field to upload or paste it, and its address is always your own device:
`http://fw-….localhost:…` or, on macOS, `http://127.0.0.1:…`. **A page that asks for the secret is a fake.** Before you
give a signing key to any program, also to this one: who sent you there, and did you
[check the download](docs/verify.md)?

## Quick start

You need the [GitHub CLI](https://cli.github.com/) (`gh auth login` once) and a [signing key](docs/signing.md#your-key).
The steps below load the newest [release](https://github.com/freifunkMUC/firmware-signer/releases), install it only if
the [check](docs/verify.md) passes, and set up Freifunk München. `firmware-signer init` lists the other communities;
yours is missing? [Write the configuration](docs/configuration.md) or [add it here](docs/communities.md).

**If the check fails, nothing is installed:** delete the file, do not start it, and ask your community. If `gh` does not know
`attestation`, it is too old: take the newest one from its website.

<details>
<summary><b>Linux</b></summary>

```sh
v=v0.1.3                          # the newest release
f=firmware-signer_linux_amd64     # on ARM: firmware-signer_linux_arm64
gh release download $v --repo freifunkMUC/firmware-signer --pattern $f --clobber
gh attestation verify $f --repo freifunkMUC/firmware-signer \
  --signer-workflow freifunkMUC/firmware-signer/.github/workflows/release.yml \
  --source-ref refs/tags/$v --deny-self-hosted-runners &&
  mkdir -p ~/.local/bin && install -m 755 $f ~/.local/bin/firmware-signer
```

If the shell does not find `firmware-signer`, run `export PATH="$HOME/.local/bin:$PATH"` now, and add that line to
`~/.profile` if a new terminal does not find it either.

```sh
firmware-signer init ffmuc        # prints where it expects your key
chmod 600 ~/.ecdsa/id_y25519      # your key; none yet? see "signing key" above
ln -s ~/.ecdsa/id_y25519 ~/.config/firmware-signer/secret
firmware-signer ui
```

Later: `firmware-signer update`.

</details>

<details>
<summary><b>macOS</b></summary>

```sh
v=v0.1.3                           # the newest release
f=firmware-signer_darwin_arm64     # Intel: firmware-signer_darwin_amd64
gh release download $v --repo freifunkMUC/firmware-signer --pattern $f --clobber
gh attestation verify $f --repo freifunkMUC/firmware-signer \
  --signer-workflow freifunkMUC/firmware-signer/.github/workflows/release.yml \
  --source-ref refs/tags/$v --deny-self-hosted-runners &&
  mkdir -p ~/.local/bin && install -m 755 $f ~/.local/bin/firmware-signer
```

If the shell does not find `firmware-signer`, run `export PATH="$HOME/.local/bin:$PATH"` now, and add that line to
`~/.zprofile` if a new terminal does not find it either.

```sh
firmware-signer init ffmuc         # prints where it expects your key
chmod 600 ~/.ecdsa/id_y25519       # your key; none yet? see "signing key" above
ln -s ~/.ecdsa/id_y25519 "$HOME/Library/Application Support/firmware-signer/secret"
firmware-signer ui
```

Later: `firmware-signer update`.

The program has no Apple certificate. If you loaded it with a browser, macOS blocks it: after the check, run
`xattr -d com.apple.quarantine ~/.local/bin/firmware-signer`.

</details>

<details>
<summary><b>Windows (PowerShell)</b></summary>

```powershell
$v = 'v0.1.3'   # the newest release
$f = 'firmware-signer_windows_amd64.exe'
gh release download $v --repo freifunkMUC/firmware-signer --pattern $f --clobber
gh attestation verify $f --repo freifunkMUC/firmware-signer `
  --signer-workflow freifunkMUC/firmware-signer/.github/workflows/release.yml `
  --source-ref refs/tags/$v --deny-self-hosted-runners
if ($? -and $LASTEXITCODE -eq 0) {
  Unblock-File $f   # no Microsoft certificate: allow this one file
  $dir = "$env:LOCALAPPDATA\Programs\firmware-signer"
  New-Item -ItemType Directory -Force $dir | Out-Null
  Copy-Item $f "$dir\firmware-signer.exe"
  $path = [Environment]::GetEnvironmentVariable('Path', 'User')
  if (";$path;" -notlike "*;$dir;*") {
    [Environment]::SetEnvironmentVariable('Path', "$path;$dir", 'User')
  }
}
```

Open a new terminal. Move your key to where `init` expects it, and let only yourself read it:

```powershell
firmware-signer init ffmuc
$key = "$env:APPDATA\firmware-signer\secret"
Move-Item C:\path\to\your\key $key
icacls $key /inheritance:r /grant:r "$($env:USERNAME):F"
firmware-signer ui
```

Later: `firmware-signer update`.

</details>

`ui` opens your browser: enter the code from the terminal. Pick a release, compare it with a build you trust, confirm.
The [guide for signers](docs/signing.md) explains each step and what to look at before you sign. `update` asks before it
installs anything ([how it checks](docs/verify.md#updating)). On Linux and macOS you can also have
[every start checked](docs/verify.md#before-every-start-run-verifiedsh).

## What you see before you sign

![Review of a Freifunk München stable release: version, branch, date, models, who has signed, the manifest hash and the changes against the last complete release. Signer names are examples.](docs/images/ffmuc-review.png)

## Documentation

| for | read |
|-----|------|
| signers | [Signing](docs/signing.md) · [Checking a download](docs/verify.md) · [Configuration](docs/configuration.md) |
| communities | [Adding your community](docs/communities.md) · [Setting up a firmware server](docs/install.md) · [How the receiver behaves](docs/receiver.md) |
| the careful | [Threat model](docs/threat-model.md) · [Reporting a vulnerability](SECURITY.md) |
| developers | [Contributing](CONTRIBUTING.md) · [Architecture](docs/architecture.md) |

You need nothing on the firmware server to look around: with a plain web server the tool reads the manifests and shows
you the signature line to add by hand.

## What it does not do

It does not build firmware and does not look into images. It compares settings and lists commits. Only a build of your
own shows what is in an image. It also cannot protect a key from malware on your device. The
[threat model](docs/threat-model.md) says in detail what holds and what does not.

## License

[MIT](LICENSE)
