# firmware-signer

Sign [Gluon](https://gluon.readthedocs.io/) firmware for the autoupdater in a web interface that runs on your own device.

- **Shows what you sign:** models, versions, changes since the last release, and who has signed already.
- **Warns before a takeover:** if signers, thresholds, update servers or the default branch differ from before.
- **Puts the signature in place** on every firmware server and checks that it arrived.
- **Lists what is missing**, per release and per person, also on the command line.
- **Your private key stays on your device.** It is never sent to the browser or to a server.

![Overview: what is waiting for your signature](docs/images/overview.png)

## Never give your key to a page

This tool never asks for your key. There is no field to upload or paste it, and its address is always your own device:
`http://fw-….localhost:…` or, on macOS, `http://127.0.0.1:…`. **A page that asks for the secret is a fake.** Before you
give a signing key to any program, also to this one: who sent you there, and did you
[check the download](docs/verify.md)?

## Quick start

1. Download the program for your system from the [releases](https://github.com/freifunkMUC/firmware-signer/releases),
   [check it](docs/verify.md) and put it in your `PATH` as `firmware-signer`.
2. Get a [signing key](docs/signing.md#your-key), if you have none yet.
3. Write the configuration. `firmware-signer init` lists the known communities, `firmware-signer init <name>` sets one
   up. Yours is missing? [Write it yourself](docs/configuration.md) or [add it here](docs/communities.md).
4. Start `firmware-signer ui`. Your browser opens; enter the code from the terminal.
   [Rather click than type?](docs/signing.md#start-it-from-the-menu)
5. Pick a release, compare it with a build you trust, confirm.

The [guide for signers](docs/signing.md) explains each step, and what to look at before you sign.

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
