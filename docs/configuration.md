# Configuration

A JSON file, by default in

- Linux: `~/.config/firmware-signer/config.json`
- macOS: `~/Library/Application Support/firmware-signer/config.json`
- Windows: `%AppData%\firmware-signer\config.json`

`-config` or `FIRMWARE_SIGNER_CONFIG` names another one. Unknown settings are errors, so a typo does not go unnoticed.
`~/` is your home directory, also on Windows. Write Windows paths with `/` or with `\\`.

```json
{
  "key_file": "~/.ecdsa/id_y25519",
  "site_conf": "~/.config/firmware-signer/site.conf",
  "source_repo": "example/site",
  "destinations": [
    { "name": "web1", "type": "http", "url": "https://signer1.example.org" },
    { "name": "web2", "type": "http", "url": "https://signer2.example.org" }
  ]
}
```

## Your key

| setting | meaning |
|---------|---------|
| `key_file` | the key file, readable by you only |
| `key_command` | instead: a command that prints the key, for example `["pass", "show", "firmware/key"]` |

`status` works without either.

## Who may sign

`site_conf` is Gluon's `site.conf` with signers and thresholds: a file, or an https address. **Prefer a file.** An
address is convenient, but whoever controls it changes what the tool shows as required. `firmware-signer init` stores a
copy for that reason. Replace it after the other signers confirmed a change.

Names of signers are taken from the comments behind the keys. They are only comments: compare the keys.

## Destinations

Every place that holds the manifests. The tool reads all of them and warns if they differ.

| `type` | how it works | settings | on the server |
|--------|--------------|----------|---------------|
| `http` | HTTPS | `url`, optional `connect` to pin the address and `manifests` to see only those | [`firmware-signer receive`](install.md#https) behind a TLS proxy |
| `ssh` | your SSH login | `host`, `command` | a forced command with [`receive-stdio`](install.md#ssh) |
| `dir` | a local or mounted directory | `dir` | nothing |
| `web` | plain HTTPS, read only | `url`, `manifests` (paths below it) | nothing, the signature is added by hand |

`"ignore": ["v2021*"]` hides old releases that nobody will sign any more.

A manifest named in `manifests` that the server does not have fails the whole destination, so that nobody takes the shorter list for
complete. Put it into `ignore` if it is gone for good. `connect` also bypasses a proxy from `HTTPS_PROXY`.

### Manifests of your community

`init` copies the list of manifests of your community once. If a later version of the program knows more, the overview
says so. This shows the difference and asks before it adds or removes anything:

```sh
firmware-signer init -refresh
```

It compares destinations that name `manifests` by their address and leaves everything else as it is. Manifests you do not want go into
`ignore`, then nobody mentions them again.

## Source of the firmware

Optional, and worth it: with the repository of your `site.conf` the review compares signers, thresholds, update servers
and the default branch with the last complete release and with your `site_conf`. A difference needs a separate
confirmation, and so does any change of `Makefile` and `site.mk` other than release names. For GitHub it also lists the commits.

| setting | when you need it |
|---------|------------------|
| `"source_repo": "owner/name"` | repository on GitHub |
| `"source_repo": "https://codeberg.org/owner/name"`, `"source_type": "forgejo"` | Forgejo or Gitea; `gitlab` for GitLab |
| `"source_tag": "v{version}"` | the tag is not called like the version in the manifest (`~` always becomes `-`) |
| `"source_dir": "sites/example"` | `site.conf` is not in the top directory |

## Browser

`ui` opens the default browser. `-no-browser` turns that off; without a desktop or over SSH it only prints the address.

## Local address

`listen` changes the address of the web interface, by default `127.0.0.1:0`: a free port on your own device. Other
addresses than your own device are refused.
