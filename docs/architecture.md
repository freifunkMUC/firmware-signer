# Architecture

One Go program, standard library plus `filippo.io/edwards25519` for the arithmetic on the curve and, on Windows only,
`golang.org/x/sys` for file permissions and locks. The interface is plain
HTML with a little JavaScript, without anything loaded from elsewhere.

## Goals, in this order

1. The private key never leaves the signer's device. It is never sent to a browser or a destination, and never appears in
   a log, an error, an address, the environment of a child process or a temporary file.
2. Nobody can make the program sign something its user has not seen and confirmed: other web sites, other local
   users, a malicious destination.
3. A destination can at most withhold data. Everything it says is checked locally.
4. The receiver can only append a valid signature of a configured key to a manifest that exists. It has no
   credentials and needs none: the signature is the permission.

## Packages

| package | task |
|---------|------|
| `cmd/firmware-signer` | the commands |
| `internal/gluonsig` | signatures as in ecdsautils, tested against it; the type for the private key prints as `[redacted]` |
| `internal/keysource` | reads the key file or runs `key_command`, checks permissions |
| `internal/manifest` | parses manifests and `site.conf`, counts signatures, compares who is trusted |
| `internal/changes` | fetches `site.conf`, domain and make files of a version, lists commits |
| `internal/config`, `communities` | configuration, known communities |
| `internal/dest` | the destinations: `http`, `ssh`, `dir`, `web` |
| `internal/catalog` | reads all destinations and merges them into the overview |
| `internal/localui`, `internal/webui` | the local server with its protections, the pages |
| `internal/receiver`, `internal/wire` | the receiver on a firmware server, the messages it speaks |
| `internal/selfcheck` | compares the program with its release |

## Manifest

Header (`BRANCH=`, `DATE=`, `PRIORITY=`), empty line, one line per image, a line `---`, then one signature per line (128
hex digits). Signed is the SHA-256 of everything above `---`, including the newline before it, as in Gluon's
`contrib/sign.sh`. Routers count every key at most once.

`site.conf` is Lua. It is read as plain tables only: anything that computes a value is an error, because it could show
signers something else than routers get.

## Signing

1. The program fetches the manifest from every destination and refuses if they differ above the `---` line.
2. It looks for the last complete manifest that has each model, checks its signatures again, and compares images, signers,
   thresholds, update servers and default branch.
3. The confirmation carries the hash that was shown. Signed are the bytes kept for this review, never fresh ones.
4. The signature is verified with the public key, which must belong to the branch, and then appended everywhere. Each
   destination is read again to see that it is there.

## Receiver

| request | answer |
|---------|--------|
| `GET /v1/manifests` | the manifests with hash and size |
| `GET /v1/manifest?path=…` | one manifest |
| `POST /v1/signatures` | appends one signature: path, hash of the signed part, signature |
| `GET /healthz` | whether it runs |

`receive-stdio` takes the same requests as one JSON object on standard input. More in [receiver.md](receiver.md).
