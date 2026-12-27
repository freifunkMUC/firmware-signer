# Communities

`firmware-signer init` lists the known communities, `firmware-signer init <name>` writes a configuration for one of them
together with a copy of its `site.conf`. Of later changes in this repository only the list of manifests
reaches a signer who is already set up, and only when they run `firmware-signer init -refresh` and agree. It finds them by the address of the web server,
so a new address has to be announced.

## Add or change one

Open an issue with the form "Community", or a pull request that adds `communities/<name>.json`. The tests check the
format, and refuse everything that could touch the key or the device of a signer (`key_file`, `key_command`, `listen`,
local paths, SSH).

## For maintainers

Wrong settings can show signers a firmware that is not theirs. Before you merge:

1. New community: the proof leads to it, by a commit or comment of somebody with write access to its source repository,
   or its website. An account name alone is no proof.
2. Change of an existing one: repository, website and servers prove nothing, a takeover has them too. Want signatures of
   the new file by as many keys as its stable branch needs, and take the keys from the `site.conf` of the last complete
   release, not from the new address. The signers run `ecdsasign communities/<name>.json`, you check with `ecdsaverify`.
   If they cannot sign, do not merge: every signer can edit their own configuration.
3. All addresses are https and belong to the community.
4. `firmware-signer init -config "$(mktemp -d)/config.json" <name>` and `status` with that file work, and the keys shown are
   those the community names, not only the names beside them.

Changes of signers or thresholds need nothing here, they come from `site.conf`. Each signer replaces the local copy after
confirming the change with the others.
