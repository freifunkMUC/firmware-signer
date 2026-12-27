# Threat model

## The rule for signers

**The tool never asks for the key.** There is no upload or paste field, the address is always your own device (`fw-….localhost`,
on macOS `127.0.0.1`), and any page that asks for the secret is a fake. Think twice before giving a signing key to any page or program.

## Assets

1. The signers' private keys. With enough of them an attacker installs any firmware on every router.
2. The decision to sign: a signature must mean that its owner saw and wanted exactly this manifest.
3. The manifests and their signatures on the firmware servers.

The routers enforce the threshold with the keys built into their firmware. Nothing in this tool, its configuration or a
server can lower it.

## Attackers: what holds, what does not

### Malicious web site in the signer's browser

Holds: the interface listens on 127.0.0.1, rejects foreign host names (DNS rebinding) and foreign origins,
and needs the one-time token and the code from the terminal. No page receives the key.

Does not: a page can imitate the interface and ask for the key; only you can refuse. A browser extension that can read
every page can act in the interface like you.

### Another user on the signer's device

Holds: the port is reachable for every local user, but a login needs the link **and** the code, which is only shown in
your terminal. The browser is started with the name of a short-lived file that only you can read, not with the link: others
can see command lines. After five wrong codes the program ends. The key file must be readable by you only; the system and
administrators are exempt on Windows.

Browsers send cookies to every port of a host. The session cookie is therefore limited to a random path, and outside of
macOS to a random host name as well: a page on another port does not get it without knowing them.

Does not: another user who knows the link and brings your browser to a page on another port gets your session and
can sign with an unlocked key, though never read it. Use a device of your own.
Once the program has ended, another program can take over its port and answer in a tab that is still open. Close
the tab, and never enter a key anywhere. An administrator of the device can read everything.

### Compromised firmware server or destination

Holds: everything it sends is checked locally. It never receives the key, only signatures.

Does not:

- It can withhold data, show old files or claim that a signature was stored and drop it later.
- **It can offer a manifest of its own, pointing to images of its own, and ask you to sign it.** The interface shows
  what differs from the last complete manifest, but that one comes from the server too. A checksum tells a person
  nothing. Compare with a build you made or trust independently.
- Different manifests for different signers go unnoticed by each of them alone.
- Old signatures stay valid. Serving an old signed manifest again is limited only by the version check of the
  autoupdater.

### Takeover of the firmware's own repository

Holds, with `source_repo` set: signers, thresholds and update servers of the new version are compared with those of the
last complete release and with your configured `site_conf`, including update servers that a file in `domains/` replaces. A
difference, or a file that cannot be read, needs a separate confirmation. The new
version cannot bring its own rules: signatures are counted with your configured `site_conf`.

Does not: this compares settings, not code. Patches, packages and build scripts can do the same, they are only listed as
commits. It also compares source text, not images. Only a build of your own shows what is in them. Whoever controls the
repository can also move tags; outside GitHub a branch with the name of a tag may answer instead of it. Watch these settings from somewhere else as well, with the wanted state kept there.

### Man in the middle

Holds: with TLS or SSH as for any client. Even without it, nothing can be forged and the key is never on the wire.

Does not: traffic can be blocked or observed. An `http://` or unverified connection gives an attacker the powers of a
compromised server.

### Compromised GitHub repository or release of this tool

Holds: actions are pinned by commit, release jobs have minimal permissions, builds are reproducible and attested, so
a release file that does not come from the tagged source can be detected, if somebody checks
(`packaging/run-verified.sh` does before every start).

Does not: **a tampered binary gets your key.** Whoever can push and tag produces a validly attested release of
malicious source. Stay on a tag you checked, read the diff before updating, and keep the repository settings in
[CONTRIBUTING.md](../CONTRIBUTING.md#repository-settings). Dependency updates are part of this: review them.

A `site_conf` given as URL has the same weakness: whoever controls it changes what the local tool shows as required
and missing. It does not change what routers accept. Receivers only read a local file.

### Updates

`update` never installs without a question and never starts the new file. The program you already checked asks `gh` or
cosign whether the release workflow built the new file from the tag and the commit it names, and links the changes up to
exactly that commit, wherever the tag points by then. It refuses a commit that does not continue the installed one, because
the link would then not show what is missing.

Does not: judge the changes. **Whoever confirms without reading them trusts everybody who can push and tag.** Whoever
controls the connection or the release page can hide an update, or name an earlier one as the latest. The answer of `gh` or
cosign counts for as much as these programs, their settings and your `PATH`, and it is the word of GitHub and Sigstore: that
the file was built there, and that one commit continues the other. GitHub's comparison folds large and generated files and
shows a new dependency only as a line in `go.mod`; for a real review compare the two commits in a checkout. `gh` asks with
your account. The kept `firmware-signer.old` can still be started, delete it when you no longer need it.

### The self-check

`ui` and `self-check` compare the running file with `SHA256SUMS` of its release. It finds damaged, locally built or
swapped files that were not made to deceive. **It is no protection against tampering:** a manipulated program skips
the check or prints "release", and somebody who controls the release controls the checksums. It also tells GitHub when
and from which address the tool was started, and asks for the latest release. It is not a reason to skip the check from outside.

`run-verified.sh` checks a private copy and runs that copy, so the file cannot be swapped in between by another user.
It relies on the script itself, `gh` or cosign and the system being sound.

### Malicious signer

Holds: one key counts once, so with a threshold of two or more nobody can release alone. The receiver accepts only
valid signatures of configured keys and changes nothing above the `---` line.

Does not: they can sign anything with their own key, inside or outside this tool. With a threshold of one there is no
protection. Signatures do not say when or why they were made.

### Anybody on the network, against the receiver

Holds: without a key of `site.conf` nothing is written. The proxy limits rates and sizes; the service runs without
privileges, without outgoing network and with write access to the firmware directory only.

Does not: it can be overloaded, and the list of manifests is readable to whoever reaches it.

## What no part of this prevents

- **Malware running as you** reads the key file or the output of `key_command`, or changes what you see. Wiping the key
  from memory is best effort. A separate signing device or account reduces the risk.
- **A tampered binary**, see above.
- **A signer who signs without looking.** The second signature is only worth something if its owner checks
  independently.
- **Quantum computers.** Gluon's signatures are elliptic curve signatures; this can only change in Gluon.
  Hybrid TLS or SSH protects the transport, not the signatures.
