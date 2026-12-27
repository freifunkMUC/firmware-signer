# Setting up a firmware server

The receiver can only add a valid signature of a key in `site.conf` to a manifest that is already there.
It has no password: the signature is the permission. [Check the program](verify.md) first, then run these from a checkout of the tag.

The server needs Linux. You need one receiver per firmware server. Signers reach it over [HTTPS](#https) or [SSH](#ssh).

## Common

```sh
sudo useradd --system --home-dir /var/lib/firmware-signer --create-home --shell /usr/sbin/nologin firmware-signer
sudo install -m 0755 firmware-signer_linux_amd64 /usr/local/bin/firmware-signer
sudo install -d -m 0755 /etc/firmware-signer
sudo install -m 0644 site.conf /etc/firmware-signer/site.conf
```

- `site.conf` is a local copy on purpose: whoever can change it decides which keys are accepted. Keep it owned by
  root and update it with your usual configuration management, not by fetching it blindly.
- The user `firmware-signer` may write to the manifests and to nothing else, in particular to no directory
  ([why](receiver.md#permissions)). Run this once and after every upload of a release:

  ```sh
  sudo find /srv/firmware -path '*/sysupgrade/*.manifest' -type f \
    -exec chgrp firmware-signer {} + -exec chmod 0664 {} +
  ```

## HTTPS

```sh
sudo install -m 0644 packaging/systemd/receive.env.example /etc/firmware-signer/receive.env
sudo install -m 0644 packaging/systemd/firmware-signer-receive.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now firmware-signer-receive
curl http://127.0.0.1:8377/healthz
```

- Other firmware directory than `/srv/firmware`: change `receive.env` and `ReadWritePaths=`.
- Other port: change `receive.env` and `SocketBindAllow=`.
- After changing `site.conf`: `sudo systemctl reload firmware-signer-receive`. If the new file does not parse, the old
  keys stay in use; check the journal.
- Put a TLS proxy with rate limits in front: [nginx](../packaging/nginx/firmware-signer.conf) or
  [HAProxy](../packaging/haproxy/firmware-signer.cfg). List only that proxy in `FIRMWARE_SIGNER_TRUSTED_PROXIES`.

## SSH

No service and no proxy. Give the user a shell (`sudo usermod --shell /bin/sh firmware-signer`, sshd runs the forced
command with it) and add one line per signer as in
[authorized_keys.example](../packaging/ssh/authorized_keys.example). Keep `restrict` and `command=`; without them the
key is a normal login. These processes do not get the sandbox of the systemd unit. OpenSSH 9.9 or newer on both sides
uses a post-quantum hybrid key exchange by default.

## Try it

Add the server to the [configuration](configuration.md#destinations) of a signer and run `firmware-signer status`. It lists
the manifests of the server without needing a key.
