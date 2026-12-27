# Receiver

`receive` (HTTP, behind a TLS proxy) and `receive-stdio` (SSH forced command) list and read manifests and append
signatures. There are no credentials: only a valid signature of a configured key changes a file.

## Permissions

A signature is added in place, with one write at the end of the manifest. The service user needs read access to the
tree and write permission on the **manifests only**, for example `root:firmware-signer` and mode `0664`. Give it no
write permission on any directory: it could then replace images, and images flashed by hand are not signature-checked.
A receiver that has been taken over can still damage manifests, but routers refuse what is not signed.

A new release has to be uploaded with these permissions, see [install.md](install.md#common).

## Behaviour

- Writers lock the manifest with `flock` for at most two seconds and then go on without it: every local user who can
  read the file could hold that lock. The worst case is a second line of the same key, which routers count once.
- Uploads do not take that lock. A change seen before or after the write is answered with a conflict, but do not sign
  while a release is being uploaded. Uploading an unsigned manifest again removes its signatures.
- A full disk leaves the old manifest. If the machine dies in the middle of the write, half a line can remain; routers
  skip it, but remove it by hand before the next signature.
- A manifest needs a `---` line. `make manifest` does not write it and Gluon's `sign.sh` only adds it with the first
  signature, so add it when publishing: `echo --- >> stable.manifest`.
- Manifest files must not be symlinks. Directory aliases work if they are relative and stay inside the root.
- The listing fails, instead of being cut off, above 2000 manifests, 256 MiB, 500000 directory entries or 10 seconds.
  It is cached for 30 seconds.
- A local user can talk to the port directly and invent an `X-Forwarded-For`. That only affects rate limits and the
  address in the log.
- With SSH the log goes to syslog, facility `auth`.
- Behind a proxy, configure it as trusted, or all callers share one rate limit and 8 requests in flight.
