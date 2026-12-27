# Contributing

Bugs and ideas: open an issue. Vulnerabilities: see [SECURITY.md](SECURITY.md). Communities: see
[docs/communities.md](docs/communities.md).

## Development

You need Go in the version of `go.mod`, and `ecdsautils` for the tests that compare with the original.

```sh
go test -race ./...
go vet ./...
go tool -modfile=tools/go.mod staticcheck ./...
go tool -modfile=tools/go.mod govulncheck ./...
```

Use throwaway keys for trying things out, never the one your routers trust.

- A change in signing, key handling, parsing or trust comparison comes with a test that fails without it.
- New dependencies need a very good reason: everything linked into the program can read the key.
- Keep `docs/threat-model.md` honest. If something is not protected, it says so.

[docs/architecture.md](docs/architecture.md) explains the parts.

## Dependencies

Dependabot proposes updates of Go modules and actions a week after their release, security fixes at once. Read the diff of
`filippo.io/edwards25519` before merging. The Go version in `go.mod` is raised by hand; the weekly run of the
vulnerability check fails if it is due. The same goes for Bootstrap: change the version in
`scripts/vendor-bootstrap.sh`, run it, and update `THIRD_PARTY_NOTICES.md`.

## Releases

1. Read the changes since the last tag, above all in `internal/gluonsig`, `internal/keysource` and `internal/localui`.
2. Push a tag `vX.Y.Z` on `main`. The workflow tests, builds, attests and publishes.
3. Rebuild it: `packaging/build.sh` in a clean clone of the tag must give the same `SHA256SUMS`.

## Repository settings

So that one stolen account cannot quietly replace a release: `main` changes only through pull requests with passing
checks, tags `v*` are created by maintainers and never moved or deleted, releases are immutable, actions are pinned by
commit, and the organisation requires two-factor authentication.
