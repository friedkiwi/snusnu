# Releasing

One repository tag, `vX.Y.Z`, releases the router and the concentrator from the same commit. `X.Y.Z` is the `sna_router` version. The concentrator built from that commit announces the version in `SoftwareUpdateAvailable` and links to it from the onboarding page, so the release it links to is always the one built with it. A concentrator-only release therefore also bumps the router version.

## Procedure

1. Set `version` in `sna_router/crates/snusnu-router/Cargo.toml` and run `cargo check` in `sna_router/` so `Cargo.lock` records it; the release build uses `--locked`.
2. Set `latestSnaRouterVersion` in `concentrator/internal/server/router_software.go` to the same version. `go test ./...` in `concentrator/` fails until the two match.
3. Commit, push to `master`, and wait for the Go and Rust workflows to pass. The release workflow does not rerun the full test suites.
4. Tag that commit and push the tag:

   ```sh
   git tag -a v0.2.0 -m "snusnu v0.2.0"
   git push origin v0.2.0
   ```

`.github/workflows/release.yml` then:

- rejects a tag that is not `vMAJOR.MINOR.PATCH` or whose version differs from the Cargo manifest or the Go constant;
- builds static binaries with `scripts/release-build.sh` (the router for musl, the concentrator with `CGO_ENABLED=0`);
- creates the GitHub Release with the archives and `SHA256SUMS`.

A failed tag can be deleted (`git push origin :refs/tags/v0.2.0`), fixed, and pushed again. Run `scripts/release-build.sh COMPONENT PLATFORM TAG OUTDIR` to build an archive locally; an x86-64 host cross-compiles the arm64 router with `clang`, `llvm-ar`, and `rust-lld`.

## Assets

Each release has these assets:

| Asset | Contents |
| --- | --- |
| `snusnu-router-vX.Y.Z-linux-amd64.tar.gz` | `snusnu-router`, x86_64-unknown-linux-musl, static |
| `snusnu-router-vX.Y.Z-linux-arm64.tar.gz` | `snusnu-router`, aarch64-unknown-linux-musl, static |
| `snusnu-concentrator-vX.Y.Z-linux-amd64.tar.gz` | `snusnu-concentrator`, linux/amd64, static |
| `snusnu-concentrator-vX.Y.Z-linux-arm64.tar.gz` | `snusnu-concentrator`, linux/arm64, static |
| `SHA256SUMS` | `sha256sum` output for the archives |

Download URLs follow `<base>/releases/download/vX.Y.Z/<asset>`, where `<base>` is `https://github.com/friedkiwi/snusnu` unless the concentrator sets `SNUSNU_RELEASE_BASE_URL`. A test in `concentrator/internal/server/router_release_test.go` checks the workflow's build matrix and the script's archive name against the concentrator's links.

Only Linux is released: the router's LLC transport uses `AF_PACKET`, and the router binary does not compile for macOS or Windows.
