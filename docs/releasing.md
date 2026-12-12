# Releasing

A repository tag, `vX.Y.Z`, releases `sna_router` binaries from that commit; `X.Y.Z` is the `sna_router` version. A concentrator built from the same commit announces the version in `SoftwareUpdateAvailable` and links to its downloads from the onboarding page. The concentrator is built from source; see [its README](../concentrator/README.md).

## Procedure

1. **Set the version.**

   ```sh
   scripts/bump-router-version.sh 0.2.0
   ```

   This sets the `[workspace.package]` version in `sna_router/Cargo.toml`, which every router crate inherits, refreshes `Cargo.lock` (the release build uses `--locked`), and sets `latestSnaRouterVersion` in `concentrator/internal/server/router_software.go`. The concentrator's onboarding and gateway pages, download links and update notices all use that constant. A Go test fails if the two versions differ.

2. **Commit and push.** Push to `master` and wait for the Go and Rust workflows to pass. The release workflow does not rerun the full test suites.

3. **Dry-run.** Run the release from `master` without publishing:

   ```sh
   gh workflow run release.yml --ref master -f version=0.2.0
   gh run watch "$(gh run list --workflow release.yml --limit 1 --json databaseId --jq '.[0].databaseId')"
   ```

   It runs the same version checks and builds as a tag push, and keeps the archives and `SHA256SUMS` as the run's `dry-run-v0.2.0` artifact for seven days instead of creating a release.

4. **Tag.** Tag that commit and push the tag:

   ```sh
   git tag -a v0.2.0 -m "sna_router v0.2.0"
   git push origin v0.2.0
   ```

5. **Redeploy.** Once the release is published, redeploy the concentrator from the tagged commit, so its pages link to the new downloads and older routers are told to update.

On a tag push, `.github/workflows/release.yml`:

- rejects a tag that is not `vMAJOR.MINOR.PATCH` or whose version differs from the Cargo manifest or the Go constant;
- builds static musl binaries with `scripts/release-build.sh`;
- creates the GitHub Release with the archives and `SHA256SUMS`.

### Fixing a failed tag

Delete it, fix the problem, and push the tag again:

```sh
git push origin :refs/tags/v0.2.0
```

### Building locally

```sh
scripts/release-build.sh COMPONENT PLATFORM TAG OUTDIR
```

An x86-64 host builds every router with `clang` and `llvm-ar` (the TLS library compiles C) and links the ARM routers with `rust-lld`.

## Assets

| Asset | Contents |
| --- | --- |
| `snusnu-router-vX.Y.Z-linux-amd64.tar.gz` | `snusnu-router`, x86_64-unknown-linux-musl, static |
| `snusnu-router-vX.Y.Z-linux-arm64.tar.gz` | `snusnu-router`, aarch64-unknown-linux-musl, static |
| `snusnu-router-vX.Y.Z-linux-armv7.tar.gz` | `snusnu-router`, armv7-unknown-linux-musleabihf, static; 32-bit OS on Raspberry Pi 2/3/4/5 |
| `snusnu-router-vX.Y.Z-linux-armv6.tar.gz` | `snusnu-router`, arm-unknown-linux-musleabihf, static; Raspberry Pi Zero/Zero W/1 |
| `SHA256SUMS` | `sha256sum` output for the archives |

- Download URLs follow `<base>/releases/download/vX.Y.Z/<asset>`, where `<base>` is `https://github.com/friedkiwi/snusnu` unless the concentrator sets `SNUSNU_RELEASE_BASE_URL`.
- A test in `concentrator/internal/server/router_release_test.go` checks the workflow's build matrix and the script's archive name against the concentrator's links.
- Only Linux is released: the router's LLC transport uses `AF_PACKET`, and the router binary does not compile for macOS or Windows.
