#!/usr/bin/env bash
# Build one release archive into OUTDIR:
#   scripts/release-build.sh COMPONENT PLATFORM TAG OUTDIR
# COMPONENT is snusnu-router or snusnu-concentrator, PLATFORM is linux-amd64 or
# linux-arm64 and TAG is the release tag (vX.Y.Z). .github/workflows/release.yml
# runs this once per matrix entry; it also works locally for a dry run.
# The archive name below is mirrored by the concentrator's download links
# (concentrator/internal/server/router_release.go); a Go test checks both.
set -euo pipefail

if [[ $# -ne 4 ]]; then
  echo "usage: $0 COMPONENT PLATFORM TAG OUTDIR" >&2
  exit 2
fi
component=$1
platform=$2
tag=$3
outdir=$4
repo_root=$(cd "$(dirname "$0")/.." && pwd)

asset="${component}-${tag}-${platform}.tar.gz"

case "$platform" in
  linux-amd64) goarch=amd64 rust_target=x86_64-unknown-linux-musl ;;
  linux-arm64) goarch=arm64 rust_target=aarch64-unknown-linux-musl ;;
  *) echo "unsupported platform: $platform" >&2; exit 2 ;;
esac

mkdir -p "$outdir"
outdir=$(cd "$outdir" && pwd)
stage=$(mktemp -d "${TMPDIR:-/tmp}/snusnu-release.XXXXXXXX")
trap 'rm -rf "$stage"' EXIT

case "$component" in
  snusnu-router)
    cd "$repo_root/sna_router"
    channel=$(sed -n 's/^channel = "\(.*\)"$/\1/p' rust-toolchain.toml)
    rustup toolchain install "$channel" --profile minimal --no-self-update
    rustup target add --toolchain "$channel" "$rust_target"
    # Static musl binaries. ring compiles C and assembly for the target; an
    # aarch64 build on an x86-64 host uses clang and rust-lld, which need no
    # aarch64 sysroot (rustc ships musl's self-contained startup objects).
    if [[ $rust_target == aarch64-* && $(uname -m) != aarch64 ]]; then
      export CC_aarch64_unknown_linux_musl=${CC_aarch64_unknown_linux_musl:-clang}
      export AR_aarch64_unknown_linux_musl=${AR_aarch64_unknown_linux_musl:-llvm-ar}
      export CFLAGS_aarch64_unknown_linux_musl="--target=aarch64-linux-musl ${CFLAGS_aarch64_unknown_linux_musl:-}"
      export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER=${CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER:-rust-lld}
    fi
    CARGO_PROFILE_RELEASE_STRIP=symbols cargo build --release --locked --target "$rust_target" -p snusnu-router
    cp "${CARGO_TARGET_DIR:-target}/$rust_target/release/snusnu-router" "$stage/snusnu-router"
    binary=snusnu-router
    ;;
  snusnu-concentrator)
    cd "$repo_root/concentrator"
    # modernc.org/sqlite and pgx are pure Go, so the binary is fully static.
    CGO_ENABLED=0 GOOS=linux GOARCH=$goarch go build -trimpath -ldflags="-s -w -buildid=" -o "$stage/snusnu-concentrator" ./cmd/snusnu-concentrator
    binary=snusnu-concentrator
    ;;
  *) echo "unknown component: $component" >&2; exit 2 ;;
esac

# Reproducible archive: fixed order, owner and mtime (the commit time).
mtime=$(git -C "$repo_root" log -1 --format=%ct)
tar --sort=name --owner=0 --group=0 --numeric-owner --mtime="@$mtime" -C "$stage" -cf - "$binary" | gzip -9n > "$outdir/$asset"
echo "$outdir/$asset"
