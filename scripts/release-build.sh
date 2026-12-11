#!/usr/bin/env bash
# Build one release archive into OUTDIR:
#   scripts/release-build.sh COMPONENT PLATFORM TAG OUTDIR
# COMPONENT is snusnu-router, PLATFORM is linux-amd64, linux-arm64,
# linux-armv7 or linux-armv6 and TAG is the release tag (vX.Y.Z). .github/workflows/release.yml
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
  linux-amd64) rust_target=x86_64-unknown-linux-musl; clang_target=x86_64-linux-musl ;;
  linux-arm64) rust_target=aarch64-unknown-linux-musl; clang_target=aarch64-linux-musl ;;
  # 32-bit hard-float: ARMv7 for a 32-bit OS on Raspberry Pi 2/3/4/5, ARMv6
  # (VFPv2) for Raspberry Pi Zero/Zero W/1.
  linux-armv7) rust_target=armv7-unknown-linux-musleabihf; clang_target=armv7-linux-musleabihf ;;
  linux-armv6) rust_target=arm-unknown-linux-musleabihf; clang_target=arm-linux-musleabihf ;;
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
    # Static musl binaries. ring (TLS) compiles C and assembly for the
    # target, so every target gets clang with an explicit --target: no
    # musl-gcc or target sysroot is needed. An ARM build on an x86-64 host
    # also links with rust-lld (rustc ships musl's self-contained startup
    # objects); the native x86-64 build keeps the default linker.
    if [[ $(uname -m) == x86_64 ]]; then
      env_target=${rust_target//-/_}
      cargo_target=$(tr '[:lower:]' '[:upper:]' <<<"$env_target")
      cc_var=CC_$env_target ar_var=AR_$env_target cflags_var=CFLAGS_$env_target linker_var=CARGO_TARGET_${cargo_target}_LINKER
      export "$cc_var=${!cc_var:-clang}"
      export "$ar_var=${!ar_var:-llvm-ar}"
      export "$cflags_var=--target=$clang_target ${!cflags_var:-}"
      if [[ $platform != linux-amd64 ]]; then
        export "$linker_var=${!linker_var:-rust-lld}"
      fi
    fi
    CARGO_PROFILE_RELEASE_STRIP=symbols cargo build --release --locked --target "$rust_target" -p snusnu-router
    cp "${CARGO_TARGET_DIR:-target}/$rust_target/release/snusnu-router" "$stage/snusnu-router"
    binary=snusnu-router
    ;;
  *) echo "unknown component: $component" >&2; exit 2 ;;
esac

# Reproducible archive: fixed order, owner and mtime (the commit time).
mtime=$(git -C "$repo_root" log -1 --format=%ct)
tar --sort=name --owner=0 --group=0 --numeric-owner --mtime="@$mtime" -C "$stage" -cf - "$binary" | gzip -9n > "$outdir/$asset"
echo "$outdir/$asset"
