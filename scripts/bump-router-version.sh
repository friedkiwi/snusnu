#!/usr/bin/env bash
# Set the sna_router release version everywhere it is recorded:
#   sna_router/Cargo.toml        [workspace.package] version (all crates)
#   sna_router/Cargo.lock        refreshed with cargo
#   concentrator/.../router_software.go  latestSnaRouterVersion
# Usage: scripts/bump-router-version.sh X.Y.Z
set -euo pipefail
version=${1:-}
if [[ ! $version =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
  echo "usage: $0 X.Y.Z" >&2
  exit 2
fi
root=$(git -C "$(dirname "$0")" rev-parse --show-toplevel)
manifest=$root/sna_router/Cargo.toml
gofile=$root/concentrator/internal/server/router_software.go
# Only the [workspace.package] version line starts with "version = ".
grep -q '^version = "' "$manifest"
sed -i "s/^version = \"[^\"]*\"$/version = \"$version\"/" "$manifest"
sed -i "s/^const latestSnaRouterVersion = \"[^\"]*\"$/const latestSnaRouterVersion = \"$version\"/" "$gofile"
(cd "$root/sna_router" && cargo update --workspace --quiet)
(cd "$root/concentrator" && go test ./internal/server -run 'TestCompiledRouterVersionMatchesCargoManifest|TestReleaseWorkflowMatchesDownloadLinks' >/dev/null)
echo "sna_router version set to $version; commit sna_router/Cargo.toml, sna_router/Cargo.lock and $(realpath --relative-to="$root" "$gofile")."
