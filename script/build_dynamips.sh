#!/usr/bin/env bash
# Builds the Dynamips that travels inside the agent (crates/nervi-agent/assets/dynamips-x86_64): upstream GNS3/dynamips, unmodified,
# static, no libpcap (the agent uses tap devices). Needs cmake, gcc, libelf-dev (+ libz/libzstd/libbz2/liblzma dev packages for the static
# link). Run it on any x86_64 Linux; the result runs on every other. GPL-2.0: the source is
# https://github.com/GNS3/dynamips/archive/refs/tags/v<version>.tar.gz
# Usage: script/build_dynamips.sh [version]          builds the one the agent embeds (default: the version in assets/dynamips.version)
#        script/build_dynamips.sh VERSION OUTFILE    builds VERSION into OUTFILE only (for a separate signed release)
set -euo pipefail
assets="$(cd "$(dirname "$0")/../crates/nervi-agent/assets" && pwd)"
version="${1:-$(tr -d '[:space:]' < "$assets/dynamips.version")}"
out="${2:-$assets/dynamips-x86_64}"
[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "not a Dynamips version: $version" >&2; exit 2; }
work="$(mktemp -d)"; trap 'rm -rf "$work"' EXIT
curl -fsSL "https://github.com/GNS3/dynamips/archive/refs/tags/v$version.tar.gz" -o "$work/src.tgz"
mkdir "$work/src" "$work/build"; tar xzf "$work/src.tgz" -C "$work/src" --strip-components=1
cd "$work/build"
cmake ../src -DCMAKE_BUILD_TYPE=Release -DCMAKE_POLICY_VERSION_MINIMUM=3.5 \
  -DLIBELF_LIBRARIES="$(gcc -print-file-name=libelf.a)" \
  -DCMAKE_EXE_LINKER_FLAGS="-static" -DCMAKE_C_STANDARD_LIBRARIES="-lzstd -lbz2 -llzma -lz" >/dev/null
make -j"$(nproc)" dynamips_amd64_stable >/dev/null
strip -o "$out" stable/dynamips
[ -n "${2:-}" ] || echo "$version" > "$assets/dynamips.version"
"$out" --version | head -1 || true
