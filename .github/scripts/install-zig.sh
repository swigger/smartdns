#!/usr/bin/env bash
# Install the Zig release used by cargo-zigbuild in CI.
# cargo-zigbuild 0.24.1 is installed separately and expects Zig 0.17.x.
set -euo pipefail

version=0.17.1
# SHA-256 of https://ziglang.org/download/0.17.1/zig-x86_64-linux-0.17.1.tar.xz
sha256=3581863e3cbcfd0fce0efc682ce7e9e93da96668a977791d356a26d2a7e9b17a

case "$(uname -s)-$(uname -m)" in
  Linux-x86_64) triple=x86_64-linux ;;
  *)
    echo "install-zig.sh supports Linux x86_64 only (this CI does not cross-compile from other hosts)" >&2
    exit 1
    ;;
esac

prefix="${RUNNER_TEMP:-/tmp}/zig-${triple}-${version}"
if [[ ! -x "${prefix}/zig" ]]; then
  archive=$(mktemp)
  curl --proto '=https' --tlsv1.2 --retry 5 --retry-delay 2 --retry-connrefused \
    --location --fail --silent --show-error \
    --output "$archive" \
    "https://ziglang.org/download/${version}/zig-${triple}-${version}.tar.xz"
  echo "${sha256}  ${archive}" | sha256sum -c -
  mkdir -p "$prefix"
  tar -xJf "$archive" -C "$prefix" --strip-components=1
  rm -f "$archive"
fi

if [[ -n "${GITHUB_PATH:-}" ]]; then
  echo "$prefix" >> "$GITHUB_PATH"
else
  echo "GITHUB_PATH is unset; add ${prefix} to PATH yourself" >&2
fi

"${prefix}/zig" version
