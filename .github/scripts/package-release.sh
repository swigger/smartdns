#!/usr/bin/env bash
# Package one SmartDNS release archive.
#
# Run from the repository root:
#   .github/scripts/package-release.sh <linux|openwrt|windows|macos> <version> <binary>
#
# linux    x86_64 static musl + systemd unit + config.example.toml
# openwrt  aarch64 static musl + procd init + config.example.toml
# windows  smartdns.exe + config.example.toml
# macos    universal binary + launchd plist + config.example.toml
set -euo pipefail

if [[ $# -ne 3 ]]; then
  echo "usage: $0 <linux|openwrt|windows|macos> <version> <binary>" >&2
  exit 2
fi

kind=$1
version=$2
binary=$3

if [[ ! -f "$binary" ]]; then
  echo "binary not found: $binary" >&2
  exit 1
fi

if [[ ! -f config.example.toml || ! -d deploy ]]; then
  echo "run this script from the repository root" >&2
  exit 1
fi

case "$version" in
  ""|*[!0-9A-Za-z._-]*)
    echo "refusing unsafe version string: $version" >&2
    exit 1
    ;;
esac

stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT

cp config.example.toml "$stage/config.example.toml"

case "$kind" in
  linux)
    suffix="x86_64-unknown-linux-musl"
    ext="tar.gz"
    cp "$binary" "$stage/smartdns"
    cp deploy/systemd/smartdns.service "$stage/smartdns.service"
    chmod 755 "$stage/smartdns"
    ;;
  openwrt)
    suffix="aarch64-unknown-linux-musl-openwrt"
    ext="tar.gz"
    cp "$binary" "$stage/smartdns"
    cp deploy/openwrt/smartdns.init "$stage/smartdns.init"
    chmod 755 "$stage/smartdns" "$stage/smartdns.init"
    ;;
  windows)
    suffix="x86_64-pc-windows-msvc"
    ext="zip"
    cp "$binary" "$stage/smartdns.exe"
    ;;
  macos)
    suffix="universal-apple-darwin"
    ext="tar.gz"
    cp "$binary" "$stage/smartdns"
    cp deploy/macos/com.smartdns.plist "$stage/com.smartdns.plist"
    chmod 755 "$stage/smartdns"
    ;;
  *)
    echo "unknown kind: $kind" >&2
    exit 2
    ;;
esac

mkdir -p dist
archive="dist/smartdns-${version}-${suffix}.${ext}"
rm -f "$archive"

if [[ "$ext" == "zip" ]]; then
  if command -v python3 >/dev/null 2>&1; then
    py=python3
  elif command -v python >/dev/null 2>&1; then
    py=python
  else
    echo "python is required to build the zip archive" >&2
    exit 1
  fi
  "$py" - "$stage" "$archive" <<'PY'
import sys
import zipfile
from pathlib import Path

stage = Path(sys.argv[1])
archive = Path(sys.argv[2])
with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_DEFLATED) as zf:
    for path in sorted(p for p in stage.rglob("*") if p.is_file()):
        zf.write(path, path.relative_to(stage).as_posix())
PY
  "$py" -m zipfile -l "$archive"
else
  # Stop macOS bsdtar from adding AppleDouble sidecar files.
  COPYFILE_DISABLE=1 tar -C "$stage" -czf "$archive" .
  tar -tzf "$archive"
fi

echo "wrote ${archive}"
