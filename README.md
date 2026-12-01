# SmartDNS

Lightweight, secure, GeoSite-powered Smart DNS server written in Rust, designed for Linux, macOS, Windows (including native NT Service), and Linux-based modern routers (e.g. OpenWrt).

## Features

- **Single static binary, tiny router footprint**: Size-optimized Rust release build (`opt-level = "z"`, LTO, stripped), zero-dependency RFC 1035/EDNS0 wire codec, streaming selective GeoSite loader (loads only tags referenced by your rules into a flat byte-arena index).
- **Zero-leak routing**: Strictly ordered first-match rules powered by V2Ray `geosite.dat` + custom rules; unmatched domains fall straight through to encrypted upstreams (DoH/DoT) without ever leaking to domestic ISP DNS.
- **QTYPE filtering**: Disable IPv6 (`AAAA`) or `HTTPS` resolution globally (`server.block_qtypes = ["AAAA"]`) or selectively by rule order (`qtype,AAAA,NODATA`, `GeoSite:AAAA,geolocation-!cn,NODATA`, `suffix:AAAA,example.com,NODATA`).
- **Multiple upstream protocols & proxy**: UDP (with automatic `TC=1` TCP retry), TCP, DoT (`tls://`, RFC 7858), and DoH (`https://`, RFC 8484 HTTP/2 & HTTP/1.1 connection reuse), pure-IP Bootstrap DNS, and optional SOCKS5/HTTP CONNECT outbound proxy.
- **Built-in `geosite.dat` updater**: `smartdns update-geo` downloads with redirect & proxy support, verifies SHA256, validates protobuf & config-referenced tags, and atomically replaces `geosite.dat`.
- **Caching & security**: Strictly bounded O(1) LRU cache with TTL clamping, negative caching (RFC 2308), serve-stale background refresh, singleflight deduplication, client CIDR ACL, max in-flight shedding, and optional DNS rebinding protection.
- **Cross-platform operations**: Native Windows NT Service commands (`install`/`uninstall`/`start`/`stop`/`status`), Unix `SIGHUP` hot reload, plus `systemd`, OpenWrt `procd`, and macOS `launchd` templates in [deploy/](deploy/).

## Install

Published binaries are on the [Releases](https://github.com/swigger/smartdns/releases) page. Each archive contains `config.example.toml`. `SHA256SUMS` covers the archives and that example config. GeoSite/GeoIP databases are not in the release; fetch them with `smartdns update-geo` after install.

The examples below use `0.1.0`. Substitute the version you downloaded.

| Archive | Platform |
| --- | --- |
| `smartdns-0.1.0-x86_64-unknown-linux-musl.tar.gz` | Linux x86_64 desktop/server. **Statically linked musl**, not a glibc (`*-gnu`) build. Also contains `smartdns.service`. |
| `smartdns-0.1.0-x86_64-pc-windows-msvc.zip` | Windows x86_64. MSVC, C runtime linked statically (no Visual C++ redistributable). |
| `smartdns-0.1.0-universal-apple-darwin.tar.gz` | macOS universal fat binary (Intel x86_64 + Apple Silicon arm64). Also contains `com.smartdns.plist`. |
| `smartdns-0.1.0-aarch64-unknown-linux-musl-openwrt.tar.gz` | OpenWrt **arm64 only**. Statically linked musl, plus the procd script `smartdns.init`. Not an `.ipk`. |

```bash
# Linux or macOS, from the directory that contains the archives and SHA256SUMS
sha256sum -c SHA256SUMS
# macOS if sha256sum is not installed:
shasum -a 256 -c SHA256SUMS
```

### Linux (x86_64, static musl)

Runs on glibc distributions (Ubuntu, Debian, Fedora, RHEL) and on musl (Alpine). The archive contains a statically linked `x86_64-unknown-linux-musl` binary.

```bash
tar -xzf smartdns-0.1.0-x86_64-unknown-linux-musl.tar.gz
sudo install -m 755 smartdns /usr/local/bin/smartdns
sudo mkdir -p /etc/smartdns /var/log/smartdns
sudo cp config.example.toml /etc/smartdns/config.toml
sudo cp smartdns.service /etc/systemd/system/smartdns.service
sudo systemctl daemon-reload
sudo systemctl enable --now smartdns
```

The systemd unit is [deploy/systemd/smartdns.service](deploy/systemd/smartdns.service). It expects the binary at `/usr/local/bin/smartdns`, the config at `/etc/smartdns/config.toml`, and `/var/log/smartdns` to exist.

This binary does not use glibc NSS. Keep `[bootstrap].servers` set to IP addresses (the example config does). An empty bootstrap list falls back to the OS resolver, which on musl reads `/etc/resolv.conf` only.

### Windows (x86_64)

Unzip `smartdns-0.1.0-x86_64-pc-windows-msvc.zip`. The executable is `smartdns.exe`. Service install still needs an elevated prompt and a log file; see [Windows NT Service](#windows-nt-service) below.

```powershell
Get-FileHash .\smartdns-0.1.0-x86_64-pc-windows-msvc.zip -Algorithm SHA256
Expand-Archive .\smartdns-0.1.0-x86_64-pc-windows-msvc.zip -DestinationPath C:\smartdns
copy C:\smartdns\config.example.toml C:\smartdns\config.toml
# Set [log].file in C:\smartdns\config.toml, then:
C:\smartdns\smartdns.exe service install -c C:\smartdns\config.toml
C:\smartdns\smartdns.exe service start
```

### macOS (universal)

The archive holds one Mach-O fat binary with both `x86_64` and `arm64` slices (`lipo -info smartdns`). It is ad-hoc signed so Apple Silicon can run it, and it is **not** notarized. Gatekeeper blocks a browser download until the quarantine flag is cleared. The build targets macOS 12 or newer.

```bash
tar -xzf smartdns-0.1.0-universal-apple-darwin.tar.gz
xattr -dr com.apple.quarantine smartdns
sudo install -m 755 smartdns /usr/local/bin/smartdns
sudo mkdir -p /usr/local/etc/smartdns /usr/local/var/log
sudo cp config.example.toml /usr/local/etc/smartdns/config.toml
```

[deploy/macos/com.smartdns.plist](deploy/macos/com.smartdns.plist) is included in the archive. It runs `/usr/local/bin/smartdns` with `/usr/local/etc/smartdns/config.toml`. Copy it to `~/Library/LaunchAgents/` (or `/Library/LaunchDaemons/` for a system daemon) and load it with `launchctl`. Binding a custom loopback address such as `127.0.35.53` still needs the `ifconfig lo0 alias` step in Quick Start.

### OpenWrt (arm64, static musl)

`deploy/openwrt` is a procd init script, not an OpenWrt package feed, so the release is a tarball rather than an `.ipk`. The binary is `aarch64-unknown-linux-musl`, fully static, and does not depend on the router's musl version. It does **not** run on armv7, mips, or x86 OpenWrt; build those with the `cargo zigbuild` targets in [Build](#build).

The init script uses `PROG=/usr/bin/smartdns` and `CONF=/etc/smartdns/config.toml`.

```sh
tar -xzf smartdns-0.1.0-aarch64-unknown-linux-musl-openwrt.tar.gz
mkdir -p /etc/smartdns
cp smartdns /usr/bin/smartdns
cp config.example.toml /etc/smartdns/config.toml
cp smartdns.init /etc/init.d/smartdns
chmod 755 /usr/bin/smartdns /etc/init.d/smartdns
/etc/init.d/smartdns enable
/etc/init.d/smartdns start
```

Edit `/etc/smartdns/config.toml` before starting. Then download the database on the router (or copy one into the config directory):

```sh
/usr/bin/smartdns update-geo -c /etc/smartdns/config.toml
```

## Build

Install from source with the usual release profile:

```bash
cargo build --release
```

Cross-compile static Linux router binaries (example with `cargo-zigbuild` or `cross`):

```bash
cargo zigbuild --release --target aarch64-unknown-linux-musl
cargo zigbuild --release --target x86_64-unknown-linux-musl
cargo zigbuild --release --target armv7-unknown-linux-musleabihf
```

## Quick Start

1. Copy [config.example.toml](config.example.toml) to `config.toml` and adjust listen address, upstreams, and rules.
2. Download `geosite.dat`:

   ```bash
   smartdns update-geo -c config.toml
   # Optional proxy:
   smartdns update-geo -c config.toml --proxy socks5://127.0.0.1:1080
   ```

3. Validate configuration and test rule matching:

   ```bash
   smartdns check -c config.toml
   smartdns test -c config.toml www.baidu.com A
   smartdns test -c config.toml www.google.com AAAA
   ```

4. Run in foreground:

   ```bash
   smartdns run -c config.toml
   ```

> **macOS note**: When listening on a custom loopback IP such as `127.0.35.53:53`, add the loopback alias first:
> `sudo ifconfig lo0 alias 127.0.35.53 up`

## Windows NT Service

Run from an elevated (Administrator) PowerShell/CMD prompt. Make sure `[log].file` is set in `config.toml`:

```powershell
smartdns.exe service install -c C:\smartdns\config.toml
smartdns.exe service start
smartdns.exe service status
smartdns.exe service stop
smartdns.exe service uninstall
```

All relative paths inside `config.toml` (`geosite.dat`, log file) are resolved relative to the directory containing `config.toml`.

## Cutting a release

The Release workflow publishes a GitHub Release only after it is on the default branch (`master`).

1. Set `version` in `Cargo.toml` (this tree is `0.1.0`).
2. Merge the workflow to `master`.
3. Push the matching tag, `git tag v0.1.0 && git push origin v0.1.0`, or run **Actions → Release → Run workflow** on `master` with the tag `v0.1.0`.

The tag must be `v` plus the `Cargo.toml` version. The workflow builds the four archives, attaches `SHA256SUMS` and `config.example.toml`, and creates the release. A manual run creates the tag on the selected commit when the tag does not already exist. Pushing the tag before the workflow file is on `master` does not run it.
