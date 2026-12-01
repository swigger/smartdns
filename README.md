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

## Build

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
