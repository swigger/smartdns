# smartdns @VERSION@

Single-binary builds for Linux, Windows, macOS, and OpenWrt arm64. GeoSite and GeoIP databases are not included. Copy `config.example.toml` to `config.toml`, then run `smartdns update-geo -c config.toml`. Install steps for each platform are in the repository README.

| Asset | What it is |
| --- | --- |
| `smartdns-@VERSION@-x86_64-unknown-linux-musl.tar.gz` | Linux x86_64 desktop and server. Statically linked musl (not glibc). Includes `config.example.toml` and the systemd unit. |
| `smartdns-@VERSION@-x86_64-pc-windows-msvc.zip` | Windows x86_64. MSVC build with the C runtime linked statically. Includes `smartdns.exe` and `config.example.toml`. |
| `smartdns-@VERSION@-universal-apple-darwin.tar.gz` | macOS universal fat binary (x86_64 + arm64), ad-hoc signed and not notarized. Includes `config.example.toml` and a launchd plist. Minimum system: macOS 12. |
| `smartdns-@VERSION@-aarch64-unknown-linux-musl-openwrt.tar.gz` | OpenWrt arm64 only. Statically linked musl, plus `config.example.toml` and the procd init script `smartdns.init`. This is not an opkg package. |
| `config.example.toml` | Example configuration. The same file is inside every archive. |
| `SHA256SUMS` | SHA-256 of the files above. |

On Linux, `sha256sum -c SHA256SUMS`. On macOS, `shasum -a 256 -c SHA256SUMS`.

The Linux binary does not use glibc NSS. Leave `[bootstrap].servers` set, as in the example config. The OpenWrt archive runs on aarch64 routers only; armv7 and mips builds are not published.
