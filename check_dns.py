# -*- coding: utf-8 -*-
"""直连测试公共 DNS over HTTPS / DNS over TLS，不走 HTTP 代理。

用法:
    python check_dns.py
    python check_dns.py --timeout 5 --workers 8
    python check_dns.py --only dot

协议:
    DoT  DNS over TLS（RFC 7858）。形式 tls://地址:853。
         先在 TCP 853 上完成 TLS，再发送带 2 字节长度前缀的 DNS 报文。
         tls://1.1.1.1:853 是 Cloudflare。证书名是 one.one.one.one，不是 IP。
    DoH  DNS over HTTPS（RFC 8484）。形式 https://主机/路径。
         同一份 DNS 报文放进 HTTPS POST。不少服务器只接受 HTTP/2。

改下面的 SERVERS 即可增减服务器。sni 留空时，DoT 用主机名做证书名。
判定:
    可用        one.one.one.one 解析到 1.1.1.1 或 1.0.0.1
    可用(过滤)  上面的名字被拦，但 example.com 仍有公网答案
    失败        连不上、证书不对，或答案不可信
"""

from __future__ import annotations

import argparse
import socket
import ssl
import struct
import sys
import unicodedata
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from urllib.parse import urlparse

try:
    import h2.config
    import h2.connection
    import h2.events
except ImportError:  # DoT 仍可测，DoH 需要 HTTP/2
    HAS_H2 = False
else:
    HAS_H2 = True


PROBE = "one.one.one.one"
PROBE_OK = {"1.1.1.1", "1.0.0.1"}
FALLBACK = "example.com"


@dataclass(frozen=True)
class Server:
    kind: str  # "doh" 或 "dot"
    name: str
    where: str
    policy: str
    endpoint: str  # DoH 填 https URL；DoT 填主机名或 IP
    sni: str = ""  # DoT 连 IP 时的证书名。空则用主机名


# 上次在这台机器上直连测过的，加上常见公共服务器。
# 失败的也留着，下次网络变了再跑就能看出来。
SERVERS: list[Server] = [
    # --- DoT：tls://主机:853 ---
    Server("dot", "Cloudflare", "US", "无过滤", "1.1.1.1", "one.one.one.one"),
    Server("dot", "Cloudflare 备用", "US", "无过滤", "1.0.0.1", "one.one.one.one"),
    Server("dot", "Cloudflare 域名", "US", "无过滤", "one.one.one.one"),
    Server("dot", "Cloudflare 安全", "US", "拦恶意", "1.1.1.2", "security.cloudflare-dns.com"),
    Server("dot", "Cloudflare 家庭", "US", "拦恶意和成人", "1.1.1.3", "family.cloudflare-dns.com"),
    Server("dot", "Google", "US", "无过滤", "8.8.8.8", "dns.google"),
    Server("dot", "Google 备用", "US", "无过滤", "8.8.4.4", "dns.google"),
    Server("dot", "Google 域名", "US", "无过滤", "dns.google"),
    Server("dot", "Quad9", "CH", "拦恶意", "9.9.9.9", "dns.quad9.net"),
    Server("dot", "Quad9 备用", "CH", "拦恶意", "149.112.112.112", "dns.quad9.net"),
    Server("dot", "Quad9 无过滤", "CH", "无过滤", "9.9.9.10", "dns10.quad9.net"),
    Server("dot", "Quad9 域名", "CH", "拦恶意", "dns.quad9.net"),
    Server("dot", "AdGuard", "CY", "拦广告", "94.140.14.14", "dns.adguard-dns.com"),
    Server("dot", "AdGuard 备用", "CY", "拦广告", "94.140.15.15", "dns.adguard-dns.com"),
    Server("dot", "AdGuard 域名", "CY", "拦广告", "dns.adguard-dns.com"),
    Server("dot", "AdGuard 无过滤", "CY", "无过滤", "unfiltered.adguard-dns.com"),
    Server("dot", "OpenDNS", "US", "无过滤", "208.67.222.222", "dns.opendns.com"),
    Server("dot", "OpenDNS 域名", "US", "无过滤", "dns.opendns.com"),
    Server("dot", "Control D 无过滤", "CA", "无过滤", "p0.freedns.controld.com"),
    Server("dot", "NextDNS", "US", "看配置", "dns.nextdns.io"),
    Server("dot", "CIRA Private", "CA", "拦恶意", "private.canadianshield.cira.ca"),
    Server("dot", "Applied Privacy", "AT", "无过滤", "146.255.56.98", "dot1.applied-privacy.net"),
    Server("dot", "Applied Privacy 域名", "AT", "无过滤", "dot1.applied-privacy.net"),
    Server("dot", "Digitale Gesellschaft", "CH", "无过滤", "185.95.218.42", "dns.digitale-gesellschaft.ch"),
    Server("dot", "Digitale Gesellschaft 域名", "CH", "无过滤", "dns.digitale-gesellschaft.ch"),
    Server("dot", "SWITCH", "CH", "拦恶意", "130.59.31.248", "dns.switch.ch"),
    Server("dot", "SWITCH 域名", "CH", "拦恶意", "dns.switch.ch"),
    Server("dot", "CZ.NIC ODVR", "CZ", "无过滤", "185.43.135.1", "odvr.nic.cz"),
    Server("dot", "CZ.NIC ODVR 域名", "CZ", "无过滤", "odvr.nic.cz"),
    Server("dot", "UncensoredDNS", "DK", "无过滤", "91.239.100.100", "anycast.uncensoreddns.org"),
    Server("dot", "UncensoredDNS 域名", "DK", "无过滤", "anycast.uncensoreddns.org"),
    Server("dot", "UncensoredDNS 单播", "DK", "无过滤", "89.233.43.71", "unicast.uncensoreddns.org"),
    Server("dot", "UncensoredDNS 单播域名", "DK", "无过滤", "unicast.uncensoreddns.org"),
    Server("dot", "DNS4EU 无过滤", "EU", "无过滤", "86.54.11.200", "unfiltered.joindns4.eu"),
    Server("dot", "DNS4EU 无过滤域名", "EU", "无过滤", "unfiltered.joindns4.eu"),
    Server("dot", "DNS4EU 防护", "EU", "拦恶意", "86.54.11.1", "protective.joindns4.eu"),
    Server("dot", "DNS4EU 防护域名", "EU", "拦恶意", "protective.joindns4.eu"),
    Server("dot", "DNS4EU 去广告", "EU", "拦广告", "86.54.11.213", "noads.joindns4.eu"),
    Server("dot", "DNS4EU 去广告域名", "EU", "拦广告", "noads.joindns4.eu"),
    Server("dot", "CleanBrowsing Security", "US", "拦恶意", "185.228.168.9", "security-filter-dns.cleanbrowsing.org"),
    Server("dot", "CleanBrowsing Security 域名", "US", "拦恶意", "security-filter-dns.cleanbrowsing.org"),
    Server("dot", "CleanBrowsing Adult", "US", "拦成人", "185.228.168.10", "adult-filter-dns.cleanbrowsing.org"),
    Server("dot", "CleanBrowsing Adult 域名", "US", "拦成人", "adult-filter-dns.cleanbrowsing.org"),
    Server("dot", "CleanBrowsing Family", "US", "家庭过滤", "185.228.168.168", "family-filter-dns.cleanbrowsing.org"),
    Server("dot", "CleanBrowsing Family 域名", "US", "家庭过滤", "family-filter-dns.cleanbrowsing.org"),
    Server("dot", "NWPS", "FI", "拦广告", "95.217.11.63", "public.ns.nwps.fi"),
    Server("dot", "NWPS 域名", "FI", "拦广告", "public.ns.nwps.fi"),
    Server("dot", "LibreDNS", "GR", "无过滤", "dot.libredns.gr"),
    Server("dot", "dns.sb", "anycast", "无过滤", "185.222.222.222", "dns.sb"),
    Server("dot", "dns.sb 域名", "anycast", "无过滤", "dns.sb"),
    Server("dot", "IIJ", "JP", "无过滤", "public.dns.iij.jp"),
    Server("dot", "Mullvad", "SE", "无过滤，已宣布停服", "194.242.2.2", "dns.mullvad.net"),
    Server("dot", "Mullvad 域名", "SE", "无过滤，已宣布停服", "dns.mullvad.net"),
    Server("dot", "Quad101", "TW", "无过滤", "101.101.101.101", "dns.twnic.tw"),
    # --- DoH：https://主机/路径 ---
    Server("doh", "Digitale Gesellschaft", "CH", "无过滤", "https://dns.digitale-gesellschaft.ch/dns-query"),
    Server("doh", "CZ.NIC ODVR", "CZ", "无过滤", "https://odvr.nic.cz/doh"),
    Server("doh", "SWITCH", "CH", "拦恶意", "https://dns.switch.ch/dns-query"),
    Server("doh", "UncensoredDNS 单播", "DK", "无过滤", "https://unicast.uncensoreddns.org/dns-query"),
    Server("doh", "UncensoredDNS", "DK", "无过滤", "https://anycast.uncensoreddns.org/dns-query"),
    Server("doh", "Applied Privacy", "AT", "无过滤", "https://doh.applied-privacy.net/query"),
    Server("doh", "DNS4EU 无过滤", "EU", "无过滤", "https://unfiltered.joindns4.eu/dns-query"),
    Server("doh", "DNS4EU 防护", "EU", "拦恶意", "https://protective.joindns4.eu/dns-query"),
    Server("doh", "DNS4EU 去广告", "EU", "拦广告", "https://noads.joindns4.eu/dns-query"),
    Server("doh", "NWPS", "FI", "拦广告", "https://public.ns.nwps.fi/dns-query"),
    Server("doh", "CleanBrowsing Security", "US", "拦恶意", "https://doh.cleanbrowsing.org/doh/security-filter/"),
    Server("doh", "CleanBrowsing Adult", "US", "拦成人", "https://doh.cleanbrowsing.org/doh/adult-filter/"),
    Server("doh", "CleanBrowsing Family", "US", "家庭过滤", "https://doh.cleanbrowsing.org/doh/family-filter/"),
    Server("doh", "DNS for Family", "DE", "强过滤", "https://dns-doh.dnsforfamily.com/dns-query"),
    Server("doh", "Cloudflare", "US", "无过滤", "https://cloudflare-dns.com/dns-query"),
    Server("doh", "Cloudflare 安全", "US", "拦恶意", "https://security.cloudflare-dns.com/dns-query"),
    Server("doh", "Google", "US", "无过滤", "https://dns.google/dns-query"),
    Server("doh", "Quad9", "CH", "拦恶意", "https://dns.quad9.net/dns-query"),
    Server("doh", "Quad9 无过滤", "CH", "无过滤", "https://dns10.quad9.net/dns-query"),
    Server("doh", "AdGuard", "CY", "拦广告", "https://dns.adguard-dns.com/dns-query"),
    Server("doh", "AdGuard 无过滤", "CY", "无过滤", "https://unfiltered.adguard-dns.com/dns-query"),
    Server("doh", "OpenDNS", "US", "无过滤", "https://doh.opendns.com/dns-query"),
    Server("doh", "NextDNS", "US", "看配置", "https://dns.nextdns.io/dns-query"),
    Server("doh", "Control D 无过滤", "CA", "无过滤", "https://freedns.controld.com/p0"),
    Server("doh", "CIRA Private", "CA", "拦恶意", "https://private.canadianshield.cira.ca/dns-query"),
    Server("doh", "dns.sb", "anycast", "无过滤", "https://doh.dns.sb/dns-query"),
    Server("doh", "IIJ", "JP", "无过滤", "https://public.dns.iij.jp/dns-query"),
    Server("doh", "Wikimedia", "anycast", "无过滤", "https://wikimedia-dns.org/dns-query"),
    Server("doh", "LibreDNS", "GR", "无过滤", "https://doh.libredns.gr/dns-query"),
    Server("doh", "dnsforge", "DE", "拦广告", "https://dnsforge.de/dns-query"),
    Server("doh", "Mullvad", "SE", "无过滤，已宣布停服", "https://dns.mullvad.net/dns-query"),
    Server("doh", "Hurricane Electric", "US", "无过滤", "https://ordns.he.net/dns-query"),
]


@dataclass
class Result:
    server: Server
    status: str  # ok, filtered, fail
    ms: int
    detail: str
    used_ip: str
    error: str


def display_width(text: str) -> int:
    width = 0
    for ch in text:
        width += 2 if unicodedata.east_asian_width(ch) in ("W", "F") else 1
    return width


def pad(text: str, width: int) -> str:
    return text + " " * max(0, width - display_width(text))


def is_ip(host: str) -> bool:
    try:
        socket.inet_aton(host)
        return True
    except OSError:
        return False


def is_bogon(ip: str) -> bool:
    try:
        raw = socket.inet_aton(ip)
    except OSError:
        return True
    n = struct.unpack("!I", raw)[0]
    a = (n >> 24) & 0xFF
    b = (n >> 16) & 0xFF
    if a in (0, 10, 127) or a >= 240:
        return True
    if a == 100 and 64 <= b <= 127:
        return True
    if a == 169 and b == 254:
        return True
    if a == 172 and 16 <= b <= 31:
        return True
    if a == 192 and b == 168:
        return True
    if a == 198 and b in (18, 19):
        return True
    if a == 249:  # 保留段，这边的 DNS 用它做过假地址
        return True
    return False


def encode_name(name: str) -> bytes:
    out = b""
    for label in name.strip(".").split("."):
        raw = label.encode("ascii")
        if not raw or len(raw) > 63:
            raise ValueError(f"坏域名: {name}")
        out += bytes([len(raw)]) + raw
    return out + b"\x00"


def build_query(name: str) -> bytes:
    header = struct.pack("!HHHHHH", 0xABCD, 0x0100, 1, 0, 0, 0)
    return header + encode_name(name) + struct.pack("!HH", 1, 1)


def skip_name(buf: bytes, offset: int) -> int:
    pos = offset
    end = offset
    jumped = False
    guard = 0
    while guard < 40 and pos < len(buf):
        length = buf[pos]
        if length == 0:
            if not jumped:
                end = pos + 1
            break
        if length & 0xC0 == 0xC0:
            if not jumped:
                end = pos + 2
            if pos + 1 >= len(buf):
                break
            pos = ((length & 0x3F) << 8) | buf[pos + 1]
            jumped = True
            guard += 1
            continue
        pos += 1 + length
        if not jumped:
            end = pos
        guard += 1
    return end


def parse_a(buf: bytes) -> tuple[int, list[str]]:
    if len(buf) < 12:
        return -1, []
    rcode = buf[3] & 0x0F
    qd, an = struct.unpack("!HH", buf[4:8])
    offset = 12
    for _ in range(qd):
        offset = skip_name(buf, offset) + 4
    ips: list[str] = []
    for _ in range(an):
        if offset + 10 > len(buf):
            break
        offset = skip_name(buf, offset)
        if offset + 10 > len(buf):
            break
        rtype, _cls, _ttl, rdlen = struct.unpack("!HHIH", buf[offset : offset + 10])
        offset += 10
        if offset + rdlen > len(buf):
            break
        if rtype == 1 and rdlen == 4:
            ips.append(socket.inet_ntoa(buf[offset : offset + 4]))
        offset += rdlen
    return rcode, ips


def short_error(exc: BaseException) -> str:
    if isinstance(exc, (TimeoutError, socket.timeout)):
        return "超时"
    if isinstance(exc, ConnectionResetError):
        return "连接被重置"
    if isinstance(exc, ConnectionRefusedError):
        return "连接被拒绝"
    if isinstance(exc, ssl.SSLCertVerificationError):
        return "证书校验失败"
    if isinstance(exc, ssl.SSLError):
        text = str(exc).lower()
        if "certificate" in text or "hostname" in text:
            return "证书校验失败"
        if "protocol" in text or "alert" in text:
            return "TLS 握手失败"
        return "TLS 失败"
    text = str(exc).replace("\n", " ")
    lower = text.lower()
    if "timed out" in lower or "timeout" in lower:
        return "超时"
    if "10054" in text or "reset" in lower or "forcibly closed" in lower:
        return "连接被重置"
    if "10060" in text or "10061" in text:
        return "连不上"
    if "getaddrinfo" in lower or "nodename" in lower or "name or service not known" in lower:
        return "域名解析失败"
    return text[:90]


def resolve_v4(host: str) -> list[str]:
    if is_ip(host):
        return [host]
    found: list[str] = []
    for item in socket.getaddrinfo(host, None, socket.AF_INET, socket.SOCK_STREAM):
        ip = item[4][0]
        if ip not in found and not is_bogon(ip):
            found.append(ip)
    return found[:4]


def recvall(sock: ssl.SSLSocket, size: int) -> bytes:
    buf = b""
    while len(buf) < size:
        chunk = sock.recv(size - len(buf))
        if not chunk:
            raise ConnectionError("连接中断")
        buf += chunk
    return buf


def tls_connect(ip: str, port: int, sni: str, timeout: float, alpn: list[str] | None) -> ssl.SSLSocket:
    ctx = ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    if alpn:
        ctx.set_alpn_protocols(alpn)
    raw = socket.create_connection((ip, port), timeout=timeout)
    raw.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    raw.settimeout(timeout)
    try:
        return ctx.wrap_socket(raw, server_hostname=sni)
    except Exception:
        raw.close()
        raise


def dot_query(ip: str, sni: str, name: str, timeout: float) -> tuple[int, list[str]]:
    # ALPN "dot" 是可选项。对端不支持时握手仍应成功。
    ssock = tls_connect(ip, 853, sni, timeout, ["dot"])
    try:
        query = build_query(name)
        ssock.sendall(struct.pack("!H", len(query)) + query)
        length = struct.unpack("!H", recvall(ssock, 2))[0]
        if length < 12 or length > 65535:
            raise ConnectionError(f"DNS 长度异常: {length}")
        return parse_a(recvall(ssock, length))
    finally:
        ssock.close()


def doh_h2(ssock: ssl.SSLSocket, host: str, path: str, query: bytes) -> tuple[int, bytes]:
    config = h2.config.H2Configuration(client_side=True, header_encoding=None)
    conn = h2.connection.H2Connection(config=config)
    conn.initiate_connection()
    ssock.sendall(conn.data_to_send())
    stream_id = conn.get_next_available_stream_id()
    headers = [
        (b":method", b"POST"),
        (b":path", path.encode("ascii")),
        (b":authority", host.encode("ascii")),
        (b":scheme", b"https"),
        (b"accept", b"application/dns-message"),
        (b"content-type", b"application/dns-message"),
        (b"content-length", str(len(query)).encode("ascii")),
    ]
    conn.send_headers(stream_id, headers, end_stream=False)
    conn.send_data(stream_id, query, end_stream=True)
    ssock.sendall(conn.data_to_send())
    status = 0
    body = b""
    ended = False
    while not ended:
        data = ssock.recv(65535)
        if not data:
            break
        events = conn.receive_data(data)
        for event in events:
            if isinstance(event, h2.events.ResponseReceived):
                for key, value in event.headers:
                    if key == b":status":
                        status = int(value)
            elif isinstance(event, h2.events.DataReceived):
                body += event.data
                conn.acknowledge_received_data(event.flow_controlled_length, event.stream_id)
            elif isinstance(event, h2.events.StreamEnded) and event.stream_id == stream_id:
                ended = True
            elif isinstance(event, h2.events.StreamReset) and event.stream_id == stream_id:
                raise ConnectionError(f"HTTP/2 流被重置: {event.error_code}")
            elif isinstance(event, (h2.events.ConnectionTerminated,)):
                raise ConnectionError(f"HTTP/2 连接关闭: {event.error_code}")
        pending = conn.data_to_send()
        if pending:
            ssock.sendall(pending)
    if not status:
        raise ConnectionError("没有收到 HTTP 状态")
    return status, body


def doh_h1(ssock: ssl.SSLSocket, host: str, path: str, query: bytes) -> tuple[int, bytes]:
    request = (
        f"POST {path} HTTP/1.1\r\n"
        f"Host: {host}\r\n"
        "Accept: application/dns-message\r\n"
        "Content-Type: application/dns-message\r\n"
        f"Content-Length: {len(query)}\r\n"
        "Connection: close\r\n\r\n"
    ).encode("ascii") + query
    ssock.sendall(request)
    data = b""
    while b"\r\n\r\n" not in data:
        chunk = ssock.recv(4096)
        if not chunk:
            break
        data += chunk
    head, _, rest = data.partition(b"\r\n\r\n")
    lines = head.decode("iso-8859-1", "replace").split("\r\n")
    parts = lines[0].split(" ")
    if len(parts) < 2 or not parts[1].isdigit():
        raise ConnectionError("HTTP 响应异常")
    status = int(parts[1])
    headers: dict[str, str] = {}
    for line in lines[1:]:
        if ":" in line:
            key, value = line.split(":", 1)
            headers[key.lower().strip()] = value.strip()
    if "content-length" in headers:
        need = int(headers["content-length"])
        while len(rest) < need:
            chunk = ssock.recv(need - len(rest))
            if not chunk:
                break
            rest += chunk
        body = rest[:need]
    else:
        while True:
            chunk = ssock.recv(65535)
            if not chunk:
                break
            rest += chunk
        body = rest
    return status, body


def doh_query(ip: str, url: str, name: str, timeout: float) -> tuple[int, list[str]]:
    if not HAS_H2:
        raise RuntimeError("未安装 h2，无法测 DoH。运行: python -m pip install h2")
    parsed = urlparse(url)
    host = parsed.hostname or ""
    path = parsed.path or "/"
    if parsed.query:
        path += "?" + parsed.query
    ssock = tls_connect(ip, 443, host, timeout, ["h2", "http/1.1"])
    try:
        query = build_query(name)
        if ssock.selected_alpn_protocol() == "h2":
            status, body = doh_h2(ssock, host, path, query)
        else:
            status, body = doh_h1(ssock, host, path, query)
        if status != 200:
            raise ConnectionError(f"HTTP {status}")
        return parse_a(body)
    finally:
        ssock.close()


def query(server: Server, ip: str, name: str, timeout: float) -> tuple[int, list[str]]:
    if server.kind == "dot":
        sni = server.sni or server.endpoint
        return dot_query(ip, sni, name, timeout)
    return doh_query(ip, server.endpoint, name, timeout)


def public_answers(ips: list[str]) -> list[str]:
    return [ip for ip in ips if not is_bogon(ip) and ip != "0.0.0.0"]


def check_server(server: Server, timeout: float) -> Result:
    import time

    host = server.endpoint
    if server.kind == "doh":
        host = urlparse(server.endpoint).hostname or ""
    try:
        ips = resolve_v4(host)
    except OSError as exc:
        return Result(server, "fail", 0, "", "", short_error(exc))
    if not ips:
        return Result(server, "fail", 0, "", "", "域名没有可用的 IPv4")

    last_error = "连不上"
    for ip in ips:
        # 1.1.1.1 这类地址会偶发被重置，同一地址再试一次。
        for attempt in range(2):
            started = time.perf_counter()
            try:
                rcode, answers = query(server, ip, PROBE, timeout)
                elapsed = int((time.perf_counter() - started) * 1000)
                if rcode == 0 and PROBE_OK.intersection(answers):
                    return Result(server, "ok", elapsed, ",".join(answers), ip, "")
                # 探针被拦时，再用一个普通域名确认服务器本身在答题。
                rcode2, answers2 = query(server, ip, FALLBACK, timeout)
                elapsed = int((time.perf_counter() - started) * 1000)
                if rcode2 == 0 and public_answers(answers2):
                    shown = ",".join(answers) if answers else f"rcode={rcode}"
                    return Result(server, "filtered", elapsed, f"{PROBE} -> {shown}", ip, "")
                last_error = "响应不可信"
                break
            except Exception as exc:
                last_error = short_error(exc)
                if last_error != "连接被重置" or attempt == 1:
                    break
    return Result(server, "fail", 0, "", "", last_error)


def endpoint_text(server: Server) -> str:
    if server.kind == "dot":
        text = f"tls://{server.endpoint}:853"
        if server.sni and server.sni != server.endpoint:
            text += f"  证书名 {server.sni}"
        return text
    return server.endpoint


def status_text(status: str) -> str:
    return {"ok": "可用", "filtered": "可用(过滤)", "fail": "失败"}.get(status, status)


def print_report(results: list[Result]) -> None:
    order = {"ok": 0, "filtered": 1, "fail": 2}
    results.sort(key=lambda item: (order[item.status], item.ms if item.status != "fail" else 10**9, item.server.kind, item.server.name))
    rows: list[tuple[str, str, str, str, str]] = []
    for item in results:
        latency = f"{item.ms}ms" if item.status != "fail" else ""
        extra = item.error
        if item.used_ip:
            extra = f"连到 {item.used_ip}"
            if item.status == "filtered":
                extra += f"  {item.detail}"
        rows.append((
            status_text(item.status),
            latency,
            item.server.kind.upper(),
            item.server.name,
            endpoint_text(item.server) + (f"  {extra}" if extra else ""),
        ))
    print()
    for status, latency, kind, name, rest in rows:
        print(pad(status, 12) + pad(latency, 8) + pad(kind, 5) + pad(name, 32) + rest)
    ok = sum(1 for item in results if item.status == "ok")
    filtered = sum(1 for item in results if item.status == "filtered")
    fail = sum(1 for item in results if item.status == "fail")
    print()
    print(f"合计 {len(results)}  可用 {ok}  可用(过滤) {filtered}  失败 {fail}")


def main() -> int:
    parser = argparse.ArgumentParser(description="直连测试 DoH / DoT 服务器")
    parser.add_argument("--timeout", type=float, default=5, help="每个连接的超时秒数，默认 5")
    parser.add_argument("--workers", type=int, default=8, help="并发数，默认 8")
    parser.add_argument("--only", choices=("all", "doh", "dot"), default="all")
    args = parser.parse_args()
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")

    selected = [item for item in SERVERS if args.only == "all" or item.kind == args.only]
    print("直连测试，不使用 HTTP 代理。")
    print("DoT 是 DNS over TLS，端口 853。tls://1.1.1.1:853 就是 Cloudflare 的 DoT。")
    print("DoH 是 DNS over HTTPS，端口 443。")
    if not HAS_H2 and any(item.kind == "doh" for item in selected):
        print("没有安装 h2，DoH 会失败。可运行: python -m pip install h2")
    print(f"共 {len(selected)} 个，超时 {args.timeout:g} 秒，并发 {args.workers}。")

    results: list[Result] = []
    with ThreadPoolExecutor(max_workers=max(1, args.workers)) as pool:
        futures = [pool.submit(check_server, item, args.timeout) for item in selected]
        for future in as_completed(futures):
            results.append(future.result())
    print_report(results)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
