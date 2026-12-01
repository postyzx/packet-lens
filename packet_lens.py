#!/usr/bin/env python3
"""
packet_lens.py — Zero-dependency Network Diagnostics CLI (Python 3 stdlib only).

Capabilities:
  - cidr    : IPv4 CIDR & subnet calculator with binary breakdown and subnet splitting
  - probe   : Async TCP latency & reachability prober (min/avg/max/jitter/loss)
  - tls     : Live TLS certificate, cipher, protocol, SAN, and expiry inspector
  - dns     : Async A/AAAA DNS resolver with FQDN and reverse PTR lookup
  - inspect : Unified diagnostic suite (DNS + TCP probe + TLS inspection)

Copyright (c) 2026 POSTYZX (harmfuldz-netizen). MIT License.
"""

from __future__ import annotations

import argparse
import asyncio
import dataclasses
import datetime as dt
import ipaddress
import json
import os
import socket
import ssl
import statistics
import sys
import time
from typing import Any, Dict, List, Optional, Tuple


# ---------------------------------------------------------------------------
# Terminal Styling Helpers (auto-disables when piped or NO_COLOR is set)
# ---------------------------------------------------------------------------

class Palette:
    def __init__(self, enabled: bool = True) -> None:
        self.enabled = enabled

    def _wrap(self, code: str, text: str) -> str:
        if not self.enabled:
            return text
        return f"\033[{code}m{text}\033[0m"

    def bold(self, text: str) -> str:
        return self._wrap("1", text)

    def dim(self, text: str) -> str:
        return self._wrap("2", text)

    def emerald(self, text: str) -> str:
        return self._wrap("38;5;42", text)

    def cyan(self, text: str) -> str:
        return self._wrap("38;5;81", text)

    def amber(self, text: str) -> str:
        return self._wrap("38;5;214", text)

    def rose(self, text: str) -> str:
        return self._wrap("38;5;204", text)

    def violet(self, text: str) -> str:
        return self._wrap("38;5;141", text)


def supports_color(no_color_flag: bool) -> bool:
    if no_color_flag or os.environ.get("NO_COLOR"):
        return False
    return sys.stdout.isatty()


def _configure_stdio_utf8() -> None:
    """Prevent UnicodeEncodeError on legacy Windows codepages."""
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if callable(reconfigure):
            try:
                reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass


# ---------------------------------------------------------------------------
# CIDR & Subnet Computation Engine
# ---------------------------------------------------------------------------

def _ipv4_class(ip: ipaddress.IPv4Address) -> str:
    first_octet = int(ip) >> 24
    if first_octet < 128:
        return "Class A"
    if first_octet < 192:
        return "Class B"
    if first_octet < 224:
        return "Class C"
    if first_octet < 240:
        return "Class D (Multicast)"
    return "Class E (Experimental)"


def _ipv4_scope(ip: ipaddress.IPv4Address) -> str:
    cgnat = ipaddress.IPv4Network("100.64.0.0/10")
    doc_nets = (
        ipaddress.IPv4Network("192.0.2.0/24"),
        ipaddress.IPv4Network("198.51.100.0/24"),
        ipaddress.IPv4Network("203.0.113.0/24"),
    )
    if ip.is_loopback:
        return "Loopback (RFC 1122)"
    if ip.is_link_local:
        return "Link-Local / APIPA (RFC 3927)"
    if ip in cgnat:
        return "Shared CGNAT (RFC 6598)"
    if any(ip in net for net in doc_nets):
        return "Documentation (RFC 5737)"
    if ip.is_multicast:
        return "Multicast (RFC 5771)"
    if ip.is_private:
        return "Private LAN (RFC 1918)"
    if ip.is_unspecified:
        return "Unspecified (0.0.0.0)"
    if ip.is_reserved:
        return "Reserved (IETF)"
    return "Public Routable (Global)"


def _to_dotted_binary(ip: ipaddress.IPv4Address) -> str:
    bits = f"{int(ip):032b}"
    return ".".join(bits[i : i + 8] for i in range(0, 32, 8))


def compute_cidr(cidr_input: str, split_prefix: Optional[int] = None) -> Dict[str, Any]:
    iface = ipaddress.IPv4Interface(cidr_input.strip())
    net = iface.network
    prefix = net.prefixlen
    total_addresses = net.num_addresses

    if prefix == 32:
        first_usable = str(net.network_address)
        last_usable = str(net.network_address)
        usable_hosts = 1
        usable_note = "Host Route (/32)"
    elif prefix == 31:
        first_usable = str(net.network_address)
        last_usable = str(net.broadcast_address)
        usable_hosts = 2
        usable_note = "Point-to-Point Link (RFC 3021)"
    else:
        first_usable = str(ipaddress.IPv4Address(int(net.network_address) + 1))
        last_usable = str(ipaddress.IPv4Address(int(net.broadcast_address) - 1))
        usable_hosts = max(0, total_addresses - 2)
        usable_note = "Standard Subnet"

    next_net_int = int(net.broadcast_address) + 1
    next_subnet = (
        f"{ipaddress.IPv4Address(next_net_int)}/{prefix}"
        if next_net_int <= 0xFFFFFFFF
        else None
    )

    subnets: List[Dict[str, str]] = []
    if split_prefix is not None:
        if split_prefix <= prefix or split_prefix > 32:
            raise ValueError(
                f"Split prefix /{split_prefix} must be between /{prefix + 1} and /32."
            )
        count = 1 << (split_prefix - prefix)
        limit = min(count, 64)
        for idx, sub in enumerate(net.subnets(new_prefix=split_prefix)):
            if idx >= limit:
                break
            if split_prefix == 32:
                rng = str(sub.network_address)
            elif split_prefix == 31:
                rng = f"{sub.network_address} - {sub.broadcast_address}"
            else:
                rng = (
                    f"{ipaddress.IPv4Address(int(sub.network_address) + 1)} - "
                    f"{ipaddress.IPv4Address(int(sub.broadcast_address) - 1)}"
                )
            subnets.append(
                {
                    "cidr": str(sub),
                    "network": str(sub.network_address),
                    "broadcast": str(sub.broadcast_address),
                    "usable_range": rng,
                }
            )

    return {
        "input": str(iface),
        "ip_address": str(iface.ip),
        "cidr": str(net),
        "prefix_length": prefix,
        "network_address": str(net.network_address),
        "broadcast_address": str(net.broadcast_address),
        "netmask": str(net.netmask),
        "wildcard_mask": str(net.hostmask),
        "first_usable": first_usable,
        "last_usable": last_usable,
        "total_addresses": total_addresses,
        "usable_hosts": usable_hosts,
        "usable_note": usable_note,
        "ip_class": _ipv4_class(iface.ip),
        "scope": _ipv4_scope(iface.ip),
        "next_subnet": next_subnet,
        "binary": {
            "ip": _to_dotted_binary(iface.ip),
            "netmask": _to_dotted_binary(net.netmask),
            "network": _to_dotted_binary(net.network_address),
        },
        "subnets": subnets,
    }


# ---------------------------------------------------------------------------
# Async DNS Resolution
# ---------------------------------------------------------------------------

async def resolve_dns(host: str) -> Dict[str, Any]:
    loop = asyncio.get_running_loop()
    t0 = time.perf_counter()
    try:
        infos = await loop.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        return {
            "host": host,
            "ok": False,
            "error": str(exc),
            "elapsed_ms": round(elapsed_ms, 2),
            "ipv4": [],
            "ipv6": [],
            "fqdn": None,
            "ptr": None,
        }

    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    ipv4 = sorted({info[4][0] for info in infos if info[0] == socket.AF_INET})
    ipv6 = sorted({info[4][0] for info in infos if info[0] == socket.AF_INET6})

    fqdn: Optional[str] = None
    ptr: Optional[str] = None
    try:
        fqdn = await loop.run_in_executor(None, socket.getfqdn, host)
    except Exception:
        fqdn = None

    primary_ip = ipv4[0] if ipv4 else (ipv6[0] if ipv6 else None)
    if primary_ip:
        try:
            ptr_name, _ = await loop.getnameinfo((primary_ip, 0), 0)
            if ptr_name and ptr_name != primary_ip:
                ptr = ptr_name
        except Exception:
            ptr = None

    return {
        "host": host,
        "ok": True,
        "elapsed_ms": round(elapsed_ms, 2),
        "ipv4": ipv4,
        "ipv6": ipv6,
        "fqdn": fqdn,
        "ptr": ptr,
    }


# ---------------------------------------------------------------------------
# Async TCP Latency Prober
# ---------------------------------------------------------------------------

@dataclasses.dataclass
class ProbeSample:
    seq: int
    ok: bool
    latency_ms: Optional[float]
    peer_ip: Optional[str]
    error: Optional[str] = None


async def _single_tcp_probe(
    host: str, port: int, timeout: float, seq: int
) -> ProbeSample:
    t0 = time.perf_counter()
    try:
        coro = asyncio.open_connection(host, port)
        reader, writer = await asyncio.wait_for(coro, timeout=timeout)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        peername = writer.get_extra_info("peername")
        peer_ip = peername[0] if isinstance(peername, tuple) and peername else None
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass
        return ProbeSample(
            seq=seq,
            ok=True,
            latency_ms=round(elapsed_ms, 2),
            peer_ip=peer_ip,
        )
    except Exception as exc:
        return ProbeSample(
            seq=seq,
            ok=False,
            latency_ms=None,
            peer_ip=None,
            error=type(exc).__name__ if not str(exc) else f"{type(exc).__name__}: {exc}",
        )


async def probe_tcp(
    host: str,
    port: int = 443,
    count: int = 4,
    timeout: float = 3.0,
    interval: float = 0.25,
) -> Dict[str, Any]:
    samples: List[ProbeSample] = []
    for seq in range(1, count + 1):
        sample = await _single_tcp_probe(host, port, timeout, seq)
        samples.append(sample)
        if seq < count and interval > 0:
            await asyncio.sleep(interval)

    latencies = [s.latency_ms for s in samples if s.ok and s.latency_ms is not None]
    succeeded = len(latencies)
    loss_pct = round(((count - succeeded) / count) * 100.0, 1) if count else 0.0
    peer_ip = next((s.peer_ip for s in samples if s.peer_ip), None)

    stats: Dict[str, Optional[float]] = {
        "min_ms": round(min(latencies), 2) if latencies else None,
        "avg_ms": round(statistics.mean(latencies), 2) if latencies else None,
        "max_ms": round(max(latencies), 2) if latencies else None,
        "jitter_ms": round(statistics.stdev(latencies), 2) if len(latencies) > 1 else 0.0 if latencies else None,
    }

    return {
        "host": host,
        "port": port,
        "peer_ip": peer_ip,
        "sent": count,
        "received": succeeded,
        "loss_pct": loss_pct,
        "stats": stats,
        "samples": [dataclasses.asdict(s) for s in samples],
    }


# ---------------------------------------------------------------------------
# Live TLS Certificate & Handshake Inspector
# ---------------------------------------------------------------------------

def _flatten_rdn(rdn_tuples: Any) -> Dict[str, str]:
    out: Dict[str, str] = {}
    if not rdn_tuples:
        return out
    for rdn in rdn_tuples:
        for pair in rdn:
            if len(pair) == 2:
                out[pair[0]] = pair[1]
    return out


def _parse_asn1_time(raw: Optional[str]) -> Optional[dt.datetime]:
    if not raw:
        return None
    try:
        ts = ssl.cert_time_to_seconds(raw)
        return dt.datetime.fromtimestamp(ts, tz=dt.timezone.utc)
    except Exception:
        return None


def inspect_tls_sync(
    host: str,
    port: int = 443,
    servername: Optional[str] = None,
    timeout: float = 5.0,
    insecure: bool = False,
) -> Dict[str, Any]:
    sni = servername or host
    ctx = ssl.create_default_context()
    ctx.set_alpn_protocols(["h2", "http/1.1"])
    if insecure:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

    t0 = time.perf_counter()
    try:
        with socket.create_connection((host, port), timeout=timeout) as raw_sock:
            peer_ip = raw_sock.getpeername()[0]
            with ctx.wrap_socket(raw_sock, server_hostname=sni) as tls_sock:
                handshake_ms = (time.perf_counter() - t0) * 1000.0
                cert = tls_sock.getpeercert()
                cipher_name, cipher_proto, cipher_bits = tls_sock.cipher() or (None, None, None)
                tls_version = tls_sock.version()
                alpn = tls_sock.selected_alpn_protocol()
    except Exception as exc:
        return {
            "host": host,
            "port": port,
            "sni": sni,
            "ok": False,
            "verified": not insecure,
            "error": f"{type(exc).__name__}: {exc}",
        }

    subject = _flatten_rdn(cert.get("subject")) if cert else {}
    issuer = _flatten_rdn(cert.get("issuer")) if cert else {}
    sans = [val for kind, val in (cert.get("subjectAltName") or ()) if kind == "DNS"] if cert else []
    not_before = _parse_asn1_time(cert.get("notBefore")) if cert else None
    not_after = _parse_asn1_time(cert.get("notAfter")) if cert else None

    days_remaining: Optional[int] = None
    expiry_status = "UNKNOWN"
    if not_after is not None:
        delta = not_after - dt.datetime.now(tz=dt.timezone.utc)
        days_remaining = delta.days
        if days_remaining < 0:
            expiry_status = "EXPIRED"
        elif days_remaining <= 14:
            expiry_status = "CRITICAL"
        elif days_remaining <= 30:
            expiry_status = "WARNING"
        else:
            expiry_status = "VALID"

    return {
        "host": host,
        "port": port,
        "sni": sni,
        "peer_ip": peer_ip,
        "ok": True,
        "verified": not insecure,
        "handshake_ms": round(handshake_ms, 2),
        "tls_version": tls_version,
        "alpn": alpn,
        "cipher": {
            "name": cipher_name,
            "protocol": cipher_proto,
            "bits": cipher_bits,
        },
        "certificate": {
            "common_name": subject.get("commonName"),
            "organization": subject.get("organizationName"),
            "issuer_cn": issuer.get("commonName"),
            "issuer_org": issuer.get("organizationName"),
            "serial_number": cert.get("serialNumber") if cert else None,
            "not_before": not_before.isoformat() if not_before else None,
            "not_after": not_after.isoformat() if not_after else None,
            "days_remaining": days_remaining,
            "expiry_status": expiry_status,
            "san_count": len(sans),
            "sans": sans[:12],
        },
    }


async def inspect_tls(
    host: str,
    port: int = 443,
    servername: Optional[str] = None,
    timeout: float = 5.0,
    insecure: bool = False,
) -> Dict[str, Any]:
    loop = asyncio.get_running_loop()
    return await loop.run_in_executor(
        None, inspect_tls_sync, host, port, servername, timeout, insecure
    )


# ---------------------------------------------------------------------------
# Human-Readable Telemetry Formatters
# ---------------------------------------------------------------------------

def _section(pal: Palette, title: str) -> None:
    print()
    print(f"{pal.emerald('▸')} {pal.bold(title)}")
    print(pal.dim("─" * 64))


def _kv(pal: Palette, label: str, value: Any, accent: Optional[str] = None) -> None:
    val_str = "-" if value is None or value == "" else str(value)
    if accent == "emerald":
        val_str = pal.emerald(val_str)
    elif accent == "cyan":
        val_str = pal.cyan(val_str)
    elif accent == "amber":
        val_str = pal.amber(val_str)
    elif accent == "rose":
        val_str = pal.rose(val_str)
    elif accent == "violet":
        val_str = pal.violet(val_str)
    print(f"  {pal.dim(f'{label:<20}')} {val_str}")


def render_cidr(pal: Palette, data: Dict[str, Any]) -> None:
    _section(pal, f"IPv4 CIDR Telemetry — {data['input']}")
    _kv(pal, "Canonical CIDR", data["cidr"], "emerald")
    _kv(pal, "Network Address", data["network_address"])
    _kv(pal, "Broadcast Address", data["broadcast_address"])
    _kv(pal, "Subnet Mask", f"{data['netmask']}  (/{data['prefix_length']})")
    _kv(pal, "Wildcard Mask", data["wildcard_mask"])
    _kv(pal, "Usable Host Range", f"{data['first_usable']}  ->  {data['last_usable']}", "cyan")
    _kv(
        pal,
        "Usable Hosts",
        f"{data['usable_hosts']:,} / {data['total_addresses']:,} total ({data['usable_note']})",
        "emerald",
    )
    _kv(pal, "Class / Scope", f"{data['ip_class']} · {data['scope']}", "amber")
    if data["next_subnet"]:
        _kv(pal, "Next Adjacent Net", data["next_subnet"])
    print()
    _kv(pal, "IP Binary", data["binary"]["ip"], "cyan")
    _kv(pal, "Mask Binary", data["binary"]["netmask"], "emerald")
    _kv(pal, "Network Binary", data["binary"]["network"])

    if data["subnets"]:
        _section(pal, f"Subnet Split Preview ({len(data['subnets'])} shown)")
        header_row = f"{'CIDR':<20} {'Usable Range':<35} {'Broadcast'}"
        print(f"  {pal.dim(header_row)}")
        for sub in data["subnets"]:
            cidr_col = f"{sub['cidr']:<20}"
            print(
                f"  {pal.emerald(cidr_col)} "
                f"{sub['usable_range']:<35} {pal.dim(sub['broadcast'])}"
            )


def render_dns(pal: Palette, data: Dict[str, Any]) -> None:
    _section(pal, f"DNS Resolution — {data['host']}")
    if not data["ok"]:
        _kv(pal, "Status", f"FAILED ({data['error']})", "rose")
        return
    _kv(pal, "Lookup Latency", f"{data['elapsed_ms']} ms", "emerald")
    _kv(pal, "IPv4 (A)", ", ".join(data["ipv4"]) if data["ipv4"] else "none", "cyan")
    _kv(pal, "IPv6 (AAAA)", ", ".join(data["ipv6"]) if data["ipv6"] else "none", "violet")
    _kv(pal, "Canonical FQDN", data["fqdn"])
    _kv(pal, "Reverse PTR", data["ptr"])


def render_probe(pal: Palette, data: Dict[str, Any]) -> None:
    _section(pal, f"TCP Connect Probe — {data['host']}:{data['port']}")
    _kv(pal, "Peer Address", data["peer_ip"] or "unresolved", "cyan")
    for s in data["samples"]:
        if s["ok"]:
            rtt_text = f"{s['latency_ms']:.2f} ms"
            print(
                f"  {pal.emerald('●')} seq={s['seq']:<2}  "
                f"connected {s['peer_ip']}:{data['port']}  "
                f"rtt={pal.emerald(rtt_text)}"
            )
        else:
            print(
                f"  {pal.rose('✕')} seq={s['seq']:<2}  "
                f"{pal.rose(s['error'] or 'connection failed')}"
            )
    stats = data["stats"]
    print()
    loss_accent = "emerald" if data["loss_pct"] == 0 else ("amber" if data["loss_pct"] < 100 else "rose")
    _kv(
        pal,
        "Delivery",
        f"{data['received']}/{data['sent']} succeeded ({data['loss_pct']}% loss)",
        loss_accent,
    )
    if stats["avg_ms"] is not None:
        _kv(
            pal,
            "Latency (min/avg/max)",
            f"{stats['min_ms']} / {stats['avg_ms']} / {stats['max_ms']} ms  (jitter ±{stats['jitter_ms']} ms)",
            "emerald",
        )


def render_tls(pal: Palette, data: Dict[str, Any]) -> None:
    _section(pal, f"TLS Certificate & Handshake — {data['host']}:{data['port']}")
    if not data["ok"]:
        _kv(pal, "Status", f"HANDSHAKE FAILED ({data['error']})", "rose")
        return
    cert = data["certificate"]
    status = cert["expiry_status"]
    status_accent = "emerald" if status == "VALID" else ("amber" if status == "WARNING" else "rose")
    _kv(pal, "Protocol / ALPN", f"{data['tls_version']}  ·  ALPN: {data['alpn'] or 'none'}", "violet")
    _kv(
        pal,
        "Negotiated Cipher",
        f"{data['cipher']['name']} ({data['cipher']['bits']}-bit)",
        "cyan",
    )
    _kv(pal, "TLS Handshake RTT", f"{data['handshake_ms']} ms", "emerald")
    _kv(pal, "Subject CN", cert["common_name"] or "(from SANs)")
    _kv(pal, "Issuer", f"{cert['issuer_cn'] or '-'} ({cert['issuer_org'] or '-'})")
    _kv(pal, "Valid Window", f"{cert['not_before']}  ->  {cert['not_after']}")
    _kv(
        pal,
        "Expiry Health",
        f"{status} ({cert['days_remaining']} days remaining)"
        if cert["days_remaining"] is not None
        else status,
        status_accent,
    )
    if cert["sans"]:
        extra = f" (+{cert['san_count'] - len(cert['sans'])} more)" if cert["san_count"] > len(cert["sans"]) else ""
        _kv(pal, f"DNS SANs ({cert['san_count']})", ", ".join(cert["sans"]) + extra)


# ---------------------------------------------------------------------------
# CLI Argument Parser & Entrypoint
# ---------------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    shared = argparse.ArgumentParser(add_help=False)
    shared.add_argument(
        "--json",
        action="store_true",
        default=argparse.SUPPRESS,
        help="Emit structured JSON output suitable for scripting and CI pipelines.",
    )
    shared.add_argument(
        "--no-color",
        action="store_true",
        default=argparse.SUPPRESS,
        help="Disable ANSI color codes in terminal output.",
    )

    parser = argparse.ArgumentParser(
        prog="packet_lens.py",
        description="PacketLens — Zero-dependency Python 3 stdlib network diagnostics CLI.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        default=False,
        help="Emit structured JSON output suitable for scripting and CI pipelines.",
    )
    parser.add_argument(
        "--no-color",
        action="store_true",
        default=False,
        help="Disable ANSI color codes in terminal output.",
    )

    sub = parser.add_subparsers(dest="command", required=True)

    p_cidr = sub.add_parser("cidr", parents=[shared], help="Compute IPv4 CIDR subnet telemetry & binary layout.")
    p_cidr.add_argument("network", help="IPv4 address with CIDR prefix (e.g. 192.168.10.42/24)")
    p_cidr.add_argument(
        "--split",
        type=int,
        default=None,
        metavar="PREFIX",
        help="Optionally subdivide into smaller subnets of PREFIX length (e.g. --split 26).",
    )

    p_probe = sub.add_parser("probe", parents=[shared], help="Measure async TCP connect latency & reachability.")
    p_probe.add_argument("host", help="Target hostname or IP address")
    p_probe.add_argument("-p", "--port", type=int, default=443, help="TCP port (default: 443)")
    p_probe.add_argument("-c", "--count", type=int, default=4, help="Number of probes (default: 4)")
    p_probe.add_argument("-t", "--timeout", type=float, default=3.0, help="Per-probe timeout seconds")

    p_tls = sub.add_parser("tls", parents=[shared], help="Inspect live TLS handshake, cipher suite, and X.509 certificate.")
    p_tls.add_argument("host", help="Target hostname or IP address")
    p_tls.add_argument("-p", "--port", type=int, default=443, help="TLS port (default: 443)")
    p_tls.add_argument("--sni", default=None, help="Override TLS SNI servername")
    p_tls.add_argument("-t", "--timeout", type=float, default=5.0, help="Socket timeout seconds")
    p_tls.add_argument(
        "--insecure",
        action="store_true",
        help="Skip certificate verification (note: suppresses parsed cert fields in Python ssl).",
    )

    p_dns = sub.add_parser("dns", parents=[shared], help="Resolve DNS A/AAAA records, FQDN, and reverse PTR.")
    p_dns.add_argument("host", help="Hostname to resolve")

    p_inspect = sub.add_parser("inspect", parents=[shared], help="Run full DNS + TCP probe + TLS diagnostic suite.")
    p_inspect.add_argument("host", help="Target hostname")
    p_inspect.add_argument("-p", "--port", type=int, default=443, help="Target port (default: 443)")
    p_inspect.add_argument("-c", "--count", type=int, default=3, help="TCP probe count (default: 3)")
    p_inspect.add_argument("-t", "--timeout", type=float, default=4.0, help="Timeout seconds")

    return parser


async def run_cli(args: argparse.Namespace) -> Tuple[int, Dict[str, Any]]:
    if args.command == "cidr":
        data = compute_cidr(args.network, args.split)
        return 0, {"command": "cidr", "data": data}

    if args.command == "dns":
        data = await resolve_dns(args.host)
        return (0 if data["ok"] else 1), {"command": "dns", "data": data}

    if args.command == "probe":
        data = await probe_tcp(args.host, args.port, args.count, args.timeout)
        return (0 if data["received"] > 0 else 1), {"command": "probe", "data": data}

    if args.command == "tls":
        data = await inspect_tls(args.host, args.port, args.sni, args.timeout, args.insecure)
        return (0 if data["ok"] else 1), {"command": "tls", "data": data}

    if args.command == "inspect":
        dns_res, probe_res, tls_res = await asyncio.gather(
            resolve_dns(args.host),
            probe_tcp(args.host, args.port, args.count, args.timeout),
            inspect_tls(args.host, args.port, None, args.timeout),
        )
        ok = dns_res["ok"] and probe_res["received"] > 0
        return (0 if ok else 1), {
            "command": "inspect",
            "host": args.host,
            "port": args.port,
            "dns": dns_res,
            "probe": probe_res,
            "tls": tls_res,
        }

    raise ValueError(f"Unknown command: {args.command}")


def main(argv: Optional[List[str]] = None) -> int:
    _configure_stdio_utf8()
    parser = build_parser()
    args = parser.parse_args(argv)
    pal = Palette(enabled=supports_color(args.no_color))

    try:
        code, payload = asyncio.run(run_cli(args))
    except ValueError as exc:
        if args.json:
            print(json.dumps({"ok": False, "error": str(exc)}, indent=2))
        else:
            print(f"{pal.rose('Error:')} {exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("\nInterrupted.", file=sys.stderr)
        return 130

    if args.json:
        print(json.dumps(payload, indent=2))
        return code

    header = f"PacketLens CLI · {dt.datetime.now(dt.timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')}"
    print(pal.bold(pal.emerald(header)))

    cmd = payload["command"]
    if cmd == "cidr":
        render_cidr(pal, payload["data"])
    elif cmd == "dns":
        render_dns(pal, payload["data"])
    elif cmd == "probe":
        render_probe(pal, payload["data"])
    elif cmd == "tls":
        render_tls(pal, payload["data"])
    elif cmd == "inspect":
        render_dns(pal, payload["dns"])
        render_probe(pal, payload["probe"])
        render_tls(pal, payload["tls"])

    print()
    return code


if __name__ == "__main__":
    raise SystemExit(main())
