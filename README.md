# PacketLens

**Network Diagnostics Suite — Python 3 Stdlib CLI + Interactive Web Packet & CIDR Workbench.**

[![Live Demo](https://img.shields.io/badge/Live%20Demo-GitHub%20Pages-10B981?style=for-the-badge)](https://harmfuldz-netizen.github.io/packet-lens/)
[![Zero Dependencies](https://img.shields.io/badge/Dependencies-Zero-38BDF8?style=for-the-badge)](#architecture)
[![Python 3.9+](https://img.shields.io/badge/Python-3.9%2B%20Stdlib-A78BFA?style=for-the-badge)](#python-cli-usage)
[![License: MIT](https://img.shields.io/badge/License-MIT-94A3B8?style=for-the-badge)](LICENSE)

> **Live Web Workbench:** [https://harmfuldz-netizen.github.io/packet-lens/](https://harmfuldz-netizen.github.io/packet-lens/)

---

## Overview

**PacketLens** pairs a zero-dependency **Python 3 network diagnostics CLI** (`packet_lens.py`) with a **client-side NOC web workbench** (`index.html`, `styles.css`, `app.js`) designed for SREs, network engineers, and backend developers.

### Web Workbench Highlights
- **IPv4 CIDR & 32-Bit Binary Workbench**:
  - Instant unsigned 32-bit calculation for Network Address, Broadcast, Netmask, Wildcard Mask, First/Last Usable Host, Total Usable Hosts (with RFC 3021 `/31` and `/32` host-route handling), IP Class, and RFC Address Scope.
  - **Interactive 32-Bit Binary Octet Visualizer**: Flip individual bits in real time and inspect network-prefix vs. host-bit masking alongside aligned bitwise `AND` rows.
  - **Subnet Subdivision Planner**: Split any block into `/N+1` through `/N+4` child networks and click any row to inspect it.
- **Interactive TCP & TLS 1.3 Handshake Dissector**:
  - Step through 6 wire-accurate frames: `TCP SYN` → `SYN-ACK` → `ACK` → `TLS 1.3 ClientHello (x25519)` → `ServerHello + Encrypted Cert Flight` → `AEAD Application Data (HTTP/2)`.
  - Click any protocol field in the L2/L3/L4/L7 layer tree **or** any raw byte in the Wireshark-style Hex/ASCII dump to inspect exact byte offsets, bit lengths, RFC specs, and an 8-bit TCP control flag matrix (`CWR ECE URG ACK PSH RST SYN FIN`).
- **Common Ports & HTTP Status Reference**:
  - Instant fuzzy search (`/` shortcut) and category filtering across curated TCP/UDP infrastructure ports and HTTP `1xx–5xx` status codes with RFC citations and practical NOC notes.

---

## Python CLI Usage

`packet_lens.py` uses **only the Python 3 standard library** (`asyncio`, `socket`, `ssl`, `ipaddress`, `time`, `argparse`, `json`) — no `pip install` or virtual environment required.

```bash
# 1. Full diagnostic suite (Async DNS + TCP latency probes + TLS 1.3 cert check)
python3 packet_lens.py inspect github.com --port 443

# 2. Compute IPv4 CIDR telemetry & subdivide into /26 subnets
python3 packet_lens.py cidr 192.168.10.42/24 --split 26

# 3. Measure async TCP connect latency, jitter, and packet loss
python3 packet_lens.py probe cloudflare.com --port 443 --count 5

# 4. Inspect live TLS certificate subject, issuer, SANs, cipher suite, and expiry window
python3 packet_lens.py tls example.com --port 443

# 5. Resolve IPv4/IPv6 records, canonical FQDN, and reverse PTR
python3 packet_lens.py dns dns.google

# 6. Emit machine-readable JSON for CI/CD pipelines or jq filtering
python3 packet_lens.py --json cidr 10.0.0.1/22
```

### Sample Output (`cidr`)

```text
PacketLens CLI · 2026-12-01 10:24:00 UTC

▸ IPv4 CIDR Telemetry — 192.168.10.42/24
────────────────────────────────────────────────────────────────
  Canonical CIDR       192.168.10.0/24
  Network Address      192.168.10.0
  Broadcast Address    192.168.10.255
  Subnet Mask          255.255.255.0  (/24)
  Wildcard Mask        0.0.0.255
  Usable Host Range    192.168.10.1  ->  192.168.10.254
  Usable Hosts         254 / 256 total (Standard Subnet)
  Class / Scope        Class C · Private LAN (RFC 1918)
```

---

## Architecture

```text
packet-lens/
├── packet_lens.py   # Python 3 stdlib async CLI (DNS, TCP probe, TLS, CIDR)
├── index.html       # Semantic NOC web workbench shell
├── styles.css       # Emerald & cool-slate telemetry design system
├── app.js           # Client-side CIDR math, packet dissector, fuzzy reference engine
├── LICENSE          # MIT License
└── README.md
```

No build tools, no bundlers, no runtime npm dependencies. Open `index.html` directly or host on GitHub Pages.

## License

MIT © 2026 POSTYZX / harmfuldz-netizen. See [LICENSE](LICENSE).
