'use strict';

/* ============================================================================
   PacketLens Web Workbench — Zero-Dependency Network Telemetry Engine
   1. IPv4 CIDR & 32-bit Bitwise Calculator + Interactive Octets + Splitter
   2. Authentic Byte-Level TCP & TLS 1.3 Handshake Frame Dissector
   3. Curated Fuzzy-Search Port & HTTP Status Reference (~90 entries)
   4. Interactive Python CLI Companion Builder
   ============================================================================ */

(function () {
  // --------------------------------------------------------------------------
  // Shared Utilities
  // --------------------------------------------------------------------------
  const $ = (sel, root = document) => root.querySelector(sel);
  const $$ = (sel, root = document) => Array.from(root.querySelectorAll(sel));

  function showToast(message) {
    const region = $('#toast-region');
    if (!region) return;
    const el = document.createElement('div');
    el.className = 'toast';
    el.textContent = message;
    region.appendChild(el);
    setTimeout(() => {
      el.style.opacity = '0';
      el.style.transform = 'translateY(6px)';
      el.style.transition = 'opacity 180ms ease, transform 180ms ease';
      setTimeout(() => el.remove(), 200);
    }, 2200);
  }

  async function copyText(text, label) {
    try {
      await navigator.clipboard.writeText(text);
      showToast(`Copied ${label || 'to clipboard'}`);
    } catch (_) {
      const ta = document.createElement('textarea');
      ta.value = text;
      ta.style.position = 'fixed';
      ta.style.opacity = '0';
      document.body.appendChild(ta);
      ta.select();
      document.execCommand('copy');
      ta.remove();
      showToast(`Copied ${label || 'to clipboard'}`);
    }
  }

  function escapeHtml(str) {
    return String(str)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
  }

  // --------------------------------------------------------------------------
  // Tab Navigation + Keyboard Shortcuts
  // --------------------------------------------------------------------------
  const navTabs = $$('.nav-tab');
  const panels = {
    cidr: $('#panel-cidr'),
    dissector: $('#panel-dissector'),
    reference: $('#panel-reference'),
    cli: $('#panel-cli'),
  };

  function switchTab(tabId) {
    if (!panels[tabId]) return;
    navTabs.forEach((btn) => {
      const active = btn.dataset.tab === tabId;
      btn.classList.toggle('is-active', active);
      btn.setAttribute('aria-selected', String(active));
    });
    Object.entries(panels).forEach(([id, panel]) => {
      const active = id === tabId;
      panel.hidden = !active;
      panel.classList.toggle('is-active', active);
    });
  }

  navTabs.forEach((btn) => {
    btn.addEventListener('click', () => switchTab(btn.dataset.tab));
  });

  document.addEventListener('keydown', (e) => {
    const tag = document.activeElement ? document.activeElement.tagName : '';
    const typing = tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT';
    if (!typing && ['1', '2', '3', '4'].includes(e.key)) {
      const order = ['cidr', 'dissector', 'reference', 'cli'];
      switchTab(order[Number(e.key) - 1]);
    } else if (!typing && e.key === '/') {
      e.preventDefault();
      switchTab('reference');
      const search = $('#ref-search');
      if (search) search.focus();
    }
  });

  // ==========================================================================
  // MODULE 1: IPv4 CIDR & 32-BIT BINARY CALCULATOR
  // ==========================================================================
  const cidrState = {
    ipInt: (192 << 24 | 168 << 16 | 10 << 8 | 42) >>> 0,
    prefix: 24,
    splitOffset: 2, // split into /prefix+2 by default
  };

  function intToIpv4(num) {
    const u = num >>> 0;
    return [
      (u >>> 24) & 255,
      (u >>> 16) & 255,
      (u >>> 8) & 255,
      u & 255,
    ].join('.');
  }

  function ipv4ToInt(ipStr) {
    const parts = ipStr.trim().split('.');
    if (parts.length !== 4) return null;
    let acc = 0;
    for (let i = 0; i < 4; i++) {
      if (!/^\d{1,3}$/.test(parts[i])) return null;
      const n = Number(parts[i]);
      if (n < 0 || n > 255) return null;
      acc = ((acc << 8) | n) >>> 0;
    }
    return acc >>> 0;
  }

  function prefixToMask(prefix) {
    if (prefix <= 0) return 0;
    if (prefix >= 32) return 0xffffffff >>> 0;
    return (0xffffffff << (32 - prefix)) >>> 0;
  }

  function parseCidrInput(raw) {
    const trimmed = raw.trim();
    if (!trimmed) return null;
    const slashParts = trimmed.split('/');
    if (slashParts.length > 2) return null;
    const ipInt = ipv4ToInt(slashParts[0]);
    if (ipInt === null) return null;
    let prefix = 24;
    if (slashParts.length === 2) {
      if (!/^\d{1,2}$/.test(slashParts[1])) return null;
      prefix = Number(slashParts[1]);
      if (prefix < 0 || prefix > 32) return null;
    }
    return { ipInt, prefix };
  }

  function classifyIp(ipInt) {
    const o1 = (ipInt >>> 24) & 255;
    const o2 = (ipInt >>> 16) & 255;
    const o3 = (ipInt >>> 8) & 255;

    let ipClass = 'Class E (Experimental)';
    if (o1 < 128) ipClass = 'Class A';
    else if (o1 < 192) ipClass = 'Class B';
    else if (o1 < 224) ipClass = 'Class C';
    else if (o1 < 240) ipClass = 'Class D (Multicast)';

    let scope = 'Public Routable (Global)';
    if (o1 === 10 || (o1 === 172 && o2 >= 16 && o2 <= 31) || (o1 === 192 && o2 === 168)) {
      scope = 'Private LAN (RFC 1918)';
    } else if (o1 === 127) {
      scope = 'Loopback (RFC 1122)';
    } else if (o1 === 169 && o2 === 254) {
      scope = 'Link-Local / APIPA (RFC 3927)';
    } else if (o1 === 100 && o2 >= 64 && o2 <= 127) {
      scope = 'Shared CGNAT (RFC 6598)';
    } else if (
      (o1 === 192 && o2 === 0 && o3 === 2) ||
      (o1 === 198 && o2 === 51 && o3 === 100) ||
      (o1 === 203 && o2 === 0 && o3 === 113)
    ) {
      scope = 'Documentation (RFC 5737)';
    } else if (o1 >= 224 && o1 <= 239) {
      scope = 'Multicast (RFC 5771)';
    } else if (o1 === 0) {
      scope = 'This Network (RFC 1122)';
    } else if (o1 >= 240) {
      scope = 'Reserved (IETF)';
    }

    return { ipClass, scope };
  }

  function computeCidrModel(ipInt, prefix) {
    const maskInt = prefixToMask(prefix);
    const wildcardInt = (~maskInt) >>> 0;
    const networkInt = (ipInt & maskInt) >>> 0;
    const broadcastInt = (networkInt | wildcardInt) >>> 0;
    const totalAddresses = Math.pow(2, 32 - prefix);

    let firstUsableInt = networkInt;
    let lastUsableInt = broadcastInt;
    let usableHosts = 0;
    let usableNote = 'Standard RFC 4632 Subnet';

    if (prefix === 32) {
      firstUsableInt = networkInt;
      lastUsableInt = networkInt;
      usableHosts = 1;
      usableNote = 'Single Host Route (/32)';
    } else if (prefix === 31) {
      firstUsableInt = networkInt;
      lastUsableInt = broadcastInt;
      usableHosts = 2;
      usableNote = 'Point-to-Point Link (RFC 3021)';
    } else {
      firstUsableInt = (networkInt + 1) >>> 0;
      lastUsableInt = (broadcastInt - 1) >>> 0;
      usableHosts = Math.max(0, totalAddresses - 2);
    }

    const { ipClass, scope } = classifyIp(ipInt);
    return {
      ipInt,
      prefix,
      ip: intToIpv4(ipInt),
      cidr: `${intToIpv4(networkInt)}/${prefix}`,
      maskInt,
      mask: intToIpv4(maskInt),
      wildcardInt,
      wildcard: intToIpv4(wildcardInt),
      networkInt,
      network: intToIpv4(networkInt),
      broadcastInt,
      broadcast: intToIpv4(broadcastInt),
      firstUsable: intToIpv4(firstUsableInt),
      lastUsable: intToIpv4(lastUsableInt),
      totalAddresses,
      usableHosts,
      usableNote,
      ipClass,
      scope,
    };
  }

  function formatAlignedBinary(intVal, prefix) {
    const bits = (intVal >>> 0).toString(2).padStart(32, '0');
    let html = '';
    for (let i = 0; i < 32; i++) {
      if (i > 0 && i % 8 === 0) html += '<span style="opacity:.35">.</span>';
      const cls = i < prefix ? 'net-seg' : 'host-seg';
      html += `<span class="${cls}">${bits[i]}</span>`;
    }
    return html;
  }

  function renderCidrWorkbench(syncInputText = false) {
    const model = computeCidrModel(cidrState.ipInt, cidrState.prefix);
    const inputEl = $('#cidr-input');
    const sliderEl = $('#prefix-slider');
    const readoutEl = $('#prefix-readout');
    const statusEl = $('#cidr-status');

    if (syncInputText && inputEl) {
      inputEl.value = `${model.ip}/${model.prefix}`;
    }
    if (sliderEl) sliderEl.value = String(model.prefix);
    if (readoutEl) {
      readoutEl.textContent = `/${model.prefix} · ${model.prefix} net / ${32 - model.prefix} host bits`;
    }
    if (statusEl) {
      statusEl.textContent = `VALID · ${model.cidr}`;
      statusEl.className = 'validation-badge is-valid';
    }

    // Highlight active preset chip
    $$('#cidr-presets .chip').forEach((chip) => {
      chip.classList.toggle('is-active', chip.dataset.cidr === `${model.ip}/${model.prefix}`);
    });

    // 1. Metric Cards
    const metrics = [
      { label: 'Network Address', val: model.network, sub: `Canonical: ${model.cidr}`, accent: 'accent-emerald' },
      { label: 'Broadcast Address', val: model.broadcast, sub: model.prefix >= 31 ? 'No directed broadcast' : 'All host bits = 1', accent: '' },
      { label: 'Subnet Mask', val: model.mask, sub: `Prefix /${model.prefix}`, accent: 'accent-cyan' },
      { label: 'Wildcard Mask', val: model.wildcard, sub: 'Cisco ACL / OSPF inverse mask', accent: '' },
      { label: 'First Usable Host', val: model.firstUsable, sub: model.prefix === 32 ? 'Host itself' : 'Lowest assignable IP', accent: 'accent-emerald' },
      { label: 'Last Usable Host', val: model.lastUsable, sub: model.prefix === 32 ? 'Host itself' : 'Highest assignable IP', accent: 'accent-emerald' },
      {
        label: 'Total Usable Hosts',
        val: model.usableHosts.toLocaleString('en-US'),
        sub: `${model.totalAddresses.toLocaleString('en-US')} total · ${model.usableNote}`,
        accent: 'accent-cyan',
      },
      { label: 'Class & Scope', val: model.ipClass, sub: model.scope, accent: 'accent-amber' },
    ];

    const metricsGrid = $('#cidr-metrics');
    metricsGrid.innerHTML = metrics
      .map(
        (m) => `
      <button type="button" class="metric-card" data-copy="${escapeHtml(m.val)}" data-label="${escapeHtml(m.label)}">
        <div class="metric-label">
          <span>${escapeHtml(m.label)}</span>
          <span class="copy-hint">COPY</span>
        </div>
        <div class="metric-value ${m.accent}">${escapeHtml(m.val)}</div>
        <div class="metric-sub">${escapeHtml(m.sub)}</div>
      </button>`
      )
      .join('');

    $$('.metric-card', metricsGrid).forEach((card) => {
      card.addEventListener('click', () => copyText(card.dataset.copy, card.dataset.label));
    });

    // 2. Interactive 32-Bit Binary Octets
    const octetsWrap = $('#binary-octets');
    const weights = [128, 64, 32, 16, 8, 4, 2, 1];
    let octetsHtml = '';
    for (let oct = 0; oct < 4; oct++) {
      const octVal = (model.ipInt >>> (24 - oct * 8)) & 255;
      let bitsHtml = '';
      for (let b = 0; b < 8; b++) {
        const bitIndex = oct * 8 + b; // 0..31 MSB..LSB
        const bitVal = (model.ipInt >>> (31 - bitIndex)) & 1;
        const isNet = bitIndex < model.prefix;
        const isBoundary = bitIndex === model.prefix - 1 && model.prefix > 0 && model.prefix < 32 && b < 7;
        bitsHtml += `
          <button
            type="button"
            class="bit-cell ${isNet ? 'is-net' : 'is-host'} ${bitVal ? 'is-one' : ''} ${isBoundary ? 'is-boundary' : ''}"
            data-bit="${bitIndex}"
            title="Bit ${bitIndex + 1} (${isNet ? 'Network' : 'Host'}) · Weight ${weights[b]} — Click to flip"
          >
            <span>${bitVal}</span>
            <span class="bit-weight">${weights[b]}</span>
          </button>`;
      }
      octetsHtml += `
        <div class="octet-box">
          <div class="octet-head">
            <span class="octet-title">OCTET ${oct + 1} (BITS ${oct * 8 + 1}–${oct * 8 + 8})</span>
            <span class="octet-dec">${octVal}</span>
          </div>
          <div class="bit-row">${bitsHtml}</div>
        </div>`;
    }
    octetsWrap.innerHTML = octetsHtml;

    $$('.bit-cell', octetsWrap).forEach((btn) => {
      btn.addEventListener('click', () => {
        const bitIdx = Number(btn.dataset.bit);
        const toggleMask = (1 << (31 - bitIdx)) >>> 0;
        cidrState.ipInt = (cidrState.ipInt ^ toggleMask) >>> 0;
        renderCidrWorkbench(true);
      });
    });

    // Aligned bitwise rows
    $('#binary-alignment').innerHTML = `
      <div class="align-row">
        <span class="align-label">Host IP</span>
        <span class="align-bits">${formatAlignedBinary(model.ipInt, model.prefix)}</span>
        <span class="align-dec">${model.ip}</span>
      </div>
      <div class="align-row">
        <span class="align-label">AND Netmask</span>
        <span class="align-bits">${formatAlignedBinary(model.maskInt, model.prefix)}</span>
        <span class="align-dec">${model.mask}</span>
      </div>
      <div class="align-row">
        <span class="align-label">= Network ID</span>
        <span class="align-bits">${formatAlignedBinary(model.networkInt, model.prefix)}</span>
        <span class="align-dec">${model.network}</span>
      </div>
    `;

    // 3. Subnet Subdivision Planner
    const splitControls = $('#split-controls');
    const tbody = $('#subnet-tbody');
    const maxOffset = Math.min(4, 32 - model.prefix);

    if (maxOffset <= 0) {
      splitControls.innerHTML = '<span class="muted-mono">Cannot subdivide /32 host route further</span>';
      tbody.innerHTML = `<tr><td colspan="6" style="text-align:center;color:var(--text-muted)">A /32 block represents a single IPv4 endpoint. Lower the prefix slider to subdivide.</td></tr>`;
    } else {
      if (cidrState.splitOffset > maxOffset) cidrState.splitOffset = maxOffset;
      let pillsHtml = '';
      for (let off = 1; off <= maxOffset; off++) {
        const newPref = model.prefix + off;
        const count = 1 << off;
        pillsHtml += `<button type="button" class="pill ${cidrState.splitOffset === off ? 'is-active' : ''}" data-off="${off}">/${newPref} (${count}×)</button>`;
      }
      splitControls.innerHTML = pillsHtml;
      $$('.pill', splitControls).forEach((p) => {
        p.addEventListener('click', () => {
          cidrState.splitOffset = Number(p.dataset.off);
          renderCidrWorkbench(false);
        });
      });

      const subPrefix = model.prefix + cidrState.splitOffset;
      const subCount = 1 << cidrState.splitOffset;
      const stepSize = Math.pow(2, 32 - subPrefix);
      let rowsHtml = '';

      for (let i = 0; i < subCount; i++) {
        const subNet = (model.networkInt + i * stepSize) >>> 0;
        const subModel = computeCidrModel(subNet, subPrefix);
        rowsHtml += `
          <tr data-load-cidr="${subModel.cidr}">
            <td>#${String(i + 1).padStart(2, '0')}</td>
            <td class="cidr-cell">${subModel.cidr}</td>
            <td>${subModel.network}</td>
            <td>${subModel.firstUsable} – ${subModel.lastUsable}</td>
            <td>${subModel.broadcast}</td>
            <td>${subModel.usableHosts.toLocaleString('en-US')}</td>
          </tr>`;
      }
      tbody.innerHTML = rowsHtml;

      $$('tr[data-load-cidr]', tbody).forEach((tr) => {
        tr.addEventListener('click', () => {
          const parsed = parseCidrInput(tr.dataset.loadCidr);
          if (parsed) {
            cidrState.ipInt = parsed.ipInt;
            cidrState.prefix = parsed.prefix;
            renderCidrWorkbench(true);
            showToast(`Loaded subnet ${tr.dataset.loadCidr}`);
          }
        });
      });
    }
  }

  // CIDR Listeners
  $('#cidr-input').addEventListener('input', (e) => {
    const parsed = parseCidrInput(e.target.value);
    const statusEl = $('#cidr-status');
    if (!parsed) {
      statusEl.textContent = 'INVALID IPv4 CIDR';
      statusEl.className = 'validation-badge is-invalid';
      return;
    }
    cidrState.ipInt = parsed.ipInt;
    cidrState.prefix = parsed.prefix;
    renderCidrWorkbench(false);
  });

  $('#prefix-slider').addEventListener('input', (e) => {
    cidrState.prefix = Number(e.target.value);
    renderCidrWorkbench(true);
  });

  $$('#cidr-presets .chip').forEach((chip) => {
    chip.addEventListener('click', () => {
      const parsed = parseCidrInput(chip.dataset.cidr);
      if (parsed) {
        cidrState.ipInt = parsed.ipInt;
        cidrState.prefix = parsed.prefix;
        renderCidrWorkbench(true);
      }
    });
  });

  $('#btn-copy-cidr-json').addEventListener('click', () => {
    const m = computeCidrModel(cidrState.ipInt, cidrState.prefix);
    const payload = {
      input: `${m.ip}/${m.prefix}`,
      cidr: m.cidr,
      network_address: m.network,
      broadcast_address: m.broadcast,
      netmask: m.mask,
      wildcard_mask: m.wildcard,
      first_usable: m.firstUsable,
      last_usable: m.lastUsable,
      usable_hosts: m.usableHosts,
      total_addresses: m.totalAddresses,
      ip_class: m.ipClass,
      scope: m.scope,
    };
    copyText(JSON.stringify(payload, null, 2), 'CIDR JSON');
  });

  $('#btn-copy-cli').addEventListener('click', () => {
    const m = computeCidrModel(cidrState.ipInt, cidrState.prefix);
    copyText(`python3 packet_lens.py cidr ${m.ip}/${m.prefix}`, 'Python CLI command');
  });

  // ==========================================================================
  // MODULE 2: INTERACTIVE TCP & TLS 1.3 HANDSHAKE PACKET DISSECTOR
  // ==========================================================================

  // Helper to construct authentic raw frames (Ethernet II + IPv4 + TCP + optional TLS)
  function hexStrToBytes(hex) {
    const clean = hex.replace(/[^0-9a-fA-F]/g, '');
    const out = [];
    for (let i = 0; i < clean.length; i += 2) {
      out.push(parseInt(clean.slice(i, i + 2), 16));
    }
    return out;
  }

  function buildBaseHeaders({ dir, ipId, ipLen, ttl, tcpSeq, tcpAck, tcpFlagsByte, windowSize, tcpChecksum, payloadHex = '' }) {
    const dstMac = dir === 'c2s' ? '5254009f11a4' : '001a2b3c4d5e';
    const srcMac = dir === 'c2s' ? '001a2b3c4d5e' : '5254009f11a4';
    const srcIp = dir === 'c2s' ? '0a18080e' : '5db8d822'; // 10.24.8.14 <-> 93.184.216.34
    const dstIp = dir === 'c2s' ? '5db8d822' : '0a18080e';
    const srcPort = dir === 'c2s' ? 'd3b0' : '01bb'; // 54192 <-> 443
    const dstPort = dir === 'c2s' ? '01bb' : 'd3b0';

    const eth = `${dstMac}${srcMac}0800`;
    const ipv4 = `4500${ipLen.toString(16).padStart(4, '0')}${ipId}4000${ttl.toString(16).padStart(2, '0')}06b1e6${srcIp}${dstIp}`;
    const tcp = `${srcPort}${dstPort}${tcpSeq}${tcpAck}50${tcpFlagsByte.toString(16).padStart(2, '0')}${windowSize.toString(16).padStart(4, '0')}${tcpChecksum}0000`;

    return hexStrToBytes(eth + ipv4 + tcp + payloadHex);
  }

  function commonLayers(opts) {
    const isC2S = opts.dir === 'c2s';
    const srcIpStr = isC2S ? '10.24.8.14' : '93.184.216.34';
    const dstIpStr = isC2S ? '93.184.216.34' : '10.24.8.14';
    const srcPortNum = isC2S ? 54192 : 443;
    const dstPortNum = isC2S ? 443 : 54192;

    return [
      {
        id: 'l2',
        title: 'L2 · Ethernet II Frame Header',
        range: [0, 13],
        fields: [
          {
            name: 'Destination MAC',
            start: 0,
            end: 5,
            value: isC2S ? '52:54:00:9f:11:a4' : '00:1a:2b:3c:4d:5e',
            rfc: 'IEEE 802.3',
            desc: 'Next-hop L2 hardware address on the local broadcast domain (gateway or host NIC).',
          },
          {
            name: 'Source MAC',
            start: 6,
            end: 11,
            value: isC2S ? '00:1a:2b:3c:4d:5e' : '52:54:00:9f:11:a4',
            rfc: 'IEEE 802.3',
            desc: 'Originating network interface MAC address transmitting this frame onto the wire.',
          },
          {
            name: 'EtherType',
            start: 12,
            end: 13,
            value: '0x0800 (IPv4)',
            rfc: 'IEEE 802.3',
            desc: 'Identifies the encapsulated Layer 3 protocol. 0x0800 denotes IPv4 (0x86DD for IPv6).',
          },
        ],
      },
      {
        id: 'l3',
        title: 'L3 · IPv4 Datagram Header (20B)',
        range: [14, 33],
        fields: [
          {
            name: 'Version / IHL',
            start: 14,
            end: 14,
            value: 'v4 · 20 bytes (IHL=5)',
            rfc: 'RFC 791',
            desc: 'Upper 4 bits = IP version (4). Lower 4 bits = Internet Header Length in 32-bit words (5 × 4 = 20 bytes, no IP options).',
          },
          {
            name: 'DSCP / ECN',
            start: 15,
            end: 15,
            value: '0x00 (Best Effort)',
            rfc: 'RFC 2474 / 3168',
            desc: 'Differentiated Services Code Point (QoS class) and Explicit Congestion Notification bits.',
          },
          {
            name: 'Total Length',
            start: 16,
            end: 17,
            value: `${opts.ipLen} bytes`,
            rfc: 'RFC 791',
            desc: 'Entire IPv4 packet size in bytes, including the 20-byte IP header, TCP header, and application payload.',
          },
          {
            name: 'Identification & DF Flag',
            start: 18,
            end: 21,
            value: `0x${opts.ipId} · DF=1 (No Frag)`,
            rfc: 'RFC 791',
            desc: 'Packet fragment ID plus Don\'t Fragment (DF=1) flag used for Path MTU Discovery (PMTUD).',
          },
          {
            name: 'TTL & Protocol',
            start: 22,
            end: 23,
            value: `TTL=${opts.ttl} · Proto=6 (TCP)`,
            rfc: 'RFC 791',
            desc: 'Time-To-Live hop counter decremented by each L3 router; Protocol 6 routes payload to the TCP stack.',
          },
          {
            name: 'Header Checksum',
            start: 24,
            end: 25,
            value: '0xb1e6 (Verified)',
            rfc: 'RFC 791',
            desc: '16-bit one\'s-complement checksum protecting IPv4 header integrity across router hops.',
          },
          {
            name: 'Source IPv4',
            start: 26,
            end: 29,
            value: srcIpStr,
            rfc: 'RFC 791',
            desc: '32-bit originating IPv4 address encoded in network byte order (big-endian).',
          },
          {
            name: 'Destination IPv4',
            start: 30,
            end: 33,
            value: dstIpStr,
            rfc: 'RFC 791',
            desc: '32-bit target IPv4 address used by routers for longest-prefix-match forwarding.',
          },
        ],
      },
      {
        id: 'l4',
        title: 'L4 · TCP Segment Header (20B)',
        range: [34, 53],
        fields: [
          {
            name: 'Source → Dest Port',
            start: 34,
            end: 37,
            value: `${srcPortNum} → ${dstPortNum}`,
            rfc: 'RFC 9293',
            desc: 'Multiplexes the 4-tuple socket connection between client ephemeral port 54192 and server HTTPS port 443.',
          },
          {
            name: 'Sequence Number',
            start: 38,
            end: 41,
            value: opts.seqLabel,
            rfc: 'RFC 9293',
            desc: 'Tracks the byte stream offset of the first data byte in this segment (or Initial Sequence Number during SYN).',
          },
          {
            name: 'Acknowledgment Number',
            start: 42,
            end: 45,
            value: opts.ackLabel,
            rfc: 'RFC 9293',
            desc: 'Next expected sequence number from the remote peer, cumulatively confirming all prior bytes.',
          },
          {
            name: 'Data Offset & Flags',
            start: 46,
            end: 47,
            value: `20B · [${opts.flagsLabel}]`,
            rfc: 'RFC 9293',
            desc: '4-bit header length (5 × 4 = 20B) followed by TCP control flags governing connection state transitions.',
          },
          {
            name: 'Receive Window',
            start: 48,
            end: 49,
            value: `${opts.windowSize.toLocaleString()} bytes`,
            rfc: 'RFC 9293',
            desc: 'Flow-control buffer space currently advertised by the receiver before window scaling.',
          },
          {
            name: 'Checksum & Urgent Ptr',
            start: 50,
            end: 53,
            value: `0x${opts.tcpChecksum} · Urg=0`,
            rfc: 'RFC 9293',
            desc: 'End-to-end checksum covering IPv4 pseudo-header, TCP header, and TCP payload.',
          },
        ],
      },
    ];
  }

  const FRAMES = [
    (() => {
      const cfg = {
        dir: 'c2s', ipId: '4a11', ipLen: 40, ttl: 64,
        tcpSeq: '1a2b3c4d', tcpAck: '00000000', tcpFlagsByte: 0x02,
        windowSize: 64240, tcpChecksum: '8e21',
        seqLabel: '0x1a2b3c4d (ISN)', ackLabel: '0 (Not set)', flagsLabel: 'SYN',
      };
      return {
        id: 1,
        short: 'TCP SYN',
        title: 'Frame 01 · TCP SYN (Handshake 1/3)',
        dir: 'c2s',
        rtt: '+0.0 ms',
        tcpFlagsByte: cfg.tcpFlagsByte,
        summary: 'Client initiates a reliable TCP stream to port 443 by sending SYN=1 and a randomized 32-bit Initial Sequence Number (ISN).',
        bytes: buildBaseHeaders(cfg),
        layers: commonLayers(cfg),
      };
    })(),
    (() => {
      const cfg = {
        dir: 's2c', ipId: '0000', ipLen: 40, ttl: 56,
        tcpSeq: '7f8e9d01', tcpAck: '1a2b3c4e', tcpFlagsByte: 0x12,
        windowSize: 65160, tcpChecksum: '4c10',
        seqLabel: '0x7f8e9d01 (Server ISN)', ackLabel: '0x1a2b3c4e (ISN+1)', flagsLabel: 'SYN, ACK',
      };
      return {
        id: 2,
        short: 'TCP SYN-ACK',
        title: 'Frame 02 · TCP SYN-ACK (Handshake 2/3)',
        dir: 's2c',
        rtt: '+11.4 ms',
        tcpFlagsByte: cfg.tcpFlagsByte,
        summary: 'Edge server accepts the connection, acknowledges Client ISN + 1, and advertises its own ISN with SYN=1, ACK=1.',
        bytes: buildBaseHeaders(cfg),
        layers: commonLayers(cfg),
      };
    })(),
    (() => {
      const cfg = {
        dir: 'c2s', ipId: '4a12', ipLen: 40, ttl: 64,
        tcpSeq: '1a2b3c4e', tcpAck: '7f8e9d02', tcpFlagsByte: 0x10,
        windowSize: 64240, tcpChecksum: '91ab',
        seqLabel: '0x1a2b3c4e (Rel=1)', ackLabel: '0x7f8e9d02 (Srv+1)', flagsLabel: 'ACK',
      };
      return {
        id: 3,
        short: 'TCP ACK',
        title: 'Frame 03 · TCP ACK (ESTABLISHED 3/3)',
        dir: 'c2s',
        rtt: '+11.6 ms',
        tcpFlagsByte: cfg.tcpFlagsByte,
        summary: 'Client confirms Server ISN + 1. Full-duplex TCP transport is now ESTABLISHED and ready for TLS 1.3 negotiation.',
        bytes: buildBaseHeaders(cfg),
        layers: commonLayers(cfg),
      };
    })(),
    (() => {
      // Compact realistic TLS 1.3 ClientHello (44B payload)
      const tlsPayload =
        '1603010027' + // TLS Record: Handshake (0x16), Legacy Ver TLS 1.0 (0x0301), Len 39
        '01000023' + // Handshake: ClientHello (0x01), Len 35
        '0303' + // legacy_version TLS 1.2 (0x0303)
        '9c4e71a20b55e310' + // Client Random (8B condensed preview)
        '0006130213011303' + // Cipher Suites: TLS_AES_256_GCM_SHA384 (1302), AES_128_GCM (1301), CHACHA20 (1303)
        '002b0003020304' + // Extension 0x002b: supported_versions -> TLS 1.3 (0x0304)
        '00330006001d0002a1b2'; // Extension 0x0033: key_share -> x25519 (0x001d)
      const payloadLen = tlsPayload.length / 2;
      const cfg = {
        dir: 'c2s', ipId: '4a13', ipLen: 40 + payloadLen, ttl: 64,
        tcpSeq: '1a2b3c4e', tcpAck: '7f8e9d02', tcpFlagsByte: 0x18,
        windowSize: 64240, tcpChecksum: 'f309',
        seqLabel: '0x1a2b3c4e (Rel=1)', ackLabel: '0x7f8e9d02', flagsLabel: 'PSH, ACK',
        payloadHex: tlsPayload,
      };
      const layers = commonLayers(cfg);
      layers.push({
        id: 'l7',
        title: `L7 · TLS 1.3 ClientHello (${payloadLen}B)`,
        range: [54, 54 + payloadLen - 1],
        fields: [
          {
            name: 'TLS Record Header',
            start: 54,
            end: 58,
            value: 'Handshake (0x16) · 0x0301',
            rfc: 'RFC 8446 §5.1',
            desc: 'Outer TLS record framing. Legacy record version stays 0x0301 for middlebox compatibility while actual version is negotiated in extensions.',
          },
          {
            name: 'Handshake Type & Len',
            start: 59,
            end: 62,
            value: 'ClientHello (0x01) · 33B',
            rfc: 'RFC 8446 §4.1.2',
            desc: 'Initiates TLS 1.3 1-RTT key agreement, advertising cipher suites and an optimistic x25519 ECDHE public key share.',
          },
          {
            name: 'Legacy Ver & Client Random',
            start: 63,
            end: 72,
            value: '0x0303 · Nonce 9c4e71a2…',
            rfc: 'RFC 8446 §4.1.2',
            desc: 'Cryptographic entropy mixed into the HKDF key schedule to prevent replay attacks.',
          },
          {
            name: 'TLS 1.3 Cipher Suites',
            start: 73,
            end: 80,
            value: 'AES_256_GCM · AES_128 · CHACHA20',
            rfc: 'RFC 8446 §B.4',
            desc: '0x1302 (TLS_AES_256_GCM_SHA384), 0x1301 (TLS_AES_128_GCM_SHA256), and 0x1303 (TLS_CHACHA20_POLY1305_SHA256). All mandate AEAD + PFS.',
          },
          {
            name: 'Ext: supported_versions',
            start: 81,
            end: 87,
            value: '0x002b → TLS 1.3 (0x0304)',
            rfc: 'RFC 8446 §4.2.1',
            desc: 'Authoritative TLS 1.3 version negotiation extension replacing legacy protocol version fields.',
          },
          {
            name: 'Ext: key_share (x25519)',
            start: 88,
            end: 97,
            value: '0x0033 → Group 0x001d (x25519)',
            rfc: 'RFC 8446 §4.2.8',
            desc: 'Sends the client\'s ephemeral Curve25519 public key in flight 1 so TLS 1.3 completes in a single round-trip (1-RTT).',
          },
        ],
      });
      return {
        id: 4,
        short: 'TLS ClientHello',
        title: 'Frame 04 · TLS 1.3 ClientHello (x25519 Key Share)',
        dir: 'c2s',
        rtt: '+12.1 ms',
        tcpFlagsByte: cfg.tcpFlagsByte,
        summary: 'Client pushes TLS 1.3 ClientHello with AEAD cipher suites, supported_versions=0x0304, and an optimistic x25519 ECDHE key share.',
        bytes: buildBaseHeaders(cfg),
        layers,
      };
    })(),
    (() => {
      const tlsPayload =
        '160303001e' + // TLS Record: Handshake (0x16), Ver 0x0303, Len 30
        '0200001a' + // Handshake: ServerHello (0x02), Len 26
        '0303' + // legacy_version 0x0303
        'd1884f2c7710a9e4' + // Server Random
        '1302' + // Selected Cipher: TLS_AES_256_GCM_SHA384
        '002b00020304' + // Ext: supported_versions -> TLS 1.3 (0x0304)
        '00330004001d77c8' + // Ext: server key_share -> x25519
        '17030300069e8a7b6c5d4e'; // Encrypted Handshake Flight (Cert + Verify + Finished)
      const payloadLen = tlsPayload.length / 2;
      const cfg = {
        dir: 's2c', ipId: '0001', ipLen: 40 + payloadLen, ttl: 56,
        tcpSeq: '7f8e9d02', tcpAck: '1a2b3c7a', tcpFlagsByte: 0x18,
        windowSize: 65160, tcpChecksum: 'a71c',
        seqLabel: '0x7f8e9d02', ackLabel: '0x1a2b3c7a', flagsLabel: 'PSH, ACK',
        payloadHex: tlsPayload,
      };
      const layers = commonLayers(cfg);
      layers.push({
        id: 'l7',
        title: `L7 · TLS 1.3 ServerHello + Encrypted Flight (${payloadLen}B)`,
        range: [54, 54 + payloadLen - 1],
        fields: [
          {
            name: 'TLS Record & ServerHello',
            start: 54,
            end: 62,
            value: 'ServerHello (0x02) · 30B',
            rfc: 'RFC 8446 §4.1.3',
            desc: 'Server selects TLS 1.3 parameters and immediately derives handshake traffic keys from the shared x25519 secret.',
          },
          {
            name: 'Server Random & Cipher',
            start: 63,
            end: 74,
            value: 'TLS_AES_256_GCM_SHA384 (0x1302)',
            rfc: 'RFC 8446 §4.1.3',
            desc: 'Commits to AES-256-GCM AEAD encryption with SHA-384 HKDF transcript hashing.',
          },
          {
            name: 'Ext: Version & x25519 Share',
            start: 75,
            end: 88,
            value: 'TLS 1.3 · Server x25519 Key',
            rfc: 'RFC 8446 §4.2.8',
            desc: 'Provides the server\'s ephemeral Curve25519 public key so both endpoints compute the identical ECDHE shared secret.',
          },
          {
            name: 'Encrypted Cert & Finished',
            start: 89,
            end: 99,
            value: '0x17 AEAD Ciphertext (Cert+Verify)',
            rfc: 'RFC 8446 §4.4',
            desc: 'Unlike TLS 1.2, TLS 1.3 encrypts Server Extensions, X.509 Certificate chain, CertificateVerify, and Finished inside Application Data records (0x17).',
          },
        ],
      });
      return {
        id: 5,
        short: 'TLS ServerHello',
        title: 'Frame 05 · TLS 1.3 ServerHello & Encrypted Cert Flight',
        dir: 's2c',
        rtt: '+23.5 ms',
        tcpFlagsByte: cfg.tcpFlagsByte,
        summary: 'Server replies with ServerHello + x25519 key share, then immediately switches to encrypted handshake keys for Certificate & Finished.',
        bytes: buildBaseHeaders(cfg),
        layers,
      };
    })(),
    (() => {
      const tlsPayload =
        '170303001e' + // TLS 1.3 Application Data Record (0x17), Len 30
        '48545450325f414541445f474554' + // Encrypted payload bytes
        '8a1f3c9d04e27b51c6094d2ea17f83bc'; // 16-byte GCM Authentication Tag
      const payloadLen = tlsPayload.length / 2;
      const cfg = {
        dir: 'c2s', ipId: '4a14', ipLen: 40 + payloadLen, ttl: 64,
        tcpSeq: '1a2b3c7a', tcpAck: '7f8e9d30', tcpFlagsByte: 0x18,
        windowSize: 64240, tcpChecksum: '6d40',
        seqLabel: '0x1a2b3c7a', ackLabel: '0x7f8e9d30', flagsLabel: 'PSH, ACK',
        payloadHex: tlsPayload,
      };
      const layers = commonLayers(cfg);
      layers.push({
        id: 'l7',
        title: `L7 · TLS 1.3 AEAD Application Data (${payloadLen}B)`,
        range: [54, 54 + payloadLen - 1],
        fields: [
          {
            name: 'AEAD Record Header',
            start: 54,
            end: 58,
            value: 'AppData (0x17) · Ver 0x0303 · 30B',
            rfc: 'RFC 8446 §5.2',
            desc: 'Outer TLSCiphertext header acts as Additional Authenticated Data (AAD) bound to the GCM tag to prevent tampering.',
          },
          {
            name: 'Encrypted HTTP/2 Stream',
            start: 59,
            end: 72,
            value: 'Ciphertext (GET /v1/health)',
            rfc: 'RFC 9113 / 8446',
            desc: 'AES-256-GCM encrypted inner plaintext carrying the multiplexed HTTP/2 HEADERS frame plus inner ContentType byte.',
          },
          {
            name: 'GCM Auth Tag (128-bit)',
            start: 73,
            end: 88,
            value: '16 bytes · Integrity MAC',
            rfc: 'RFC 8446 §5.2',
            desc: '128-bit Galois/Counter Mode authentication tag verifying both confidentiality and zero-bit tampering across ciphertext and AAD.',
          },
        ],
      });
      return {
        id: 6,
        short: 'TLS AppData',
        title: 'Frame 06 · TLS 1.3 Encrypted HTTP/2 Request',
        dir: 'c2s',
        rtt: '+24.0 ms',
        tcpFlagsByte: cfg.tcpFlagsByte,
        summary: 'Handshake verified. Client transmits AEAD-protected HTTP/2 application data sealed with a 128-bit AES-256-GCM authentication tag.',
        bytes: buildBaseHeaders(cfg),
        layers,
      };
    })(),
  ];

  const dissectorState = {
    frameIdx: 0,
    selectedField: null,
    autoTimer: null,
  };

  function getLayerIdForByte(frame, byteIndex) {
    for (let i = 0; i < frame.layers.length; i++) {
      const [s, e] = frame.layers[i].range;
      if (byteIndex >= s && byteIndex <= e) return frame.layers[i].id;
    }
    return 'l7';
  }

  function findFieldForByte(frame, byteIndex) {
    for (const layer of frame.layers) {
      for (const field of layer.fields) {
        if (byteIndex >= field.start && byteIndex <= field.end) {
          return { layer, field };
        }
      }
    }
    return null;
  }

  function renderSequenceStrip() {
    const strip = $('#sequence-strip');
    strip.innerHTML = FRAMES.map((f, idx) => {
      const arrow = f.dir === 'c2s' ? 'C → S' : 'S → C';
      return `
        <button type="button" class="frame-step ${idx === dissectorState.frameIdx ? 'is-active' : ''}" data-fidx="${idx}" role="option" aria-selected="${idx === dissectorState.frameIdx}">
          <div class="step-top">
            <span>#${String(f.id).padStart(2, '0')} · ${f.rtt}</span>
            <span class="step-dir ${f.dir === 's2c' ? 'is-s2c' : ''}">${arrow}</span>
          </div>
          <div class="step-name">${escapeHtml(f.short)}</div>
          <div class="step-sub">${f.bytes.length} bytes on wire</div>
        </button>`;
    }).join('');

    $$('.frame-step', strip).forEach((btn) => {
      btn.addEventListener('click', () => {
        stopAutoPlay();
        selectFrame(Number(btn.dataset.fidx));
      });
    });
  }

  function renderActiveFrame() {
    const frame = FRAMES[dissectorState.frameIdx];
    $('#active-frame-title').textContent = frame.title;
    $('#active-frame-meta').textContent = `${frame.bytes.length} bytes · ${frame.rtt}`;
    $('#active-frame-summary').textContent = frame.summary;

    // Default selected field: TCP flags or first L7 field
    if (!dissectorState.selectedField) {
      const l7 = frame.layers.find((l) => l.id === 'l7');
      if (l7) {
        dissectorState.selectedField = { layer: l7, field: l7.fields[0] };
      } else {
        const l4 = frame.layers.find((l) => l.id === 'l4');
        dissectorState.selectedField = { layer: l4, field: l4.fields[3] };
      }
    }

    const sel = dissectorState.selectedField;

    // Render Layer Tree
    const layerList = $('#layer-list');
    layerList.innerHTML = frame.layers
      .map((layer) => {
        const fieldsHtml = layer.fields
          .map((f, fIdx) => {
            const isSel = sel && sel.layer.id === layer.id && sel.field.name === f.name;
            const offsetTag = f.start === f.end
              ? `0x${f.start.toString(16).padStart(2, '0')}`
              : `0x${f.start.toString(16).padStart(2, '0')}–${f.end.toString(16).padStart(2, '0')}`;
            return `
              <button type="button" class="field-row ${isSel ? 'is-selected' : ''}" data-layer="${layer.id}" data-fidx="${fIdx}">
                <span class="field-offset">${offsetTag}</span>
                <span class="field-name">${escapeHtml(f.name)}</span>
                <span class="field-val">${escapeHtml(f.value)}</span>
              </button>`;
          })
          .join('');
        return `
          <div class="layer-group layer-${layer.id}">
            <div class="layer-banner">
              <span>${escapeHtml(layer.title)}</span>
              <span>${layer.range[1] - layer.range[0] + 1}B</span>
            </div>
            <div class="layer-fields">${fieldsHtml}</div>
          </div>`;
      })
      .join('');

    $$('.field-row', layerList).forEach((row) => {
      row.addEventListener('click', () => {
        const layer = frame.layers.find((l) => l.id === row.dataset.layer);
        const field = layer.fields[Number(row.dataset.fidx)];
        dissectorState.selectedField = { layer, field };
        renderActiveFrame();
      });
    });

    // Render Hex + ASCII Dump (16 bytes per row)
    const hexDump = $('#hex-dump');
    const hlStart = sel ? sel.field.start : -1;
    const hlEnd = sel ? sel.field.end : -1;
    let hexHtml = '';

    for (let row = 0; row < frame.bytes.length; row += 16) {
      const addr = row.toString(16).padStart(4, '0');
      let bytesHtml = '';
      let asciiHtml = '';
      for (let col = 0; col < 16; col++) {
        const idx = row + col;
        if (idx < frame.bytes.length) {
          const val = frame.bytes[idx];
          const hex = val.toString(16).padStart(2, '0');
          const layerId = getLayerIdForByte(frame, idx);
          const highlighted = idx >= hlStart && idx <= hlEnd;
          const gap = col === 7 ? 'gap-right' : '';
          bytesHtml += `<span class="hex-byte layer-${layerId} ${gap} ${highlighted ? 'is-highlighted' : ''}" data-bidx="${idx}">${hex}</span>`;
          const ch = val >= 32 && val <= 126 ? escapeHtml(String.fromCharCode(val)) : '.';
          asciiHtml += `<span class="${highlighted ? 'is-highlighted' : ''}">${ch}</span>`;
        }
      }
      hexHtml += `
        <div class="hex-line">
          <span class="hex-addr">${addr}</span>
          <span class="hex-bytes">${bytesHtml}</span>
          <span class="hex-ascii">${asciiHtml}</span>
        </div>`;
    }
    hexDump.innerHTML = hexHtml;

    $$('.hex-byte', hexDump).forEach((el) => {
      el.addEventListener('click', () => {
        const match = findFieldForByte(frame, Number(el.dataset.bidx));
        if (match) {
          dissectorState.selectedField = match;
          renderActiveFrame();
        }
      });
    });

    // Field Detail Inspector
    if (sel) {
      const f = sel.field;
      const slice = frame.bytes.slice(f.start, f.end + 1);
      const rawHex = slice.map((b) => b.toString(16).padStart(2, '0')).join(' ');
      const binPreview = slice.length <= 2
        ? slice.map((b) => b.toString(2).padStart(8, '0')).join(' ')
        : `${slice.length * 8} bits (${slice.length} bytes)`;
      $('#hex-selection-label').textContent = `${f.name} · bytes 0x${f.start.toString(16).padStart(2, '0')}..0x${f.end.toString(16).padStart(2, '0')}`;
      $('#field-rfc-badge').textContent = f.rfc;
      $('#field-detail').innerHTML = `
        <div class="detail-kv-grid">
          <div class="detail-kv"><span>Field &amp; Decoded Value</span><strong>${escapeHtml(f.value)}</strong></div>
          <div class="detail-kv"><span>Offset &amp; Length</span><strong>0x${f.start.toString(16).padStart(2, '0')} (${slice.length}B / ${slice.length * 8}b)</strong></div>
          <div class="detail-kv"><span>Wire Bytes / Bits</span><strong>${escapeHtml(rawHex.length > 26 ? rawHex.slice(0, 26) + '…' : rawHex)}</strong></div>
        </div>
        <p class="detail-desc"><strong>${escapeHtml(f.name)}:</strong> ${escapeHtml(f.desc)} <span class="muted-mono">[${escapeHtml(binPreview)}]</span></p>
      `;
    }

    // 8-Bit TCP Flag Matrix
    const tcpFlags = [
      { name: 'CWR', mask: 0x80 },
      { name: 'ECE', mask: 0x40 },
      { name: 'URG', mask: 0x20 },
      { name: 'ACK', mask: 0x10 },
      { name: 'PSH', mask: 0x08 },
      { name: 'RST', mask: 0x04 },
      { name: 'SYN', mask: 0x02 },
      { name: 'FIN', mask: 0x01 },
    ];
    $('#flag-matrix').innerHTML = tcpFlags
      .map((fl) => {
        const isSet = (frame.tcpFlagsByte & fl.mask) !== 0;
        return `
          <div class="flag-cell ${isSet ? 'is-set' : ''}">
            <span class="flag-name">${fl.name}</span>
            <span class="flag-bit">${isSet ? '1' : '0'}</span>
          </div>`;
      })
      .join('');
  }

  function selectFrame(index) {
    dissectorState.frameIdx = (index + FRAMES.length) % FRAMES.length;
    dissectorState.selectedField = null;
    renderSequenceStrip();
    renderActiveFrame();
  }

  function stopAutoPlay() {
    if (dissectorState.autoTimer) {
      clearInterval(dissectorState.autoTimer);
      dissectorState.autoTimer = null;
      $('#btn-frame-play').textContent = '▶ Auto-Step';
    }
  }

  $('#btn-frame-prev').addEventListener('click', () => {
    stopAutoPlay();
    selectFrame(dissectorState.frameIdx - 1);
  });

  $('#btn-frame-next').addEventListener('click', () => {
    stopAutoPlay();
    selectFrame(dissectorState.frameIdx + 1);
  });

  $('#btn-frame-play').addEventListener('click', () => {
    if (dissectorState.autoTimer) {
      stopAutoPlay();
      return;
    }
    $('#btn-frame-play').textContent = '❚❚ Pause';
    dissectorState.autoTimer = setInterval(() => {
      selectFrame(dissectorState.frameIdx + 1);
    }, 2400);
  });

  // ==========================================================================
  // MODULE 3: HTTP STATUS & COMMON PORT REFERENCE DATABASE
  // ==========================================================================
  const REFERENCE_DB = [
    // Common Ports (TCP/UDP)
    { code: '20/21', kind: 'port', badge: 'TCP', name: 'FTP Data & Control', rfc: 'RFC 959', tags: 'file transfer legacy', desc: 'Cleartext file transfer. Prefer SFTP (22) or FTPS (990) in modern infrastructure.' },
    { code: '22', kind: 'port', badge: 'TCP', name: 'SSH / SFTP / SCP', rfc: 'RFC 4253', tags: 'shell remote bastion security', desc: 'Encrypted remote administration, port forwarding, and file transfer.' },
    { code: '23', kind: 'port', badge: 'TCP', name: 'Telnet', rfc: 'RFC 854', tags: 'legacy unencrypted terminal', desc: 'Unencrypted remote CLI. Disable on production nodes; inspect only for legacy equipment.' },
    { code: '25', kind: 'port', badge: 'TCP', name: 'SMTP (Relay)', rfc: 'RFC 5321', tags: 'mail email mta', desc: 'Server-to-server mail routing. Often blocked outbound on residential/cloud VPCs.' },
    { code: '53', kind: 'port', badge: 'UDP/TCP', name: 'DNS', rfc: 'RFC 1035', tags: 'domain name resolver dig', desc: 'UDP for standard queries; TCP for zone transfers (AXFR) and responses > 512B/EDNS0.' },
    { code: '67/68', kind: 'port', badge: 'UDP', name: 'DHCP Server / Client', rfc: 'RFC 2131', tags: 'ip lease bootp lan', desc: 'Dynamic IPv4 address, gateway, and DNS lease assignment on local L2 segments.' },
    { code: '80', kind: 'port', badge: 'TCP', name: 'HTTP', rfc: 'RFC 9110', tags: 'web cleartext redirect acme', desc: 'Cleartext web traffic. Typically terminates with 301/308 redirect to HTTPS (443) or ACME HTTP-01.' },
    { code: '88', kind: 'port', badge: 'TCP/UDP', name: 'Kerberos v5', rfc: 'RFC 4120', tags: 'auth active directory sso', desc: 'Ticket-based network authentication for Enterprise / Active Directory realms.' },
    { code: '123', kind: 'port', badge: 'UDP', name: 'NTP', rfc: 'RFC 5905', tags: 'clock time sync chrony', desc: 'Network Time Protocol. Critical for TLS cert validation, TOTP, and distributed consensus.' },
    { code: '143', kind: 'port', badge: 'TCP', name: 'IMAP', rfc: 'RFC 9051', tags: 'mail inbox email', desc: 'Mail retrieval with STARTTLS upgrade; IMAPS uses dedicated port 993.' },
    { code: '161/162', kind: 'port', badge: 'UDP', name: 'SNMP / Traps', rfc: 'RFC 3416', tags: 'monitoring router switch noc', desc: 'Network device telemetry polling (161) and asynchronous alert traps (162). Use SNMPv3.' },
    { code: '179', kind: 'port', badge: 'TCP', name: 'BGP', rfc: 'RFC 4271', tags: 'routing autonomous system wan', desc: 'Border Gateway Protocol inter-AS routing peering across internet exchange fabrics.' },
    { code: '389', kind: 'port', badge: 'TCP/UDP', name: 'LDAP', rfc: 'RFC 4511', tags: 'directory auth identity', desc: 'Lightweight Directory Access Protocol; use LDAPS (636) or StartTLS.' },
    { code: '443', kind: 'port', badge: 'TCP/UDP', name: 'HTTPS / HTTP/3 (QUIC)', rfc: 'RFC 9114', tags: 'tls ssl web quic h2 h3', desc: 'Encrypted web & API transport over TLS 1.3 (TCP) and QUIC/HTTP3 (UDP).' },
    { code: '445', kind: 'port', badge: 'TCP', name: 'SMB / CIFS', rfc: 'MS-SMB2', tags: 'windows file share samba', desc: 'Direct-hosted SMB file sharing. Restrict strictly to trusted internal VLANs.' },
    { code: '465/587', kind: 'port', badge: 'TCP', name: 'SMTPS / Mail Submission', rfc: 'RFC 8314', tags: 'email submission tls', desc: 'Authenticated client email submission: 465 (implicit TLS) and 587 (STARTTLS).' },
    { code: '514', kind: 'port', badge: 'UDP/TCP', name: 'Syslog', rfc: 'RFC 5424', tags: 'logs siem telemetry audit', desc: 'Centralized log forwarding; prefer Syslog-over-TLS on port 6514.' },
    { code: '636', kind: 'port', badge: 'TCP', name: 'LDAPS', rfc: 'RFC 4513', tags: 'directory tls auth', desc: 'LDAP encapsulated directly inside TLS for encrypted directory queries.' },
    { code: '853', kind: 'port', badge: 'TCP/UDP', name: 'DNS over TLS / QUIC', rfc: 'RFC 7858', tags: 'dot doq privacy dns', desc: 'Encrypted recursive DNS transport preventing on-path eavesdropping and hijacking.' },
    { code: '1194', kind: 'port', badge: 'UDP/TCP', name: 'OpenVPN', rfc: 'Community', tags: 'vpn tunnel remote access', desc: 'TLS-based VPN tunnel. UDP avoids TCP-over-TCP meltdown.' },
    { code: '1433', kind: 'port', badge: 'TCP', name: 'Microsoft SQL Server', rfc: 'MS-TDS', tags: 'database db mssql sql', desc: 'Tabular Data Stream (TDS) database endpoint.' },
    { code: '1883/8883', kind: 'port', badge: 'TCP', name: 'MQTT / MQTTS', rfc: 'OASIS', tags: 'iot broker pubsub telemetry', desc: 'Lightweight IoT publish/subscribe messaging (8883 enforces TLS).' },
    { code: '2049', kind: 'port', badge: 'TCP/UDP', name: 'NFSv4', rfc: 'RFC 7530', tags: 'storage linux mount filesystem', desc: 'Network File System for POSIX shared volumes.' },
    { code: '2379/2380', kind: 'port', badge: 'TCP', name: 'etcd Client & Peer', rfc: 'CNCF', tags: 'kubernetes k8s raft kv', desc: 'Distributed key-value consensus store powering Kubernetes control planes.' },
    { code: '3000', kind: 'port', badge: 'TCP', name: 'Grafana / Dev Server', rfc: 'Convention', tags: 'observability dashboard node', desc: 'Default Grafana dashboards port and common local frontend/API dev server.' },
    { code: '3306', kind: 'port', badge: 'TCP', name: 'MySQL / MariaDB', rfc: 'Oracle', tags: 'database sql rdbms', desc: 'Relational database client protocol. Bind to private subnets or mTLS proxy.' },
    { code: '3389', kind: 'port', badge: 'TCP/UDP', name: 'RDP', rfc: 'MS-RDPBCGR', tags: 'windows remote desktop', desc: 'Remote Desktop Protocol. Never expose directly to the public internet without VPN/ZTNA.' },
    { code: '4317/4318', kind: 'port', badge: 'TCP', name: 'OpenTelemetry OTLP', rfc: 'CNCF', tags: 'tracing metrics grpc http', desc: 'OTLP telemetry ingestion: 4317 for gRPC and 4318 for HTTP/protobuf.' },
    { code: '5000/50051', kind: 'port', badge: 'TCP', name: 'Registry / gRPC', rfc: 'CNCF', tags: 'docker grpc rpc microservice', desc: 'Container registry default (5000) and canonical gRPC HTTP/2 service port (50051).' },
    { code: '5432', kind: 'port', badge: 'TCP', name: 'PostgreSQL', rfc: 'PG-Wire', tags: 'database postgres sql rdbms', desc: 'PostgreSQL wire protocol v3. Supports native TLS negotiation and SCRAM-SHA-256.' },
    { code: '5672', kind: 'port', badge: 'TCP', name: 'AMQP / RabbitMQ', rfc: 'OASIS', tags: 'queue broker messaging', desc: 'Message broker transport (5671 for AMQPS over TLS).' },
    { code: '6379', kind: 'port', badge: 'TCP', name: 'Redis / Valkey', rfc: 'RESP3', tags: 'cache memory kv pubsub', desc: 'In-memory key-value store. Always require ACL auth and private binding.' },
    { code: '6443', kind: 'port', badge: 'TCP', name: 'Kubernetes API Server', rfc: 'CNCF', tags: 'k8s kube-apiserver cluster', desc: 'Primary HTTPS control-plane API endpoint for kubectl and cluster controllers.' },
    { code: '8080/8443', kind: 'port', badge: 'TCP', name: 'Alt HTTP / Alt HTTPS', rfc: 'IANA', tags: 'proxy ingress reverse app', desc: 'Common reverse-proxy, non-root container HTTP (8080), and TLS admin UIs (8443).' },
    { code: '9090', kind: 'port', badge: 'TCP', name: 'Prometheus', rfc: 'CNCF', tags: 'metrics scrape monitoring', desc: 'Prometheus time-series scrape engine and PromQL web console.' },
    { code: '9092', kind: 'port', badge: 'TCP', name: 'Apache Kafka', rfc: 'Apache', tags: 'streaming event log broker', desc: 'Distributed event streaming broker listener.' },
    { code: '9200', kind: 'port', badge: 'TCP', name: 'Elasticsearch / OpenSearch', rfc: 'Elastic', tags: 'search lucene logs json', desc: 'RESTful JSON search and log analytics HTTP interface.' },
    { code: '27017', kind: 'port', badge: 'TCP', name: 'MongoDB', rfc: 'MongoDB', tags: 'nosql document database', desc: 'Primary MongoDB mongod/mongos wire protocol listener.' },
    { code: '51820', kind: 'port', badge: 'UDP', name: 'WireGuard', rfc: 'Noise_IK', tags: 'vpn kernel tunnel mesh', desc: 'Modern kernel-space UDP VPN using Noise protocol, ChaCha20-Poly1305, and Curve25519.' },

    // HTTP 1xx & 2xx
    { code: '100', kind: '1xx-2xx', badge: '1xx', name: 'Continue', rfc: 'RFC 9110', tags: 'expect upload streaming', desc: 'Server received request headers; client may proceed sending a large request body.' },
    { code: '101', kind: '1xx-2xx', badge: '1xx', name: 'Switching Protocols', rfc: 'RFC 9110', tags: 'websocket upgrade h2c', desc: 'Server agrees to upgrade the TCP connection (commonly HTTP/1.1 → WebSocket).' },
    { code: '103', kind: '1xx-2xx', badge: '1xx', name: 'Early Hints', rfc: 'RFC 8297', tags: 'preload performance link', desc: 'Returns Link preload headers while the origin is still generating the final response.' },
    { code: '200', kind: '1xx-2xx', badge: '2xx', name: 'OK', rfc: 'RFC 9110', tags: 'success standard response', desc: 'Request succeeded. Response payload depends on HTTP method (GET, POST, etc.).' },
    { code: '201', kind: '1xx-2xx', badge: '2xx', name: 'Created', rfc: 'RFC 9110', tags: 'post resource location', desc: 'New resource created; best practice includes a Location header pointing to the URI.' },
    { code: '202', kind: '1xx-2xx', badge: '2xx', name: 'Accepted', rfc: 'RFC 9110', tags: 'async job queue background', desc: 'Request accepted for asynchronous processing; completion is non-blocking.' },
    { code: '204', kind: '1xx-2xx', badge: '2xx', name: 'No Content', rfc: 'RFC 9110', tags: 'delete put empty body', desc: 'Succeeded with intentionally empty response body (common for DELETE/PUT/CORS preflight).' },
    { code: '206', kind: '1xx-2xx', badge: '2xx', name: 'Partial Content', rfc: 'RFC 9110', tags: 'range video download resume', desc: 'Fulfilled byte-range request (Range header) for resumable downloads or media scrubbing.' },

    // HTTP 3xx
    { code: '301', kind: '3xx', badge: '3xx', name: 'Moved Permanently', rfc: 'RFC 9110', tags: 'redirect seo cache', desc: 'Permanent URI move. Browsers cache aggressively and may change POST to GET.' },
    { code: '302', kind: '3xx', badge: '3xx', name: 'Found (Temp Redirect)', rfc: 'RFC 9110', tags: 'redirect oauth login', desc: 'Temporary redirect; commonly used in OAuth/SSO callback flows.' },
    { code: '303', kind: '3xx', badge: '3xx', name: 'See Other', rfc: 'RFC 9110', tags: 'prg post redirect get', desc: 'Directs client to retrieve another URI using GET (Post/Redirect/Get pattern).' },
    { code: '304', kind: '3xx', badge: '3xx', name: 'Not Modified', rfc: 'RFC 9110', tags: 'etag cache conditional', desc: 'Conditional request (If-None-Match / If-Modified-Since) matched; reuse local cache.' },
    { code: '307', kind: '3xx', badge: '3xx', name: 'Temporary Redirect', rfc: 'RFC 9110', tags: 'redirect strict method', desc: 'Temporary redirect that strictly preserves the original HTTP method and request body.' },
    { code: '308', kind: '3xx', badge: '3xx', name: 'Permanent Redirect', rfc: 'RFC 9110', tags: 'redirect strict method https', desc: 'Permanent redirect preserving method & body (safer than 301 for REST POST endpoints).' },

    // HTTP 4xx
    { code: '400', kind: '4xx', badge: '4xx', name: 'Bad Request', rfc: 'RFC 9110', tags: 'syntax json malformed', desc: 'Malformed syntax, invalid JSON, or missing required query/header fields.' },
    { code: '401', kind: '4xx', badge: '4xx', name: 'Unauthorized', rfc: 'RFC 9110', tags: 'auth token jwt bearer', desc: 'Missing or invalid authentication credentials. Response should include WWW-Authenticate.' },
    { code: '403', kind: '4xx', badge: '4xx', name: 'Forbidden', rfc: 'RFC 9110', tags: 'rbac permission acl waf', desc: 'Identity is known (or WAF rejected), but caller lacks permission to access this resource.' },
    { code: '404', kind: '4xx', badge: '4xx', name: 'Not Found', rfc: 'RFC 9110', tags: 'missing route uri', desc: 'Origin found no resource at the target URI (or intentionally hides private existence).' },
    { code: '405', kind: '4xx', badge: '4xx', name: 'Method Not Allowed', rfc: 'RFC 9110', tags: 'verb allow get post', desc: 'URI exists but does not accept the HTTP verb. Inspect the Allow response header.' },
    { code: '408', kind: '4xx', badge: '4xx', name: 'Request Timeout', rfc: 'RFC 9110', tags: 'idle slow client', desc: 'Server closed an idle connection before receiving a complete request.' },
    { code: '409', kind: '4xx', badge: '4xx', name: 'Conflict', rfc: 'RFC 9110', tags: 'duplicate optimistic lock version', desc: 'State conflict such as duplicate unique key or stale ETag/optimistic concurrency version.' },
    { code: '410', kind: '4xx', badge: '4xx', name: 'Gone', rfc: 'RFC 9110', tags: 'deleted sunset deprecated', desc: 'Resource permanently removed with no forwarding address (helps crawlers de-index).' },
    { code: '413', kind: '4xx', badge: '4xx', name: 'Content Too Large', rfc: 'RFC 9110', tags: 'upload body limit nginx', desc: 'Payload exceeds server or proxy max body size (e.g. Nginx client_max_body_size).' },
    { code: '415', kind: '4xx', badge: '4xx', name: 'Unsupported Media Type', rfc: 'RFC 9110', tags: 'content-type mime json', desc: 'Missing or unsupported Content-Type header (e.g. text/plain sent to application/json API).' },
    { code: '418', kind: '4xx', badge: '4xx', name: "I'm a Teapot", rfc: 'RFC 2324', tags: 'htcpcp easter egg', desc: 'Hyper Text Coffee Pot Control Protocol refusal. Widely preserved in test suites.' },
    { code: '422', kind: '4xx', badge: '4xx', name: 'Unprocessable Content', rfc: 'RFC 9110', tags: 'validation schema semantic', desc: 'Well-formed JSON/payload, but failed domain or schema validation rules.' },
    { code: '426', kind: '4xx', badge: '4xx', name: 'Upgrade Required', rfc: 'RFC 9110', tags: 'tls websocket protocol', desc: 'Server refuses current protocol; check Upgrade header (e.g. TLS/1.3 or WebSocket).' },
    { code: '429', kind: '4xx', badge: '4xx', name: 'Too Many Requests', rfc: 'RFC 6585', tags: 'rate limit throttle retry-after', desc: 'Rate-limit quota exceeded. Honor Retry-After header with jittered exponential backoff.' },
    { code: '451', kind: '4xx', badge: '4xx', name: 'Unavailable For Legal Reasons', rfc: 'RFC 7725', tags: 'geoblock compliance legal', desc: 'Access denied due to legal demand, embargo, or regulatory geo-restriction.' },

    // HTTP 5xx
    { code: '500', kind: '5xx', badge: '5xx', name: 'Internal Server Error', rfc: 'RFC 9110', tags: 'exception crash unhandled', desc: 'Unhandled application exception or misconfiguration on the origin server.' },
    { code: '501', kind: '5xx', badge: '5xx', name: 'Not Implemented', rfc: 'RFC 9110', tags: 'unsupported verb method', desc: 'Server does not recognize or implement the requested HTTP method/capability.' },
    { code: '502', kind: '5xx', badge: '5xx', name: 'Bad Gateway', rfc: 'RFC 9110', tags: 'proxy nginx upstream reset', desc: 'Reverse proxy / load balancer received an invalid response or TCP reset from upstream.' },
    { code: '503', kind: '5xx', badge: '5xx', name: 'Service Unavailable', rfc: 'RFC 9110', tags: 'overload maintenance healthcheck', desc: 'Temporary overload, zero healthy upstream targets, or active maintenance window.' },
    { code: '504', kind: '5xx', badge: '5xx', name: 'Gateway Timeout', rfc: 'RFC 9110', tags: 'proxy timeout slow upstream', desc: 'Upstream origin did not respond before proxy/LB read timeout elapsed.' },
    { code: '507', kind: '5xx', badge: '5xx', name: 'Insufficient Storage', rfc: 'RFC 4918', tags: 'disk full quota webdav', desc: 'Server cannot persist the representation due to exhausted disk or storage quota.' },
  ];

  const refState = {
    query: '',
    filter: 'all',
  };

  function fuzzyScore(entry, q) {
    if (!q) return 1;
    const needle = q.toLowerCase().trim();
    const hay = `${entry.code} ${entry.name} ${entry.badge} ${entry.rfc} ${entry.tags} ${entry.desc}`.toLowerCase();
    if (entry.code.toLowerCase() === needle) return 100;
    if (entry.code.toLowerCase().startsWith(needle)) return 85;
    if (entry.name.toLowerCase().includes(needle)) return 70;
    if (hay.includes(needle)) return 50;

    // Subsequence fuzzy match
    let qi = 0;
    for (let i = 0; i < hay.length && qi < needle.length; i++) {
      if (hay[i] === needle[qi]) qi++;
    }
    return qi === needle.length ? 20 : 0;
  }

  function badgeClass(entry) {
    if (entry.kind === 'port') return 'badge-port';
    if (entry.kind === '1xx-2xx') return 'badge-2xx';
    if (entry.kind === '3xx') return 'badge-3xx';
    if (entry.kind === '4xx') return 'badge-4xx';
    return 'badge-5xx';
  }

  function renderReference() {
    const scored = REFERENCE_DB
      .filter((item) => refState.filter === 'all' || item.kind === refState.filter)
      .map((item) => ({ item, score: fuzzyScore(item, refState.query) }))
      .filter((x) => x.score > 0)
      .sort((a, b) => b.score - a.score);

    $('#ref-counter').textContent = `${scored.length} / ${REFERENCE_DB.length} entries`;

    const grid = $('#ref-grid');
    if (scored.length === 0) {
      grid.innerHTML = `<div class="empty-state">No ports or HTTP status codes match "<strong>${escapeHtml(refState.query)}</strong>". Try clearing the filter or searching e.g. <code>443</code>, <code>502</code>, or <code>redis</code>.</div>`;
      return;
    }

    grid.innerHTML = scored
      .map(
        ({ item }) => `
        <article class="ref-card">
          <div class="ref-card-top">
            <span class="ref-code">${escapeHtml(item.code)}</span>
            <span class="ref-badge ${badgeClass(item)}">${escapeHtml(item.badge)}</span>
          </div>
          <div class="ref-name">${escapeHtml(item.name)}</div>
          <p class="ref-desc">${escapeHtml(item.desc)}</p>
          <div class="ref-foot">
            <span>${escapeHtml(item.rfc)}</span>
            <span>${item.kind === 'port' ? 'L4 PORT' : 'HTTP STATUS'}</span>
          </div>
        </article>`
      )
      .join('');
  }

  $('#ref-search').addEventListener('input', (e) => {
    refState.query = e.target.value;
    renderReference();
  });

  $$('#ref-filters .pill').forEach((pill) => {
    pill.addEventListener('click', () => {
      refState.filter = pill.dataset.filter;
      $$('#ref-filters .pill').forEach((p) => p.classList.toggle('is-active', p === pill));
      renderReference();
    });
  });

  // ==========================================================================
  // MODULE 4: PYTHON CLI COMPANION BUILDER
  // ==========================================================================
  const cliState = {
    cmd: 'inspect',
    target: 'github.com',
    port: '443',
    json: false,
  };

  function renderCliBuilder() {
    const isCidr = cliState.cmd === 'cidr';
    const needsPort = ['inspect', 'probe', 'tls'].includes(cliState.cmd);
    $('#cli-target-label').textContent = isCidr ? 'IPv4 CIDR BLOCK' : 'TARGET HOST';
    $('#cli-port-wrap').style.display = needsPort ? '' : 'none';

    const target = cliState.target.trim() || (isCidr ? '192.168.10.42/24' : 'github.com');
    const port = cliState.port || '443';

    let cmd = 'python3 packet_lens.py ';
    if (cliState.json) cmd += '--json ';
    cmd += `${cliState.cmd} ${target}`;
    if (needsPort) cmd += ` --port ${port}`;
    if (isCidr) cmd += ' --split 26';

    $('#cli-command-preview').textContent = cmd;

    // Generate authentic sample output matching packet_lens.py formatting
    let sample = '';
    if (cliState.json) {
      if (isCidr) {
        const parsed = parseCidrInput(target) || { ipInt: cidrState.ipInt, prefix: cidrState.prefix };
        const m = computeCidrModel(parsed.ipInt, parsed.prefix);
        sample = JSON.stringify({
          command: 'cidr',
          data: {
            input: `${m.ip}/${m.prefix}`,
            cidr: m.cidr,
            network_address: m.network,
            broadcast_address: m.broadcast,
            netmask: m.mask,
            wildcard_mask: m.wildcard,
            usable_hosts: m.usableHosts,
            scope: m.scope,
          },
        }, null, 2);
      } else {
        sample = JSON.stringify({
          command: cliState.cmd,
          host: target,
          port: Number(port),
          dns: { ok: true, elapsed_ms: 14.2, ipv4: ['140.82.121.4'] },
          probe: { sent: 3, received: 3, loss_pct: 0.0, stats: { min_ms: 11.2, avg_ms: 12.1, max_ms: 13.4, jitter_ms: 1.1 } },
          tls: { ok: true, tls_version: 'TLSv1.3', alpn: 'h2', cipher: { name: 'TLS_AES_256_GCM_SHA384', bits: 256 }, days_remaining: 82 },
        }, null, 2);
      }
    } else if (isCidr) {
      const parsed = parseCidrInput(target) || { ipInt: cidrState.ipInt, prefix: cidrState.prefix };
      const m = computeCidrModel(parsed.ipInt, parsed.prefix);
      sample = [
        'PacketLens CLI · 2026-12-01 10:24:00 UTC',
        '',
        `▸ IPv4 CIDR Telemetry — ${m.ip}/${m.prefix}`,
        '────────────────────────────────────────────────────────────────',
        `  Canonical CIDR       ${m.cidr}`,
        `  Network Address      ${m.network}`,
        `  Broadcast Address    ${m.broadcast}`,
        `  Subnet Mask          ${m.mask}  (/${m.prefix})`,
        `  Wildcard Mask        ${m.wildcard}`,
        `  Usable Host Range    ${m.firstUsable}  ->  ${m.lastUsable}`,
        `  Usable Hosts         ${m.usableHosts.toLocaleString()} / ${m.totalAddresses.toLocaleString()} total`,
        `  Class / Scope        ${m.ipClass} · ${m.scope}`,
      ].join('\n');
    } else {
      sample = [
        'PacketLens CLI · 2026-12-01 10:24:00 UTC',
        '',
        `▸ DNS Resolution — ${target}`,
        '────────────────────────────────────────────────────────────────',
        '  Lookup Latency       14.2 ms',
        '  IPv4 (A)             140.82.121.4',
        '  Reverse PTR          lb-140-82-121-4-fra.github.com',
        '',
        `▸ TCP Connect Probe — ${target}:${port}`,
        '────────────────────────────────────────────────────────────────',
        `  ● seq=1   connected 140.82.121.4:${port}  rtt=11.84 ms`,
        `  ● seq=2   connected 140.82.121.4:${port}  rtt=11.42 ms`,
        `  ● seq=3   connected 140.82.121.4:${port}  rtt=12.91 ms`,
        '  Latency (min/avg/max) 11.42 / 12.06 / 12.91 ms  (jitter ±0.77 ms)',
        '',
        `▸ TLS Certificate & Handshake — ${target}:${port}`,
        '────────────────────────────────────────────────────────────────',
        '  Protocol / ALPN      TLSv1.3  ·  ALPN: h2',
        '  Negotiated Cipher    TLS_AES_256_GCM_SHA384 (256-bit)',
        '  Subject CN           ' + target,
        '  Expiry Health        VALID (82 days remaining)',
      ].join('\n');
    }

    $('#cli-terminal-preview').textContent = sample;
  }

  $$('#cli-subcommands .pill').forEach((btn) => {
    btn.addEventListener('click', () => {
      cliState.cmd = btn.dataset.cmd;
      $$('#cli-subcommands .pill').forEach((p) => p.classList.toggle('is-active', p === btn));
      const targetInput = $('#cli-target');
      if (cliState.cmd === 'cidr' && !targetInput.value.includes('/')) {
        cliState.target = '192.168.10.42/24';
        targetInput.value = cliState.target;
      } else if (cliState.cmd !== 'cidr' && targetInput.value.includes('/')) {
        cliState.target = 'github.com';
        targetInput.value = cliState.target;
      }
      renderCliBuilder();
    });
  });

  $('#cli-target').addEventListener('input', (e) => {
    cliState.target = e.target.value;
    renderCliBuilder();
  });

  $('#cli-port').addEventListener('input', (e) => {
    cliState.port = e.target.value;
    renderCliBuilder();
  });

  $('#cli-json-flag').addEventListener('change', (e) => {
    cliState.json = e.target.checked;
    renderCliBuilder();
  });

  $('#btn-copy-builder-cmd').addEventListener('click', () => {
    copyText($('#cli-command-preview').textContent, 'CLI command');
  });

  // --------------------------------------------------------------------------
  // Initial Boot
  // --------------------------------------------------------------------------
  renderCidrWorkbench(true);
  renderSequenceStrip();
  renderActiveFrame();
  renderReference();
  renderCliBuilder();
})();
