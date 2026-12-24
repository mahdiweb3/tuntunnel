#!/usr/bin/env python3
"""Encrypted, bidirectional Linux tunnel benchmark; Python stdlib only.
Run once on each server. Iran displays a one-use key; abroad enters it and runs the test.
Control uses pinned TLS; optional trusted SSH or preconfigured carrier endpoints.
"""
import re
import argparse
import base64
import hashlib
import ipaddress
import json
import math
import os
import pathlib
import signal
import secrets
import shlex
import socket
import socketserver
import ssl
import statistics
import subprocess
import shutil
import sys
import tempfile
import threading
import time

BP = 'https://github.com/AminMGMT/BackPack'
SB = 'https://sing-box.sagernet.org'
XR = 'https://github.com/XTLS/Xray-core'
KZ = 'https://github.com/Erfan-XRay/Kariz'
PG = 'https://github.com/fosrl/pangolin'


GST = 'https://github.com/go-gost/gost'
BH = 'https://github.com/Musixal/Backhaul'
RH = 'https://github.com/rathole-org/rathole'
TT = 'https://github.com/mahdiweb3/tuntunnel'
TT_VERSION = '3.7.0.1'

from extended import extended_profiles, extended_bundle

PROFILES = [
    # === 1. GOST v3: Direct (Iran client -> Abroad server) ===
    dict(id='gost-relay-tls', engine='gost', transport='relay+tls', direction='direct', crypto='GOST Relay TLS 1.3 (Direct: IR->AB)', url=GST),
    dict(id='gost-relay-ws', engine='gost', transport='relay+ws', direction='direct', crypto='GOST Relay WebSocket (Direct: IR->AB)', url=GST),
    dict(id='gost-relay-wss', engine='gost', transport='relay+wss', direction='direct', crypto='GOST Relay WebSocket+TLS (Direct: IR->AB)', url=GST),
    dict(id='gost-relay-kcp', engine='gost', transport='relay+kcp', direction='direct', udp=True, crypto='GOST Relay KCP/UDP (Direct: IR->AB)', url=GST),
    dict(id='gost-relay-quic', engine='gost', transport='relay+quic', direction='direct', udp=True, crypto='GOST Relay QUIC (Direct: IR->AB)', url=GST),
    dict(id='gost-relay-grpc', engine='gost', transport='relay+grpc', direction='direct', crypto='GOST Relay gRPC (Direct: IR->AB)', url=GST),
    dict(id='gost-relay-h2', engine='gost', transport='relay+h2', direction='direct', crypto='GOST Relay HTTP/2 (Direct: IR->AB)', url=GST),

    dict(id='gost-relay-pht', engine='gost', transport='relay+pht', direction='direct', crypto='GOST Relay PHT (Direct: IR->AB)', url=GST),

    # === 2. GOST v3: Reverse (Abroad client -> Iran server ?bind=true) ===
    dict(id='gost-reverse-tls', engine='gost', transport='relay+tls', direction='reverse', crypto='GOST Reverse Relay TLS 1.3 (Reverse: AB->IR)', url=GST),
    dict(id='gost-reverse-ws', engine='gost', transport='relay+ws', direction='reverse', crypto='GOST Reverse Relay WebSocket (Reverse: AB->IR)', url=GST),
    dict(id='gost-reverse-wss', engine='gost', transport='relay+wss', direction='reverse', crypto='GOST Reverse Relay WebSocket+TLS (Reverse: AB->IR)', url=GST),
    dict(id='gost-reverse-kcp', engine='gost', transport='relay+kcp', direction='reverse', udp=True, crypto='GOST Reverse Relay KCP/UDP (Reverse: AB->IR)', url=GST),
    dict(id='gost-reverse-quic', engine='gost', transport='relay+quic', direction='reverse', udp=True, crypto='GOST Reverse Relay QUIC (Reverse: AB->IR)', url=GST),
    dict(id='gost-reverse-grpc', engine='gost', transport='relay+grpc', direction='reverse', crypto='GOST Reverse Relay gRPC (Reverse: AB->IR)', url=GST),
    dict(id='gost-reverse-h2', engine='gost', transport='relay+h2', direction='reverse', crypto='GOST Reverse Relay HTTP/2 (Reverse: AB->IR)', url=GST),

    dict(id='gost-reverse-pht', engine='gost', transport='relay+pht', direction='reverse', crypto='GOST Reverse Relay PHT (Reverse: AB->IR)', url=GST),

    # === 3. Rathole: Reverse (Iran server <- Abroad client) ===
    dict(id='rathole-tcp', engine='rathole', transport='tcp', direction='reverse', crypto='Rathole Raw TCP (Reverse: AB->IR)', url=RH),
    dict(id='rathole-noise', engine='rathole', transport='noise', direction='reverse', crypto='Rathole Noise NK 25519 ChaChaPoly BLAKE2s (Reverse: AB->IR)', url=RH),
    dict(id='rathole-tls', engine='rathole', transport='tls', direction='reverse', crypto='Rathole TLS (Reverse: AB->IR)', url=RH),
    dict(id='rathole-ws', engine='rathole', transport='websocket', direction='reverse', crypto='Rathole plain WebSocket (Reverse: AB->IR)', url=RH),

    # === 4. Rathole: Direct (Iran client -> Abroad server) ===
    dict(id='rathole-direct-tcp', engine='rathole', transport='tcp', direction='direct', crypto='Rathole Raw TCP (Direct: IR->AB)', url=RH),
    dict(id='rathole-direct-noise', engine='rathole', transport='noise', direction='direct', crypto='Rathole Noise NK 25519 ChaChaPoly BLAKE2s (Direct: IR->AB)', url=RH),
    dict(id='rathole-direct-tls', engine='rathole', transport='tls', direction='direct', crypto='Rathole TLS (Direct: IR->AB)', url=RH),
    dict(id='rathole-direct-ws', engine='rathole', transport='websocket', direction='direct', crypto='Rathole plain WebSocket (Direct: IR->AB)', url=RH),

    # === 7. Kariz: Native Binary Direct (Entry=IR -> Exit=AB) ===
    dict(id='kariz-quic', engine='kariz', transport='quic', direction='direct', udp=True, crypto='Kariz Native QUIC (Direct: IR->AB)', url=KZ),
    dict(id='kariz-kcp', engine='kariz', transport='kcp', direction='direct', udp=True, crypto='Kariz Native KCP/UDP (Direct: IR->AB)', url=KZ),
    dict(id='kariz-paqet', engine='kariz', transport='paqet', direction='direct', raw=True, crypto='Kariz Native Paqet Raw (Direct: IR->AB)', url=KZ),

    # === 8. Kariz: Native Binary Reverse (Entry=IR <- Exit=AB) ===
    dict(id='kariz-reverse-quic', engine='kariz', transport='quic', direction='reverse', udp=True, crypto='Kariz Native Reverse QUIC (Reverse: AB->IR)', url=KZ),
    dict(id='kariz-reverse-kcp', engine='kariz', transport='kcp', direction='reverse', udp=True, crypto='Kariz Native Reverse KCP/UDP (Reverse: AB->IR)', url=KZ),
    dict(id='kariz-reverse-paqet', engine='kariz', transport='paqet', direction='reverse', raw=True, crypto='Kariz Native Reverse Paqet Raw (Reverse: AB->IR)', url=KZ),

    # === 9. Sing-box Advanced & Missing Transports ===
    dict(id='tuic-tls', engine='sing-box', transport='tuic', direction='direct', udp=True, crypto='Sing-box TUIC v5 BBR / QUIC TLS 1.3', url=SB),
    dict(id='tuic-udp', engine='sing-box', transport='tuic', direction='direct', udp=True, crypto='Sing-box TUIC v5 / QUIC TLS 1.3', url=SB),
    dict(id='hysteria2-udp', engine='sing-box', transport='hysteria2', direction='direct', udp=True, crypto='Sing-box Hysteria2 / QUIC TLS 1.3', url=SB),
    dict(id='vless-reality', engine='sing-box', transport='reality', direction='direct', crypto='Sing-box VLESS / REALITY', url=SB),
    dict(id='shadowtls-v3', engine='sing-box', transport='shadowtls', direction='direct', crypto='Sing-box ShadowTLS v3 SNI-Spoof', url=SB),
    dict(id='tcp-tls', engine='sing-box', transport=None, crypto='Trojan / TLS 1.3 (sing-box)', url=SB),
    dict(id='smux-tls', engine='sing-box', mux='smux', transport=None, crypto='Trojan / smux / TLS 1.3', url=SB),
    dict(id='yamux-tls', engine='sing-box', mux='yamux', transport=None, crypto='Trojan / yamux / TLS 1.3', url=SB),
    dict(id='h2mux-tls', engine='sing-box', mux='h2mux', transport=None, crypto='Trojan / h2mux / TLS 1.3', url=SB),
    dict(id='wss', engine='sing-box', transport='ws', crypto='Trojan / WebSocket / TLS 1.3', url=SB),
    dict(id='wss-smux', engine='sing-box', mux='smux', transport='ws', crypto='Trojan / WebSocket / smux / TLS 1.3', url=SB),
    dict(id='httpupgrade-tls', engine='sing-box', mux='smux', transport='httpupgrade', crypto='VLESS / HTTPUpgrade / smux / TLS 1.3', url=SB),
    dict(id='grpc-tls', engine='sing-box', transport='grpc', crypto='Trojan / gRPC / TLS 1.3', url=SB),
    dict(id='h2-tls', engine='sing-box', transport='http', crypto='Trojan / HTTP/2 / TLS 1.3', url=SB),
    dict(id='quic-tls', engine='sing-box', transport='hysteria2', udp=True, crypto='Hysteria2 QUIC / TLS 1.3 / BBR', url=SB),

    # === 10. Xray Advanced & Missing Transports ===

    dict(id='reality-grpc', engine='xray', transport='reality-grpc', direction='direct', crypto='VLESS + REALITY over gRPC (Direct)', url=XR),
    dict(id='reality-xhttp', engine='xray', transport='reality-xhttp', direction='direct', crypto='VLESS + REALITY over XHTTP/SplitHTTP (Direct)', url=XR),
    dict(id='split-xhttp', engine='tuntunnel-core', transport='split-xhttp', direction='direct', one_way='up',
         crypto='Zero-DL Resilient Split-XHTTP (Upload: IR->AB, Download: Direct AB)', url=TT),
    dict(id='xhttp-tls', engine='xray', transport='xhttp', crypto='Xray SplitHTTP / TLS 1.3', url=XR),
    dict(id='xray-wss', engine='xray', transport='ws', crypto='Xray WebSocket / TLS 1.3', url=XR),
    dict(id='xray-grpc', engine='xray', transport='grpc', crypto='Xray gRPC / TLS 1.3', url=XR),
    dict(id='mkcp-chacha', engine='xray', transport='kcp', cipher='chacha20-poly1305', udp=True, crypto='VMess mKCP / ChaCha20-Poly1305', url=XR),
    dict(id='mkcp-aes', engine='xray', transport='kcp', cipher='aes-128-gcm', udp=True, crypto='VMess mKCP / AES-128-GCM', url=XR),

    # === 11. BackPack Direct Carriers ===
    dict(id='bp-direct-faketcp', engine='backpack', transport='pck', direction='direct', raw=True, crypto='BackPack FakeTCP (Direct: IR->AB)', url=BP),
    dict(id='bp-direct-kcp', engine='backpack', transport='kcp', direction='direct', udp=True, crypto='BackPack KCP/UDP (Direct: IR->AB)', url=BP),

    # === 12. BackPack Reverse Carriers ===
    dict(id='tcp-stealth', engine='backpack', transport='stealth', raw=True, crypto='BackPack Stealth Noise NNpsk0', url=BP),
    dict(id='faketcp-aes', engine='backpack', transport='pck', raw=True, crypto='BackPack FakeTCP AES-256', url=BP),
    dict(id='faketcp-pck', engine='backpack', transport='pck', raw=True, crypto='BackPack FakeTCP AES-256', url=BP),
    dict(id='kcp-aes', engine='backpack', transport='kcp', udp=True, crypto='BackPack KCP AES-256', url=BP),
    dict(id='icmp-aes', engine='backpack', transport='xdi', raw=True, crypto='BackPack ICMP AES-256', url=BP),
    dict(id='bp-quic', engine='backpack', transport='quic', udp=True, crypto='BackPack QUIC / TLS 1.3', url=BP),

    # === 13. Pango Profiles ===
    dict(id='pango-tcp', engine='sing-box', transport=None, crypto='Pango Direct/Reverse TCP (TLS 1.3)', url=PG),
    dict(id='pango-ws', engine='sing-box', mux='smux', transport='ws', crypto='Pango Direct/Reverse WebSocket (smux / TLS 1.3)', url=PG),
    dict(id='pango-tls', engine='sing-box', mux='smux', transport='httpupgrade', crypto='Pango Direct/Reverse HTTPUpgrade (smux / TLS 1.3)', url=PG),
    dict(id='pango-grpc', engine='sing-box', transport='grpc', crypto='Pango Direct/Reverse gRPC (TLS 1.3)', url=PG),


    # === 14. Native Kernel & Spoof ===
    dict(id='native-ipip', engine='native', transport='ipip', raw=True, crypto='Linux Native IP-in-IP (Kernel IPIP Encapsulation)', url='https://en.wikipedia.org/wiki/IP_in_IP'),
    dict(id='spoof-wg', engine='spoof', transport='spoof-wg', direction='direct', raw=True, crypto='Spoof Tunnel + WireGuard (ParsaKSH/spoof-tunnel)', url='https://github.com/ParsaKSH/spoof-tunnel'),

    # === 15. TunTunnel Core (Dedicated Custom Core: Direct & Reverse) ===
    *[dict(id=f'tt-{tr}', engine='tuntunnel-core', transport=tr, direction='direct',
           crypto=f'TunTunnel Core {tr.upper()} (Direct: IR->AB)', url=TT)
      for tr in ('tcp', 'tcpraw', 'tcpmux', 'ws', 'wss', 'wsmux', 'wssmux', 'httpmux', 'httpsmux', 'quantum')],
    *[dict(id=f'tt-reverse-{tr}', engine='tuntunnel-core', transport=tr, direction='reverse',
           crypto=f'TunTunnel Core {tr.upper()} (Reverse: AB->IR)', url=TT)
      for tr in ('tcp', 'tcpraw', 'tcpmux', 'ws', 'wss', 'wsmux', 'wssmux', 'httpmux', 'httpsmux', 'quantum')],
    dict(id='tt-pcap', engine='kariz', transport='paqet', raw=True, notrack=True, direction='direct',
         crypto='TunTunnel PCAP Raw TCP + NOTRACK (Direct: IR->AB)', url=TT),
    dict(id='tt-reverse-pcap', engine='kariz', transport='paqet', raw=True, notrack=True, direction='reverse',
         crypto='TunTunnel PCAP Raw TCP + NOTRACK (Reverse: AB->IR)', url=TT),
    dict(id='tt-tun', engine='tuntunnel-core', transport='tun', raw=True, direction='direct',
         crypto='TunTunnel L3 TUN + IPX (Direct: IR->AB)', url=TT),
    dict(id='tt-reverse-tun', engine='tuntunnel-core', transport='tun', raw=True, direction='reverse',
         crypto='TunTunnel L3 TUN + IPX (Reverse: AB->IR)', url=TT),
]
for _ext in extended_profiles():
    PROFILES.append(dict(_ext, crypto=_ext['transport']+' / '+_ext['direction'], url={'gost':GST,'sing-box':SB,'tuntunnel-core':TT}[_ext['engine']]))
_ALT_PAIRS = {'faketcp-pck': 'bp-direct-faketcp', 'bp-direct-faketcp': 'faketcp-pck', 'kcp-aes': 'bp-direct-kcp', 'bp-direct-kcp': 'kcp-aes'}
def carrier_reverse(p):
    return p.get('direction') == 'reverse' or (p['engine'] in ('backpack', 'rathole', 'backhaul')
                                               and p.get('direction') != 'direct')
def _find_pair(p, pool):
    pid = p['id']
    by_id = {q['id']: q for q in pool}
    if pid in _ALT_PAIRS and _ALT_PAIRS[pid] in by_id:
        return _ALT_PAIRS[pid]
    if pid.startswith(('gost-relay-', 'gost-reverse-')):
        peer = pid.replace('gost-relay-', 'gost-reverse-', 1) if pid.startswith('gost-relay-') else pid.replace('gost-reverse-', 'gost-relay-', 1)
        return peer if peer in by_id else None
    pre, _, suf = pid.partition('-')
    cands = [f'{pid}-direct', f'{pid}-reverse', f'{pre}-direct-{suf}', f'{pre}-reverse-{suf}']
    for tag in ('direct-', 'reverse-'):
        if suf.startswith(tag):
            cands.append(f'{pre}-{suf[len(tag):]}')
    for tag in ('-direct', '-reverse'):
        if pid.endswith(tag):
            cands.append(pid[:-len(tag)])
    return next((c for c in cands if c in by_id and carrier_reverse(by_id[c]) != carrier_reverse(p)), None)
# ponytail: split every bidirectional single-ID transport into separate direct and reverse catalog entries.
_expanded = []
for _p in PROFILES:
    _expanded.append(_p)
    if _p['engine'] in ('native', 'spoof') or _p['id'] == 'split-xhttp' or _find_pair(_p, PROFILES):
        continue
    _opp = 'direct' if carrier_reverse(_p) else 'reverse'
    _tag = 'Direct: IR->AB' if _opp == 'direct' else 'Reverse: AB->IR'
    _expanded.append(dict(_p, id=f"{_p['id']}-{_opp}", direction=_opp, crypto=f"{_p['crypto']} ({_tag})"))
PROFILES = _expanded

OBJECTIVES = {
    # ponytail: 3-4s steady-state after omit=1 cuts full benchmark runtime ~2x
    'gaming': dict(name='Gaming', description='Lowest p95 RTT, then highest stability score',
                   streams=1, seconds=3, rounds=1, mux=4, tick=10, window=512, fec=3,
                   pad_max=0, quantum_size=4096, quantum_flush_ms=0),
    'ultra-speed': dict(name='Ultra speed', description='Highest inter-host download',
                        streams=16, seconds=4, rounds=1, mux=16, tick=20, window=4096, fec=0,
                        pad_max=32, quantum_size=65536, quantum_flush_ms=2),
    'balance-speed': dict(name='Balance speed', description='Highest download, then highest stability score',
                          streams=4, seconds=4, rounds=1, mux=8, tick=30, window=2048, fec=3,
                          pad_max=64, quantum_size=16384, quantum_flush_ms=1),
    'balance': dict(name='Balance', description='Most stable transfers, then lowest p95 RTT',
                    streams=2, seconds=3, rounds=1, mux=2, tick=50, window=256, fec=0,
                    pad_max=32, quantum_size=8192, quantum_flush_ms=1),
}


DEFAULT_WORKERS = 25
MAX_WORKERS = 100


def worker_count(requested, total):
    return max(1, min(total, requested or DEFAULT_WORKERS, MAX_WORKERS))


def choose_workers(default=DEFAULT_WORKERS):
    while True:
        raw = input(f'  {B_TITLE}Parallel transports [{default}]:{B_RST} ').strip() or str(default)
        if raw.isdecimal() and 1 <= int(raw) <= MAX_WORKERS:
            return int(raw)
        print(f'  {B_ERR}Choose 1-{MAX_WORKERS}.{B_RST}')


def choose_objective():
    print(f'\n{B_LINE}')
    print(f'  {B_TITLE}◆ Select Speed Profile{B_RST}')
    print(B_LINE)
    for i, setting in enumerate(OBJECTIVES.values(), 1):
        print(f'  {B_TITLE}[{i}]{B_RST} {B_ACCENT}•{B_RST} \033[1;97m{setting["name"]:<11}{B_RST} {B_INFO}({setting["description"]}){B_RST}')
    print(B_LINE)
    while True:
        value = input(f'  {B_TITLE}Select an option [4]:{B_RST} ').strip() or '4'
        if value in OBJECTIVES:
            return value
        if value.isdecimal() and 1 <= int(value) <= len(OBJECTIVES):
            return list(OBJECTIVES)[int(value)-1]
        print(f'  {B_ERR}Choose 1–4.{B_RST}')


def addresses(links):
    rows = []
    for link in links:
        info = link.get('linkinfo', {})
        data = info.get('info_data', {})
        for a in link.get('addr_info', []):
            if a.get('family') not in ('inet', 'inet6'):
                continue
            addr = a['local']
            if a['family'] == 'inet6' and a.get('scope') == 'link':
                addr += '%' + link['ifname']
            rows.append(dict(ip=addr, family=a['family'], interface=link['ifname'],
                             prefix=a.get('prefixlen'), scope=a.get('scope', ''),
                             state=link.get('operstate', ''), mtu=link.get('mtu'),
                             managed_pair=link.get('managed_pair'), side=link.get('side'),
                             flags=a.get('flags', []),
                             kind=info.get('info_kind', 'physical/virtual'),
                             outer_local=data.get('local'), outer_remote=data.get('remote')))
    return rows


# ponytail: require reciprocal kernel endpoints; do not infer peers from a /30 or a control socket.
OVERLAYS = {'gre', 'gretap', 'ip6gre', 'ip6gretap', 'ipip', 'sit', 'ip6tnl', 'vti', 'vti6',
            'erspan', 'ip6erspan', 'vxlan', 'geneve', 'wireguard', 'tun', 'tap'}


def server_pair(a, b):
    try:
        if a.get('kind') == b.get('kind') and a.get('kind') in OVERLAYS:
            ir, ab = (ipaddress.ip_address(r.get('outer_local')) for r in (a, b))
            if (ir == ipaddress.ip_address(b.get('outer_remote')) and
                    ab == ipaddress.ip_address(a.get('outer_remote')) and ir != ab and
                    not any(ip.is_unspecified or ip.is_multicast or ip.is_loopback for ip in (ir, ab))):
                return str(ir), str(ab)
        elif not any(r.get('kind') in OVERLAYS for r in (a, b)):
            ir, ab = (ipaddress.ip_address(r.get('ip')) for r in (a, b))
            if ir != ab and not any(ip.is_loopback or ip.is_link_local or ip.is_unspecified or ip.is_multicast for ip in (ir, ab)):
                return str(ir), str(ab)
    except ValueError:
        pass
    return None


def selected_path(a, b):
    kind = a.get('kind', '?') if a.get('kind') == b.get('kind') else f"{a.get('kind', '?')}/{b.get('kind', '?')}"
    pair = server_pair(a, b)
    servers = ' <-> '.join(pair) if pair else 'unverified'
    return f"Network: {kind} | Servers: {servers} | Test IPs: {a.get('ip', '-')} <-> {b.get('ip', '-')}"


def usable(row):
    return row['state'] != 'DOWN' and not {'tentative', 'dadfailed'} & set(row.get('flags', []))


def paired_network(a, b):
    if a['family'] != b['family'] or a['ip'] == b['ip']:
        return False
    if any(r.get('outer_remote') not in (None, '', 'any', '0.0.0.0', '::') for r in (a, b)):
        return a.get('kind') in OVERLAYS and bool(server_pair(a, b))
    return (a.get('managed_pair') and a['managed_pair'] == b.get('managed_pair')
            and a.get('side') != b.get('side'))


def visible_networks(rows, peers):
    peers = network_candidates(peers)
    visible = []
    for row in network_candidates(rows):
        ip = ipaddress.ip_address(row['ip'])
        if row.get('kind') in OVERLAYS or row.get('managed_pair') or row.get('outer_remote'):
            if any(paired_network(row, peer) for peer in peers):
                visible.append(row)
        elif ip.is_global and not ip.is_multicast and not ip.is_reserved:
            visible.append(row)
    return visible


def network_candidates(rows):
    out = []
    for row in rows:
        if not usable(row) or row.get('scope') != 'global' or re.fullmatch(r'tbpair[0-9a-f]{8}', row.get('interface', '')):
            continue
        addr = ipaddress.ip_address(row['ip'].split('%')[0])
        if not addr.is_loopback and not addr.is_link_local:
            out.append(row)
    return out


CORE_TOOLS = {'ip': {'apt-get': 'iproute2', 'dnf': 'iproute', 'yum': 'iproute',
                     'apk': 'iproute2', 'zypper': 'iproute2'},
              'iperf3': {m: 'iperf3' for m in ('apt-get', 'dnf', 'yum', 'apk', 'zypper')},
              'openssl': {m: 'openssl' for m in ('apt-get', 'dnf', 'yum', 'apk', 'zypper')}}
ENGINE_TOOLS = ('backpack', 'sing-box', 'xray', 'kariz', 'gost', 'rathole', 'backhaul')


B_LINE = '\033[38;5;33m' + ('─' * 58) + '\033[0m'
B_TITLE = '\033[1;38;5;39m'
B_ACCENT = '\033[38;5;45m'
B_INFO = '\033[38;5;117m'
B_OK = '\033[38;5;48m'
B_WARN = '\033[38;5;220m'
B_ERR = '\033[38;5;196m'
B_RST = '\033[0m'


def check_node_prerequisites(node, engines=()):
    query = sorted(set(CORE_TOOLS) | set(engines))
    paths = node.call('which', names=query)
    paths.update({n: p for n, p in getattr(node, 'overrides', {}).items() if n in engines and p})
    uid = node.call('identity')
    missing_core = [t for t in CORE_TOOLS if not paths.get(t)]
    missing_engines = [t for t in engines if not paths.get(t)]
    return dict(paths=paths, uid=uid, missing_core=missing_core, missing_engines=missing_engines)


def ensure_node_prerequisites(node, announce=True, state=None):
    st = state or check_node_prerequisites(node)
    paths, uid = st['paths'], st['uid']
    missing_core, missing_engines = st['missing_core'], st['missing_engines']
    if not missing_core and not missing_engines:
        return []
    label = getattr(node, 'target', 'node')
    if announce:
        print(f'  {B_TITLE}[{label}]{B_RST} {B_INFO}Installing tunnel cores & tools:{B_RST} ' +
              ', '.join(missing_core + missing_engines))
    installed = []
    if missing_core:
        node.call('install_deps', names=missing_core)
        installed.extend(missing_core)
    if missing_engines:
        node.call('install_engines', names=missing_engines)
        installed.extend(missing_engines)
    rechecked = node.call('which', names=sorted(st['paths']))
    rechecked.update({n: p for n, p in getattr(node, 'overrides', {}).items() if n in st['paths'] and p})
    missing = [t for t in missing_core + missing_engines if not rechecked.get(t)]
    if missing:
        raise RuntimeError('Required tools unavailable: ' + ', '.join(missing))
    if hasattr(node, 'inv') and isinstance(node.inv, dict) and 'tools' in node.inv:
        node.inv['tools'].update(rechecked)
    return installed


def confirm_and_install_test_cores(nodes_with_labels, selected, auto_yes=False):
    engines = sorted({engine for p in PROFILES if p['id'] in selected and not (PANEL_NODES and p.get('raw')) for engine in profile_engines(p)})
    states = [(label, node, check_node_prerequisites(node, engines)) for label, node in nodes_with_labels]
    print(f'\n{B_LINE}')
    print(f'  {B_TITLE}◆ Tunnel Cores & Benchmark Prerequisites{B_RST}')
    print(B_LINE)
    for label, node, st in states:
        print(f'  {B_TITLE}[{label}]{B_RST}')
        for tool in list(CORE_TOOLS) + engines:
            p = st['paths'].get(tool)
            if p:
                print(f'    {B_ACCENT}•{B_RST} {tool:<10} : {B_OK}✓ Installed{B_RST} \033[2;37m({p}){B_RST}')
            else:
                print(f'    {B_ACCENT}•{B_RST} {tool:<10} : {B_WARN}✗ Not Installed (Required for test){B_RST}')
    print(B_LINE)
    abroad_entry = next(((l, n, s) for l, n, s in states if 'Abroad' in l or 'Foreign' in l or 'Local' in l), None)
    ordered = ([abroad_entry] + [x for x in states if x[0] != abroad_entry[0]]) if abroad_entry else states
    for label, node, st in ordered:
        if st['missing_core'] or st['missing_engines']:
            try:
                ensure_node_prerequisites(node, announce=True, state=st)
            except Exception as exc:
                print(f'  {B_WARN}⚠ Direct install warning on {label}: {exc}{B_RST}')
    if len(states) >= 2 and not PANEL_NODES:
        # ponytail: sync binaries bidirectionally so either peer can supply preinstalled tools
        for label, dst_node, _ in ordered:
            recheck = dst_node.call('which', names=engines)
            for eng in engines:
                if not recheck.get(eng):
                    for _, src_node, _ in ordered:
                        if src_node is dst_node:
                            continue
                        try:
                            if src_node.call('machine') != dst_node.call('machine'):
                                continue
                            b64 = src_node.call('get_binary', name=eng)
                            if b64:
                                p = dst_node.call('put_binary', name=eng, b64=b64)
                                print(f'  {B_OK}✓ Synced {eng} binary to {label}: {p}{B_RST}')
                                break
                        except Exception:
                            pass
            if hasattr(dst_node, 'inv') and isinstance(dst_node.inv, dict) and 'tools' in dst_node.inv:
                dst_node.inv['tools'].update(dst_node.call('which', names=sorted(set(CORE_TOOLS) | set(engines))))
    for label, node, _ in states:
        final_paths = node.call('which', names=engines + list(CORE_TOOLS))
        final_paths.update({n: p for n, p in getattr(node, 'overrides', {}).items() if n in engines and p})
        missing = [t for t in CORE_TOOLS if not final_paths.get(t)]
        if missing:
            raise RuntimeError(f'[{label}] Required tools unavailable: ' + ', '.join(missing))
        unavailable = [t for t in engines if not final_paths.get(t)]
        if unavailable:
            print(f'[{label}] Affected transports will show N/A: {", ".join(unavailable)}')
        ready = [k for k, v in final_paths.items() if v]
        print(f'  {B_OK}✓ [{label}] Ready cores:{B_RST} {", ".join(ready)}')
    print(B_LINE)
    return True


def match_iran_network(node, abroad_row, iran_rows):
    if abroad_row.get('kind') in OVERLAYS or abroad_row.get('managed_pair') or abroad_row.get('outer_remote'):
        iran_rows = [r for r in iran_rows if paired_network(r, abroad_row)]
        if len(iran_rows) == 1:
            return iran_rows[0], abroad_row
    else:
        iran_rows = [r for r in iran_rows if r.get('kind') not in OVERLAYS and not r.get('managed_pair')]
    abroad_ip = abroad_row['ip'].split('%')[0]
    source = ''
    try:
        source = node.call('default_source', dest=abroad_ip).split('%')[0]
    except Exception:
        source = ''
    iran_row = next((r for r in iran_rows if r['ip'].split('%')[0] == source and r['family'] == abroad_row['family']), None)
    if iran_row is None and abroad_row.get('prefix'):
        net = ipaddress.ip_network(f"{abroad_ip}/{abroad_row['prefix']}", strict=False)
        iran_row = next((r for r in iran_rows if r['family'] == abroad_row['family']
                         and ipaddress.ip_address(r['ip'].split('%')[0]) in net), None)
    if iran_row is None:
        iran_row = next((r for r in iran_rows if r['family'] == abroad_row['family']
                         and r.get('interface') == abroad_row.get('interface')), None)
    if iran_row is None or iran_row['family'] != abroad_row['family']:
        raise ValueError('Iran has no matching route source for selected abroad network')
    return iran_row, abroad_row


def endpoint(ip, port):
    return f'[{ip}]:{port}' if ':' in ip else f'{ip}:{port}'


def camouflage(value='microsoft.com:443'):
    host, sep, port = value.rpartition(':')
    if not sep or not host or any(c.isspace() for c in host) or '/' in host:
        raise ValueError('camouflage must be host:port')
    if not port.isdigit() or not 1 <= int(port) <= 65535:
        raise ValueError('camouflage port out of range')
    return host, int(port)


def iperf_result(doc, reverse=False, min_seconds=.5):
    if doc.get('error'):
        raise ValueError(doc['error'])
    end = doc.get('end', {})
    suffix = '_bidir_reverse' if reverse else ''
    recv = end.get('sum_received' + suffix, end.get('sum' + suffix, {}))
    sent = end.get('sum_sent' + suffix, {})
    if reverse and not recv:
        # iperf3 < 3.10 (Ubuntu 22.04) has no *_bidir_reverse sums; the reverse flow is the streams with
        # sender=false, and only then do the forward sums exclude it.
        rev = [s for s in end.get('streams', []) if not s.get('sender', {}).get('sender', True)]
        if rev:
            secs = max(s['receiver'].get('seconds') or 0 for s in rev)
            byts = sum(s['receiver'].get('bytes', 0) for s in rev)
            recv = dict(bytes=byts, seconds=secs, bits_per_second=byts * 8 / secs if secs > 0 else 0)
            sent = dict(retransmits=sum(s['sender'].get('retransmits') or 0 for s in rev))
    elif not reverse and end.get('streams') and 'sum_received_bidir_reverse' not in end:
        fwd = [s for s in end['streams'] if s.get('sender', {}).get('sender', True)]
        if fwd and len(fwd) < len(end['streams']):
            secs = max(s['receiver'].get('seconds') or 0 for s in fwd)
            byts = sum(s['receiver'].get('bytes', 0) for s in fwd)
            recv = dict(recv, bytes=byts, seconds=secs, bits_per_second=byts * 8 / secs if secs > 0 else 0)
    seconds = recv.get('seconds')
    if not isinstance(seconds, (int, float)) or not math.isfinite(seconds) or seconds < min_seconds:
        raise ValueError(f'iperf3 receiver duration {seconds!r}s is below {min_seconds:g}s')
    rate = recv.get('bits_per_second')
    if not isinstance(rate, (int, float)) or not math.isfinite(rate) or rate <= 0:
        raise ValueError('iperf3 returned no positive received throughput')
    def interval_rate(item):
        if 'sum_bidir_reverse' in item:  # iperf3 >= 3.10 already splits directions
            s = item.get('sum' + suffix, {})
            return None if not s or s.get('omitted') else s.get('bits_per_second', 0) / 1e6
        st = [s for s in item.get('streams', []) if s.get('sender', True) != reverse]
        if st and len(st) < len(item.get('streams', [])):  # old iperf3 bidir: split by direction
            return None if st[0].get('omitted') else sum(s.get('bits_per_second', 0) for s in st) / 1e6
        s = item.get('sum' + suffix, {})
        return None if not s or s.get('omitted') else s.get('bits_per_second', 0) / 1e6
    intervals = [v for item in doc.get('intervals', []) for v in [interval_rate(item)] if v is not None]
    return dict(mbps=rate / 1e6, retransmits=sent.get('retransmits'),
                bytes_received=recv.get('bytes', 0), interval_mbps=intervals,
                jitter_ms=recv.get('jitter_ms'), loss_percent=recv.get('lost_percent'),
                cpu=end.get('cpu_utilization_percent', {}))


def rank_key(result, objective='balance-speed'):
    if result.get('status') not in ('ok', 'partial'):
        return (0,)
    s = result.get('summary') or {}

    def metric(name, default=None):
        value = s.get(name)
        return value if type(value) in (int, float) and math.isfinite(value) and value >= 0 else default

    up, down = metric('up_mbps', 0), metric('down_mbps', 0)
    if max(up, down) <= 0:
        return (0,)
    group = 2 if result['status'] == 'ok' else 1
    if objective == 'ultra-speed':
        return (group, down)
    score = result.get('stability_score')
    if score is None:
        score = stability_score(result)
    if objective == 'balance-speed':
        return (group, down, score)
    latency = metric('loaded_rtt_p95_ms') or metric('rtt_p95_ms')
    if not latency:
        return (0,)
    stability = metric('stability')
    cv = metric('throughput_cv')
    consistency = (stability or 0, -cv if cv is not None else -math.inf)
    if objective == 'gaming':
        return (group, -latency, score, *consistency)
    if stability is None or not 0 < stability <= 1:
        return (0,)
    return (group, *consistency, -latency)


def summarize(runs, latency, loaded, rounds):
    good = [r for r in runs if r['status'] == 'ok']
    rates = {d: [r['mbps'] for r in good if r['direction'] == d] for d in ('up', 'down')}
    if not all(rates.values()) or not latency:
        return None
    variations = []
    floors = []
    for direction in rates:
        samples = [v for r in good if r['direction'] == direction for v in r.get('interval_mbps', [])]
        samples = samples or rates[direction]
        mean = statistics.mean(samples)
        variations.append(statistics.pstdev(samples) / mean if mean else float('inf'))
        floors.append(percentile(samples, .10))
    return dict(up_mbps=statistics.median(rates['up']), down_mbps=statistics.median(rates['down']),
                stability=len(good) / (2 * rounds), throughput_cv=max(variations),
                floor_mbps=min(floors), rtt_p50_ms=statistics.median(latency),
                rtt_p95_ms=percentile(latency, .95),
                rtt_spread_ms=percentile(latency, .95) - statistics.median(latency),
                loaded_rtt_p95_ms=percentile(loaded, .95) if loaded else None,
                retransmits=sum(r.get('retransmits') or 0 for r in good))


def summarize_side(runs, udp_runs, direction, rounds):
    side_runs = [r for r in runs if r.get('direction') == direction]
    ok_runs = [r for r in side_runs if r.get('status') == 'ok']
    fail_runs = [r for r in side_runs if r.get('status') != 'ok']
    udp_side = [r for r in udp_runs if r.get('direction') == direction and r.get('status') == 'ok']
    if not ok_runs:
        err = next((r.get('error') for r in fail_runs if r.get('error')), 'no successful transfer')
        return dict(direction='Iran -> Abroad' if direction == 'up' else 'Abroad -> Iran',
                    status='failed', mbps=0.0, floor_mbps=0.0, cv=float('inf'),
                    retransmits=0, rounds_ok=0, rounds_total=rounds, reason=err)
    rates = [r['mbps'] for r in ok_runs]
    samples = [v for r in ok_runs for v in r.get('interval_mbps', [])] or rates
    mean = statistics.mean(samples)
    out = dict(direction='Iran -> Abroad' if direction == 'up' else 'Abroad -> Iran',
               status='ok' if len(ok_runs) == rounds else 'partial',
               mbps=statistics.median(rates), floor_mbps=percentile(samples, .10), peak_mbps=max(samples),
               cv=statistics.pstdev(samples) / mean if mean else float('inf'),
               retransmits=sum(r.get('retransmits') or 0 for r in ok_runs),
               rounds_ok=len(ok_runs), rounds_total=rounds)
    if udp_side:
        out.update(udp_mbps=statistics.median([r['mbps'] for r in udp_side]),
                   udp_jitter_ms=max((r.get('jitter_ms') or 0.0) for r in udp_side),
                   udp_loss_percent=max((r.get('loss_percent') or 0.0) for r in udp_side))
    if fail_runs:
        out['reason'] = next((r.get('error') for r in fail_runs if r.get('error')), 'partial failure')
    return out


def summarize_directions(runs, udp_runs, latency, loaded, rounds, expected=None):
    def short_reason(text, limit=120):
        text = (text or '').strip()
        if text.startswith('{'):
            try:
                err = json.loads(text).get('error')
                if err:
                    text = str(err)
            except ValueError:
                pass
        return ' '.join(text.split())[:limit]
    if expected:
        side = summarize_side(runs, udp_runs, expected, rounds)
        other = dict(status='not-applicable')
        direct, reverse = (side, other) if expected == 'up' else (other, side)
        summary = None if side['status'] == 'failed' else dict(
            up_mbps=direct.get('mbps', 0), down_mbps=reverse.get('mbps', 0),
            stability=side['rounds_ok'] / rounds, throughput_cv=side['cv'], floor_mbps=side['floor_mbps'],
            rtt_p50_ms=statistics.median(latency) if latency else 0,
            rtt_p95_ms=percentile(latency, .95) if latency else 0,
            loaded_rtt_p95_ms=percentile(loaded, .95) if loaded else None,
            retransmits=side['retransmits'])
        return dict(status=side['status'], direct=direct, reverse=reverse, summary=summary, reason=short_reason(side.get('reason', ''), 120))
    direct = summarize_side(runs, udp_runs, 'up', rounds)
    reverse = summarize_side(runs, udp_runs, 'down', rounds)
    full = summarize(runs, latency, loaded, rounds)
    if full and direct['status'] == 'ok' and reverse['status'] == 'ok':
        return dict(status='ok', direct=direct, reverse=reverse, summary=full, reason='')
    if direct['status'] != 'failed' or reverse['status'] != 'failed':
        good = [r for r in runs if r.get('status') == 'ok']
        summary = dict(
            up_mbps=direct['mbps'],
            down_mbps=reverse['mbps'],
            stability=len(good) / max(1, 2 * rounds),
            throughput_cv=max(v for v in (direct['cv'], reverse['cv']) if math.isfinite(v)) if any(math.isfinite(v) for v in (direct['cv'], reverse['cv'])) else float('inf'),
            floor_mbps=min(v for v in (direct['floor_mbps'], reverse['floor_mbps']) if v > 0) if any(v > 0 for v in (direct['floor_mbps'], reverse['floor_mbps'])) else 0.0,
            rtt_p50_ms=statistics.median(latency) if latency else 0.0,
            rtt_p95_ms=percentile(latency, .95) if latency else 0.0,
            rtt_spread_ms=(percentile(latency, .95) - statistics.median(latency)) if latency else 0.0,
            loaded_rtt_p95_ms=percentile(loaded, .95) if loaded else None,
            retransmits=direct['retransmits'] + reverse['retransmits'],
        )
        reasons = []
        if direct.get('reason'):
            reasons.append('direct: ' + short_reason(direct['reason'], 120))
        if reverse.get('reason'):
            reasons.append('reverse: ' + short_reason(reverse['reason'], 120))
        return dict(status='partial', direct=direct, reverse=reverse, summary=summary,
                    reason='; '.join(reasons) or 'one direction incomplete')
    reasons = [lbl + ': ' + short_reason(side.get('reason', 'failed'), 100)
               for lbl, side in (('direct', direct), ('reverse', reverse)) if side.get('reason')]
    return dict(status='failed', direct=direct, reverse=reverse, summary=None,
                reason='; '.join(reasons) or 'both directions failed')


def configs(p, server_ip, client_ip, tunnel, entry, backend, token,
            cert, key, cert_pem, ca, streams=4, pool=48, objective='balance-speed', mtu=1200,
            udp=False, echo_entry=None, echo_backend=None):
    loop = '::1' if ':' in server_ip else '127.0.0.1'
    tuning = OBJECTIVES[objective]
    pairs = [(entry, backend)] + ([(echo_entry, echo_backend)] if echo_entry else [])
    bind_host = '::' if ':' in server_ip else '0.0.0.0'

    # === GOST v3 ===
    if p['engine'] == 'gost':
        tr = p['transport']
        direction = p.get('direction', 'direct')
        if tr == 'relay+dtls':
            local_udp, peer_udp = p['reliable_ports']
            kcp = 'kcp.key=' + token + '&kcp.crypt=none&kcp.mtu=1000&kcp.nocomp=true&kcp.mode=fast&kcp.sndwnd=256&kcp.rcvwnd=256'
            dtls = 'mtu=1200&flightInterval=1000ms'
            s_cmd = (f"/usr/local/bin/gost -L 'udp+dtls://{bind_host}:{tunnel}/{loop}:{peer_udp}?certFile={cert}&keyFile={key}&{dtls}'"
                     f" -F 'forward+udp://{loop}:{peer_udp}' &\n"
                     "bridge=$!\ntrap 'kill \"$bridge\" 2>/dev/null; wait \"$bridge\" 2>/dev/null' EXIT\n"
                     "trap 'exit 143' TERM INT\n"
                     f"/usr/local/bin/gost -L 'relay+kcp://admin:{token}@{loop}:{peer_udp}?bind={'true' if direction == 'reverse' else 'false'}&{kcp}'\n")
            prefix = 'rtcp' if direction == 'reverse' else 'tcp'
            entries = ' '.join(f"-L '{prefix}://{loop}:{left}/{loop}:{right}'" for left, right in pairs)
            c_cmd = (f"/usr/local/bin/gost -L 'udp://{loop}:{local_udp}/{loop}:{peer_udp}?keepalive=true&ttl=120s&readBufferSize=65535'"
                     f" -F 'forward+dtls://{server_ip}:{tunnel}?noverify=true&{dtls}' &\n"
                     "bridge=$!\ntrap 'kill \"$bridge\" 2>/dev/null; wait \"$bridge\" 2>/dev/null' EXIT\n"
                     "trap 'exit 143' TERM INT\n"
                     f"/usr/local/bin/gost {entries} -F 'relay+kcp://admin:{token}@{loop}:{local_udp}?{kcp}'\n")
            return s_cmd, c_cmd
        dq = '&mtu=1200&flightInterval=1000ms' if tr.endswith('dtls') else ''  # gost dtls rejects zero MTU/flight interval
        if direction == 'reverse':
            s_cmd = f"exec /usr/local/bin/gost -L '{tr}://admin:{token}@{bind_host}:{tunnel}?bind=true{dq}'\n"
            extra_echo = f" -L 'rtcp://{loop}:{echo_entry}/{loop}:{echo_backend}'" if echo_entry else ""
            c_cmd = f"exec /usr/local/bin/gost -L 'rtcp://{loop}:{entry}/{loop}:{backend}'{extra_echo} -F '{tr}://admin:{token}@{server_ip}:{tunnel}?noverify=true{dq}'\n"
        else:
            s_cmd = f"exec /usr/local/bin/gost -L '{tr}://admin:{token}@{bind_host}:{tunnel}{('?' + dq[1:]) if dq else ''}'\n"
            extra_echo = f" -L 'tcp://{loop}:{echo_entry}/{loop}:{echo_backend}'" if echo_entry else ""
            c_cmd = f"exec /usr/local/bin/gost -L 'tcp://{loop}:{entry}/{loop}:{backend}'{extra_echo} -F '{tr}://admin:{token}@{server_ip}:{tunnel}?noverify=true{dq}'\n"
        return s_cmd, c_cmd

    # === Kariz Native Binary ===
    if p['engine'] == 'kariz':
        tr = p['transport']
        direction = p.get('direction', 'direct')
        k_token = (token * 3)[:24]
        if direction == 'reverse':
            forwards = f'[[forward]]\nlisten = "{loop}:{entry}"\ntarget = "{loop}:{backend}"\n'
            if echo_entry:
                forwards += f'[[forward]]\nlisten = "{loop}:{echo_entry}"\ntarget = "{loop}:{echo_backend}"\n'
            server = (f'role = "entry"\nmode = "reverse"\nprofile = "ultraspeed"\n'
                      f'[tunnel]\ntransport = "{tr}"\nlisten = "{bind_host}:{tunnel}"\ntoken = "{k_token}"\n'
                      f'[log]\nlevel = "warn"\n' + forwards)
            client = (f'role = "exit"\nmode = "reverse"\nprofile = "ultraspeed"\n'
                      f'[tunnel]\ntransport = "{tr}"\nremote = "{server_ip}:{tunnel}"\ntoken = "{k_token}"\n'
                      f'[log]\nlevel = "warn"\n')
        else:
            forwards = f'[[forward]]\nlisten = "{loop}:{entry}"\ntarget = "{loop}:{backend}"\n'
            if echo_entry:
                forwards += f'[[forward]]\nlisten = "{loop}:{echo_entry}"\ntarget = "{loop}:{echo_backend}"\n'
            server = (f'role = "exit"\nmode = "direct"\nprofile = "ultraspeed"\n'
                      f'[tunnel]\ntransport = "{tr}"\nlisten = "{bind_host}:{tunnel}"\ntoken = "{k_token}"\n'
                      f'[log]\nlevel = "warn"\n')
            client = (f'role = "entry"\nmode = "direct"\nprofile = "ultraspeed"\n'
                      f'[tunnel]\ntransport = "{tr}"\nremote = "{server_ip}:{tunnel}"\ntoken = "{k_token}"\n'
                      f'[log]\nlevel = "warn"\n' + forwards)
        if tr == 'wss':
            server += f'\n[tunnel.tls]\ncert = "{cert}"\nkey = "{key}"\n'
            pin = hashlib.sha256(ssl.PEM_cert_to_DER_cert(cert_pem)).hexdigest()
            client += f'\n[tunnel.tls]\nsni = "tunnel-bench.local"\npin_sha256 = "{pin}"\n'
        return server, client

    # === Rathole ===
    if p['engine'] == 'rathole':
        tr = p['transport']
        direction = p.get('direction', 'reverse')
        t_srv = f'[server.transport]\ntype = "{tr}"\n' if tr != 'tcp' else ''
        t_cli = f'[client.transport]\ntype = "{tr}"\n' if tr != 'tcp' else ''
        if tr == 'noise':
            priv = "6Sc9u36eMajfoiio18E/7RA371W4BQn9ceZYB46mIsU="
            pub = "KJnsYfTzC+55tkRP1d5klfBunPZluDxhPLVRv6U+cjw="
            t_srv += f'[server.transport.noise]\nlocal_private_key = "{priv}"\n'
            t_cli += f'[client.transport.noise]\nremote_public_key = "{pub}"\n'
        if tr == 'websocket':
            t_srv += '[server.transport.websocket]\ntls = false\n'
            t_cli += '[client.transport.websocket]\ntls = false\n'
        if tr == 'tls':
            t_srv += f'[server.transport.tls]\npkcs12 = "{key}.p12"\npkcs12_password = "{token}"\n'
            t_cli += f'[client.transport.tls]\nhostname = "tunnel-bench.local"\ntrusted_root = "{ca or cert}"\n'
        if direction == 'reverse':
            server = (f'[server]\nbind_addr = "{bind_host}:{tunnel}"\n' + t_srv +
                      f'[server.services.iperf]\ntoken = "{token}"\nbind_addr = "{loop}:{entry}"\n')
            client = (f'[client]\nremote_addr = "{server_ip}:{tunnel}"\n' + t_cli +
                      f'[client.services.iperf]\ntoken = "{token}"\nlocal_addr = "{loop}:{backend}"\n')
            if echo_entry:
                server += f'[server.services.echo]\ntoken = "{token}"\nbind_addr = "{loop}:{echo_entry}"\n'
                client += f'[client.services.echo]\ntoken = "{token}"\nlocal_addr = "{loop}:{echo_backend}"\n'
        else:
            server = (f'[server]\nbind_addr = "{bind_host}:{tunnel}"\n' + t_srv +
                      f'[server.services.iperf]\ntoken = "{token}"\nbind_addr = "{loop}:{entry}"\n')
            client = (f'[client]\nremote_addr = "{server_ip}:{tunnel}"\n' + t_cli +
                      f'[client.services.iperf]\ntoken = "{token}"\nlocal_addr = "{loop}:{backend}"\n')
            if echo_entry:
                server += f'[server.services.echo]\ntoken = "{token}"\nbind_addr = "{loop}:{echo_entry}"\n'
                client += f'[client.services.echo]\ntoken = "{token}"\nlocal_addr = "{loop}:{echo_backend}"\n'
        return server, client

    # === Backhaul ===
    if p['engine'] == 'backhaul':
        tr = p['transport']
        mappings = [f'127.0.0.1:{left}=127.0.0.1:{right}' for left, right in pairs]
        server = (f'[server]\nbind_addr = "{endpoint(server_ip, tunnel)}"\n'
                  f'transport = "{tr}"\ntoken = "{token}"\n'
                  f'channel_size = 2048\nkeepalive = 60\nnodelay = true\nheartbeat = 20\n'
                  f'ports = {json.dumps(mappings)}\n')
        client = (f'[client]\nremote_addr = "{endpoint(server_ip, tunnel)}"\n'
                  f'transport = "{tr}"\ntoken = "{token}"\n'
                  f'connection_pool = {min(pool, 48)}\n'
                  f'nodelay = true\nkeepalive = 60\nretry_interval = 1\n')
        server += 'skip_optz = true\n'
        if tr in ('wss', 'wssmux'):
            server += f'tls_cert = {json.dumps(cert)}\ntls_key = {json.dumps(key)}\n'
        return server, client

    if p['engine'] == 'native':
        return f'# Native {server_ip}', f'# Native {client_ip}'
    if p['engine'] == 'backpack':
        common = (f'transport = {json.dumps(p["transport"])}\ntoken = {json.dumps(token)}\n'
                  'skip_optz = true\nlog_level = "warn"\nnodelay = true\nkeepalive = 60\n'
                  f'mux_con = {tuning["mux"]}\nmux_version = 2\nmux_framesize = 32768\n'
                  'mux_recievebuffer = 16777216\nmux_streambuffer = 1048576\n')
        if p['transport'] in ('kcp', 'pck', 'xdi'):
            common += (f'kcp_mtu = {mtu}\nkcp_interval = {tuning["tick"]}\nkcp_resend = 2\n'
                       f'kcp_nodelay = 1\nkcp_nocongestion = 0\nkcp_sndwnd = {tuning["window"]}\n'
                       f'kcp_rcvwnd = {tuning["window"]}\nkcp_acknodelay = true\n'
                       f'kcp_datashards = {10 if tuning["fec"] else 0}\nkcp_parityshards = {tuning["fec"]}\n')
        mappings = [endpoint(loop, e)+'='+endpoint(loop, b) for e, b in pairs]
        bind_host = '::' if ':' in server_ip else '0.0.0.0'
        server = ('[server]\n' + common + f'bind_addr = {json.dumps(endpoint(bind_host, tunnel))}\n'
                  f'ports = {json.dumps(mappings)}\naccept_udp = {str(udp).lower()}\n'
                  'channel_size = 2048\nheartbeat = 20\nweb_port = 0\n'
                  + (f'tls_cert = {json.dumps(cert)}\ntls_key = {json.dumps(key)}\n'
                     if p['transport'] in ('wss', 'wssmux', 'quic') else ''))
        client = ('[client]\n' + common + f'remote_addr = {json.dumps(endpoint(server_ip, tunnel))}\n'
                  + (f'local_addr = {json.dumps(client_ip)}\n' if p['transport'] == 'stealth' else '')
                  + f'connection_pool = {pool}\nretry_interval = 1\n'
                  'dial_timeout = 5\n')
        return server, client
    if p['engine'] == 'sing-box':
        transport = p['transport']
        tls_server = dict(enabled=True, min_version='1.3', certificate_path=cert, key_path=key)
        # ponytail: match cli.py DPI-resistant TLS (no .local SNI, Chrome uTLS on TCP)
        tls_client = dict(enabled=True, min_version='1.3', insecure=True)
        if transport not in ('hysteria2', 'tuic'):
            tls_client['utls'] = dict(enabled=True, fingerprint='chrome')
        bind_host = '::' if ':' in server_ip else '0.0.0.0'
        inbound = dict(type='trojan', tag='tunnel', listen=bind_host, listen_port=tunnel,
                       users=[dict(password=token)], tls=tls_server)
        outbound = dict(type='trojan', tag='tunnel', server=server_ip, server_port=tunnel,
                        password=token, tls=tls_client, inet4_bind_address=client_ip) if ':' not in client_ip else dict(
                            type='trojan', tag='tunnel', server=server_ip, server_port=tunnel,
                            password=token, tls=tls_client, inet6_bind_address=client_ip)
        if transport == 'hysteria2':
            inbound['type'] = outbound['type'] = 'hysteria2'
        elif transport == 'tuic':
            uid = '8adf7897-c5b8-4cd9-aa85-e8f54b333fb5'
            inbound.update(type='tuic', users=[dict(uuid=uid, password=token)])
            outbound.pop('password')
            outbound.update(type='tuic', uuid=uid, password=token, congestion_control='bbr')
        elif transport == 'reality':
            host, port = camouflage(p.get('camouflage', 'microsoft.com:443'))
            private = hashlib.sha256(('reality:' + token).encode()).digest()
            public = subprocess.run(['openssl', 'pkey', '-inform', 'DER', '-pubout', '-outform', 'DER'],
                                    input=bytes.fromhex('302e020100300506032b656e04220420') + private,
                                    capture_output=True, check=True).stdout[-32:]
            encode = lambda key: base64.urlsafe_b64encode(key).decode().rstrip('=')
            sid = hashlib.sha256(('sid:' + token).encode()).hexdigest()[:16]
            uid = '8adf7897-c5b8-4cd9-aa85-e8f54b333fb5'
            inbound.update(type='vless', users=[dict(uuid=uid)], tls=dict(enabled=True, server_name=host,
                reality=dict(enabled=True, handshake=dict(server=host, server_port=int(port)),
                             private_key=encode(private), short_id=[sid])))
            outbound.pop('password')
            outbound.update(type='vless', uuid=uid, tls=dict(enabled=True, server_name=host,
                utls=dict(enabled=True, fingerprint='chrome'),
                reality=dict(enabled=True, public_key=encode(public), short_id=sid)))
        elif transport:
            tr = dict(type=transport)
            if transport in ('ws', 'httpupgrade', 'http'):
                tr['path'] = '/bench'
            if transport == 'grpc':
                tr['service_name'] = 'bench'
            inbound['transport'] = outbound['transport'] = tr
            if transport == 'httpupgrade':
                # ponytail: keep HTTPUpgrade; VLESS handles fragmented request headers.
                uid = '8adf7897-c5b8-4cd9-aa85-e8f54b333fb5'
                inbound.update(type='vless', users=[dict(uuid=uid)])
                outbound.update(type='vless', uuid=uid)
                outbound.pop('password', None)
                tls_server['alpn'] = tls_client['alpn'] = ['http/1.1']
        if p.get('mux'):
            inbound['multiplex'] = dict(enabled=True)
            outbound['multiplex'] = dict(enabled=True, protocol=p['mux'], max_connections=tuning['mux'],
                                         min_streams=1, max_streams=max(16, streams))
        inbounds, outbounds = [inbound], [outbound]
        if transport == 'shadowtls':
            host, hp = camouflage(p.get('camouflage', 'microsoft.com:443'))
            password = base64.b64encode(hashlib.sha256(token.encode()).digest()[:16]).decode()
            ss = dict(type='shadowsocks', tag='tunnel', method='2022-blake3-aes-128-gcm', password=password,
                      multiplex=dict(enabled=True))
            inbounds = [dict(type='shadowtls', tag='cover', listen=bind_host, listen_port=tunnel, version=3,
                            users=[dict(name='bench', password=token)], handshake=dict(server=host, server_port=int(hp)),
                            strict_mode=True, detour='tunnel'), ss]
            outbounds = [dict(ss, server=server_ip, server_port=tunnel, detour='cover', multiplex=dict(enabled=True, protocol='smux')),
                         dict(type='shadowtls', tag='cover', server=server_ip, server_port=tunnel, version=3,
                              password=token, tls=dict(enabled=True, server_name=host, insecure=True))]
        # Restrict remote tunnel to this test's loopback iperf3, never a general relay.
        server = dict(log=dict(level='warn'), inbounds=inbounds,
                      outbounds=[dict(type='direct', tag='backend')],
                      route=dict(rules=[dict(inbound=['tunnel'], ip_cidr=[loop + ('/128' if ':' in loop else '/32')],
                                             port=[b for e, b in pairs], action='route', outbound='backend'),
                                        dict(inbound=['tunnel'], action='reject')], final='backend'))
        client = dict(log=dict(level='warn'),
                      inbounds=[dict(type='direct', tag='entry'+str(e), listen=loop, listen_port=e,
                                     override_address=loop, override_port=b) for e, b in pairs],
                      outbounds=outbounds, route=dict(final='tunnel'))
        return server, client
    if p['engine'] == 'tuntunnel-core':
        direction = p.get('direction', 'direct')
        tr = p['transport']
        auth = base64.b64encode(hashlib.sha256(('tuntunnel-core:' + token).encode()).digest()).decode()
        maps = [dict(entry=endpoint(loop, e), target=endpoint(loop, b),
                     network='both' if udp and e == entry else 'tcp') for e, b in pairs]
        pool_sz = pool if ('mux' in tr or tr == 'quantum') else 0
        extra = {}
        if tr in ('httpmux', 'httpsmux'):
            pm = tuning.get('pad_max', 32)
            extra.update(mimic_domain='www.cloudflare.com', mimic_path='/cdn-cgi/trace',
                         pad_min=8 if pm > 0 else 0, pad_max=pm)
        if tr == 'quantum':
            extra.update(quantum_size=tuning.get('quantum_size', 16384),
                         quantum_flush_ms=tuning.get('quantum_flush_ms', 1))
        server = dict(listen=endpoint(server_ip, tunnel), connect=False, mode=direction,
                      transport=tr, pool=pool_sz, token=auth, maps=maps, **extra)
        client = dict(peer=endpoint(server_ip, tunnel), connect=True, mode=direction,
                      transport=tr, pool=pool_sz, token=auth, maps=maps, **extra)
        if tr in ('wss', 'wssmux', 'httpsmux', 'quantum'):
            server['cert'], server['key'] = cert, key
            der = base64.b64decode(''.join(ln for ln in cert_pem.splitlines() if not ln.startswith('-----')))
            client['pin'] = hashlib.sha256(der).hexdigest()
        return server, client
    tr = p['transport']
    real = tr.startswith('reality')
    tr = {'reality': 'tcp', 'reality-grpc': 'grpc', 'reality-xhttp': 'xhttp'}.get(tr, tr)
    security = 'reality' if real else 'none' if tr == 'kcp' else 'tls'
    ss = dict(network=tr, security=security)
    cs = dict(network=tr, security=security)
    if real:
        host, hp = camouflage(p.get('camouflage', 'microsoft.com:443'))
        priv = hashlib.sha256(('reality:' + token).encode()).digest()
        der = bytes.fromhex('302e020100300506032b656e04220420') + priv
        pub = subprocess.run(['openssl', 'pkey', '-inform', 'DER', '-pubout', '-outform', 'DER'],
                             input=der, capture_output=True, check=True).stdout[-32:]
        enc = lambda v: base64.urlsafe_b64encode(v).decode().rstrip('=')
        sid = hashlib.sha256(('sid:' + token).encode()).hexdigest()[:16]
        ss['realitySettings'] = dict(dest=p.get('camouflage', 'microsoft.com:443'), serverNames=[host],
                                     privateKey=enc(priv), shortIds=[sid])
        cs['realitySettings'] = dict(serverName=host, fingerprint='chrome', publicKey=enc(pub), shortId=sid)
        if tr in ('grpc', 'xhttp'):
            k, v = ('grpcSettings', dict(serviceName='bench')) if tr == 'grpc' else ('xhttpSettings', dict(path='/bench', mode='auto'))
            ss[k] = cs[k] = v
    elif security == 'tls':
        ss['tlsSettings'] = dict(minVersion='1.3', certificates=[dict(certificateFile=cert, keyFile=key)])
        # ponytail: match cli.py DPI-resistant TLS (no .local SNI, pin cert SHA-256 + Chrome uTLS)
        der = base64.b64decode(''.join(ln for ln in cert_pem.splitlines() if not ln.startswith('-----')))
        cs['tlsSettings'] = dict(minVersion='1.3', pinnedPeerCertSha256=hashlib.sha256(der).hexdigest(), fingerprint='chrome')
        key_, val_ = {'xhttp': ('xhttpSettings', dict(path='/bench', mode='auto')),
                      'ws': ('wsSettings', dict(path='/bench')),
                      'grpc': ('grpcSettings', dict(serviceName='bench'))}[tr]
        ss[key_] = cs[key_] = val_
    else:
        kcp = dict(mtu=mtu, tti=tuning['tick'], uplinkCapacity=100, downlinkCapacity=100,
                   congestion=True, readBufferSize=16, writeBufferSize=16,
                   seed=token, header=dict(type='none'))
        ss['kcpSettings'] = cs['kcpSettings'] = kcp
    # Xray's built-in sendThrough binds source; no routing edits or helper relay.
    protocol = 'vless' if security in ('tls', 'reality') else 'vmess'
    user = dict(id=token)
    if protocol == 'vless':
        user['encryption'] = 'none'  # TLS remains mandatory and enabled.
    else:
        user['security'] = p.get('cipher', 'auto')
    inbound_settings = dict(clients=[dict(id=token)])
    if protocol == 'vless':
        inbound_settings['decryption'] = 'none'
    bind_host = '::' if ':' in server_ip else '0.0.0.0'
    server = dict(log=dict(loglevel='warning'),
                  inbounds=[dict(tag='tunnel', listen=bind_host, port=tunnel, protocol=protocol,
                                 settings=inbound_settings, streamSettings=ss)],
                  outbounds=[dict(tag='backend'+str(b), protocol='freedom', settings=dict(
                      redirect=endpoint(loop, b), finalRules=[dict(
                          action='allow', network='tcp,udp', ip=[loop], port=str(b))])) for e, b in pairs],
                  routing=dict(rules=[dict(type='field', port=str(b), outboundTag='backend'+str(b)) for e, b in pairs]))
    client = dict(log=dict(loglevel='warning'),
                  inbounds=[dict(tag='entry'+str(e), listen=loop, port=e, protocol='dokodemo-door',
                                 settings=dict(address=loop, port=b, network='tcp,udp')) for e, b in pairs],
                  outbounds=[dict(protocol=protocol, tag='tunnel', sendThrough=client_ip,
                                  settings=dict(vnext=[dict(address=server_ip, port=tunnel, users=[user])]),
                                  streamSettings=cs)])
    return server, client


# ponytail: one persistent stdio agent per host; EOF kills only its own child groups/files.
BOARD_UI = r"""
def draw_bench_board(out, shown, line=None, live=None, rows=None):
    import os, math
    tty = out.isatty() and os.environ.get('TERM') != 'dumb'
    if not tty:
        if line:
            print(line, file=out)
            if rows:
                for item in rows:
                    print(item, file=out)
        out.flush()
        return 0
    if shown:
        out.write(f'\r\033[{shown}A\033[J')
    if line and not rows:
        print(line, file=out)
    try:
        width, height = os.get_terminal_size(out.fileno())
    except OSError:
        width, height = 80, 24
    if not width or not height:
        width, height = 80, 24
    if not rows:
        if live:
            print(live[:width-1], file=out)
        out.flush()
        return int(bool(live))
    top, header, separator, *body, bottom = rows
    total = len(body)
    limit = max(1, height - 7)
    cols = min(4, max(1, (width + 2) // 42))
    wide = total <= limit and max(map(len, rows)) < width
    capacity = limit * cols
    pages = max(1, math.ceil(total / capacity))
    pending = next((i for i,r in enumerate(body) if 'TESTING' in r or 'QUEUED' in r), max(0,total-1))
    page = pending // capacity
    if line and line.startswith('Connection catalog'):
        live, line, page = line, None, 0
    size = max(1,(width-1-3*(cols-1)) // cols)
    speed = 'UPLOAD' in header
    def cell(r):
        p = [s.strip() for s in r.split('|')]
        if len(p)<7:
            return r[:size]
        num, name = p[1:3]
        up, dn, status = (p[5],p[6],p[4]) if 'RTT p95' in header else p[4:7]
        status = {'TESTING':'..','QUEUED':'Q','PARTIAL':'PART'}.get(status,status)
        if speed:
            def rate(v):
                v = v.replace(' Mbps','')
                return str(round(float(v))) if len(v)>5 and v.replace('.','',1).isdigit() else v
            pair = f'{rate(up)}/{rate(dn)}'
        else:
            pair = up
        ping = p[7].replace(' ms','') if len(p)>8 else '-'
        score = p[8].split('/')[0] if len(p)>9 else '-'
        if num == '#':
            pair, status, ping, score = ('UP/DN' if speed else 'MODE'), 'ST', 'RTT', 'S'
        tail = f'{pair:>{11 if speed else 4}} {status:<4} {ping:>5} {score:>2}'
        room = size-5-len(tail)
        if size < 36:
            tail = f'{pair} {status}'
            room = max(1,size-5-len(tail))
        if len(name)>room and room>2:
            name = name[:room//2]+'~'+name[-max(1,room-room//2-1):]
        return f'{num:>3} {name[:room]:<{room}} {tail}'[:size]
    for index in range(pages) if line else (page,):
        start = index*capacity
        chunk = body[start:start+capacity]
        visible = [(line if not index else 'Continued') if line else live or '']
        if wide:
            visible += rows
        else:
            ch = ' | '.join([cell(header)]*cols)
            rule = '-'*len(ch)
            visible.extend((rule,ch,rule))
            cells = list(map(cell,chunk))
            per = math.ceil(len(cells)/cols)
            for i in range(per):
                visible.append(' | '.join(cells[i::per]))
            visible.append(rule)
        if pages>1:
            visible.append(f'Table {index+1}/{pages} · {start+1}-{start+len(chunk)}/{total} transports')
        if not line and len(visible)>=height:
            visible = ([visible[0]] + visible[4:4+limit])[:max(0,height-1)]
        for item in visible:
            print(item[:max(1,width-1)], file=out)
    out.flush()
    return 0 if line else len(visible)
"""
_board_ui = {}
exec(BOARD_UI, _board_ui)
draw_bench_board = _board_ui['draw_bench_board']


AGENT = r'''
# @BOARD_UI@
import atexit, base64, hashlib, json, os, pathlib, platform, secrets, shutil, signal, socket, statistics
import subprocess, sys, tarfile, tempfile, time, threading, urllib.request, zipfile, zlib, queue
signal.signal(signal.SIGINT, signal.SIG_IGN)
signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))
root = pathlib.Path(tempfile.mkdtemp(prefix="tunnel-bench-"))
os.chmod(root, 0o700)
children = {}
meters = {}
measurements = {}
installed_files = set()
installed_links = set()
ENGINE_TOOLS = ('backpack', 'sing-box', 'xray', 'kariz', 'gost', 'rathole', 'backhaul')

def usage(names):
    cpu = 0; rss = 0
    for name in names:
        p = children.get(name)
        if not p: continue
        try:
            fields = pathlib.Path('/proc/%d/stat' % p.pid).read_text().rsplit(')', 1)[1].split()
            cpu += (int(fields[11]) + int(fields[12])) / os.sysconf('SC_CLK_TCK')
            rss += int(fields[21]) * os.sysconf('SC_PAGE_SIZE')
        except (OSError, ValueError, IndexError): pass
    return cpu, rss

def stop(name):
    job = measurements.pop(name, None)
    if job: job['done'].set()
    p = children.get(name)
    if not p: return
    try:
        os.killpg(p.pid, signal.SIGTERM)
        p.wait(timeout=4)
    except (ProcessLookupError, subprocess.TimeoutExpired):
        try: os.killpg(p.pid, signal.SIGKILL)
        except ProcessLookupError: pass
        p.wait()
    try: os.killpg(p.pid, signal.SIGKILL)
    except ProcessLookupError: pass
    children.pop(name, None)

def cleanup():
    signal.signal(signal.SIGTERM, signal.SIG_IGN)
    for m in meters.values(): m['stop'].set()
    for job in measurements.values(): job['done'].set()
    for p in children.values():
        try: os.killpg(p.pid, signal.SIGTERM)
        except ProcessLookupError: pass
    for name in list(children): stop(name)
    for name in list(installed_links):
        try: run(['ip', 'link', 'del', 'dev', name], timeout=5)
        except Exception: pass
    for fp in list(installed_files):
        try:
            if os.path.exists(fp): os.remove(fp)
        except OSError: pass
    shutil.rmtree(root, ignore_errors=True)
atexit.register(cleanup)

def run(argv, timeout=20):
    link = None
    if pathlib.Path(argv[0]).name == 'ip' and len(argv) > 3:
        if argv[1:3] == ['tunnel', 'add']: link = argv[3]
        elif argv[1:3] == ['link', 'add']: link = argv[4] if argv[3] == 'name' else argv[3]
    if link and pathlib.Path('/sys/class/net', link).exists(): link = None
    env = dict(os.environ, DEBIAN_FRONTEND="noninteractive")
    p = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, start_new_session=True, env=env, cwd=root)
    name = 'run-' + str(p.pid)
    children[name] = p
    try: out, err = p.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        raise RuntimeError("command timeout")
    finally:
        stop(name)
        if link and pathlib.Path('/sys/class/net', link).exists(): installed_links.add(link)
    if pathlib.Path(argv[0]).name == 'ip' and argv[1:4] == ['link', 'del', 'dev'] and p.returncode == 0:
        installed_links.discard(argv[4])
    return dict(code=p.returncode, stdout=out, stderr=err[-4000:])

def find_tool(name):
    candidates = [root / 'bin' / name]
    if name in (*ENGINE_TOOLS,'tuntunnel-core','gost-dtls','spoof'):
        candidates.append(pathlib.Path.home()/'.cache'/'tuntunnel-bench'/name)
    if name in ('gost','sing-box','tuntunnel-core'):
        folder = pathlib.Path(os.environ.get('TE_SOURCE') or sys.argv[0]).resolve().parent
        arch = {'x86_64':'amd64','aarch64':'arm64'}.get(platform.machine())
        if name=='tuntunnel-core' and arch:
            candidates.extend(pathlib.Path(base)/f'tuntunnel-core-linux-{arch}' for base in ('/etc/tuntunnel-node','/usr/local/lib/tunnel-extra'))
        if name=='gost':
            candidates.extend([folder/'.tools'/f'gost-tt-{arch}',pathlib.Path('/opt/tunnel-extra/bin')/f'gost-tt-{arch}'])
        if os.environ.get('TE_SOURCE'):
            candidates.append(folder/'.tools'/name)
    if name == 'tuntunnel-core' and os.environ.get('TE_SOURCE'):
        folder = pathlib.Path(os.environ['TE_SOURCE']).resolve().parent
        arch = {'x86_64': 'amd64', 'aarch64': 'arm64'}.get(platform.machine())
        candidates.extend([folder / f'tuntunnel-core-linux-{arch}', folder / '.tools' / name])
    staged = os.environ.get('TT_BIN_DIR')
    if staged:
        candidates.append(pathlib.Path(staged) / name)
    if name in (*ENGINE_TOOLS, 'tuntunnel-core', 'gost-dtls'):
        candidates.append(pathlib.Path('/usr/local/bin') / name)
        pattern = 'gost-v3.2.6' if name == 'gost-dtls' else f'{name}*'
        folder = pathlib.Path('/opt/tunnel-extra/bin')
        if os.access(folder, os.R_OK | os.X_OK):
            candidates.extend(sorted(folder.glob(pattern), reverse=True))
    candidates.extend(pathlib.Path(d) / name for d in os.get_exec_path())
    for p in dict.fromkeys(candidates):
        if not os.access(p, os.X_OK) or not p.is_file():
            continue
        if name == 'sing-box':
            info = run([str(p),'version'],timeout=5)['stdout']
            if not all(x in info for x in ('1.14.4','with_naive_outbound','CGO: enabled')):
                continue
        if name == 'tuntunnel-core':
            try:
                flags = ['-extra-transports-support', '-split-xhttp-support', '-udp-support']
                if os.environ.get('TT_QUICK_DIR'):
                    flags.append('-profile-support')
                if any(run([str(p), flag], timeout=3)['code'] for flag in flags):
                    continue
            except (OSError, RuntimeError):
                continue
        return str(p)
    return None


def install_deps(names):
    names = [n for n in names if not find_tool(n)]
    if not names: return {}
    packages = {'ip': 'iproute2', 'iperf3': 'iperf3', 'openssl': 'openssl'}
    if any(n not in packages for n in names): raise ValueError('unknown prerequisite')
    if not shutil.which('apt-get') or not shutil.which('dpkg-deb'):
        raise RuntimeError('Private prerequisite install requires apt-get/dpkg-deb; preinstall prerequisites on this OS')
    # ponytail: unpack dependencies privately; no package install or service changes.
    result = run(['apt-get', '-s', '--no-install-recommends', 'install'] + [packages[n] for n in names], timeout=60)
    if result['code']: raise RuntimeError(result['stderr'] or result['stdout'])
    wanted = {}
    for line in result['stdout'].splitlines():
        fields = line.split()
        if len(fields) > 2 and fields[0] == 'Inst':
            wanted[fields[1]] = line.split('(', 1)[1].split()[0]
    for n in names: wanted.setdefault(packages[n], None)
    deps = root / 'deps'; deps.mkdir(exist_ok=True)
    for package, version in wanted.items():
        result = run(['apt-get', 'download', package + ('=' + version if version else '')], timeout=180)
        if result['code']: raise RuntimeError(result['stderr'] or result['stdout'])
    for archive in root.glob('*.deb'):
        result = run(['dpkg-deb', '-x', str(archive), str(deps)], timeout=60)
        if result['code']: raise RuntimeError(result['stderr'] or result['stdout'])
        archive.unlink()
    dirs = [str(deps / p) for p in ('usr/bin', 'usr/sbin', 'bin', 'sbin')]
    os.environ['PATH'] = os.pathsep.join(dirs + [os.environ.get('PATH', '')])
    libs = sorted({str(p.parent) for p in deps.rglob('*.so*')})
    os.environ['LD_LIBRARY_PATH'] = os.pathsep.join(libs + [os.environ.get('LD_LIBRARY_PATH', '')])
    missing = [n for n in names if not find_tool(n)]
    if missing: raise RuntimeError('Private prerequisites unavailable: ' + ', '.join(missing))
    return {n: find_tool(n) for n in names}

def install_engines(names):
    m = platform.machine().lower()
    arch = "amd64" if m in ("x86_64", "amd64") else "arm64" if m in ("aarch64", "arm64") else m
    if arch not in ('amd64', 'arm64'): raise RuntimeError('Unsupported engine architecture: ' + m)
    xarch = "64" if arch == "amd64" else "arm64-v8a"
    bin_dir = root / 'bin'
    bin_dir.mkdir(exist_ok=True)
    os.environ['PATH'] = str(bin_dir) + os.pathsep + os.environ.get('PATH', '')
    dl_urls = {
        "backpack": f"https://github.com/AminMGMT/BackPack/releases/download/v1.8.5/backpack_linux_{arch}.tar.gz",
        "sing-box": f"https://github.com/SagerNet/sing-box/releases/download/v1.14.4/sing-box-1.14.4-linux-{arch}-glibc.tar.gz",
        "xray": f"https://github.com/XTLS/Xray-core/releases/download/v25.1.30/Xray-linux-{xarch}.zip",
        "kariz": f"https://github.com/Erfan-XRay/Kariz/releases/download/v2.8.5/kariz-v2.8.5-{'x86_64' if arch == 'amd64' else 'aarch64'}-linux.tar.gz",
        "gost": f"https://github.com/go-gost/gost/releases/download/v3.3.3/gost_3.3.3_linux_{arch}.tar.gz",
        "gost-dtls": f"https://github.com/go-gost/gost/releases/download/v3.2.6/gost_3.2.6_linux_{arch}.tar.gz",
        "rathole": f"https://github.com/rathole-org/rathole/releases/download/v0.5.0/rathole-{'x86_64-unknown-linux-gnu' if arch == 'amd64' else 'aarch64-unknown-linux-musl'}.zip",
        "backhaul": f"https://github.com/Musixal/Backhaul/releases/download/v0.6.5/backhaul_linux_{arch}.tar.gz",
        "spoof": f"https://github.com/ParsaKSH/spoof-tunnel/releases/download/v3.1.0-beta.0/spoof-linux-{arch}",
    }
    def fetch_file(url, dst):

        try:
            req = urllib.request.Request(url, headers={"User-Agent": "tuntunnel"})
            with urllib.request.urlopen(req, timeout=120) as resp: dst.write_bytes(resp.read())
            return dst.exists() and dst.stat().st_size > 1000
        except Exception: return False
    for name in names:
        if name == 'tuntunnel-core':
            if find_tool(name): continue
            asset = f'tuntunnel-core-linux-{arch}'
            payload = root / asset
            try:
                last_err = RuntimeError('tuntunnel-core release asset unavailable')
                fetched = False
                version = '@TT_VERSION@'
                for ver in ('v3.0.1.1' if version.startswith('@') else 'v' + version,):
                    base = f'https://github.com/mahdiweb3/tuntunnel/releases/download/{ver}/'
                    try:
                        if not fetch_file(base + asset, payload):
                            continue
                        with urllib.request.urlopen(base + 'SHA256SUMS', timeout=20) as resp:
                            sums_text = resp.read(1024 * 1024).decode()
                        data = payload.read_bytes()
                        digest = hashlib.sha256(data).hexdigest()
                        if not any(line.split() in ([digest, asset], [digest, '*' + asset]) for line in sums_text.splitlines()):
                            raise RuntimeError('tuntunnel-core SHA-256 checksum mismatch')
                        fetched = True
                        break
                    except Exception as exc:
                        last_err = exc
                        payload.unlink(missing_ok=True)
                if not fetched:
                    raise last_err
                dest = bin_dir / name
                installed_files.add(str(dest))
                payload.chmod(0o755)
                payload.replace(dest)
            finally:
                payload.unlink(missing_ok=True)
            continue
        if name not in dl_urls: raise ValueError('Unknown engine: ' + name)
        if find_tool(name): continue
        dest = bin_dir / name
        archive = root / (name + ('.zip' if dl_urls[name].endswith('.zip') else '.tgz' if dl_urls[name].endswith('.tar.gz') else '.bin'))
        member_name = 'gost' if name == 'gost-dtls' else name
        try:
            if not fetch_file(dl_urls[name], archive): raise RuntimeError('download failed')
            if name=='sing-box' and hashlib.sha256(archive.read_bytes()).hexdigest()!={'amd64': '231e57c18378f780a08de832844a1ca9716e17a7bcf82964b350844d243c03ac', 'arm64': '241cb4ccbf1a003235f8a969cc25d28cc74487df52721f6de28be7e37eae2ae9'}[arch]:
                raise RuntimeError('sing-box checksum mismatch')
            if archive.suffix == '.zip':
                with zipfile.ZipFile(archive) as z:
                    members = [n for n in z.namelist() if pathlib.PurePosixPath(n).name == member_name]
                    if len(members) != 1: raise RuntimeError('engine absent from archive')
                    data = z.read(members[0])
            elif archive.suffix == '.tgz':
                with tarfile.open(archive, 'r:gz') as t:
                    members = [n for n in t.getmembers() if n.isfile() and pathlib.PurePosixPath(n.name).name == member_name]
                    if len(members) != 1: raise RuntimeError('engine absent from archive')
                    data = t.extractfile(members[0]).read()
            else:
                data = archive.read_bytes()
            if not data.startswith(b'\x7fELF'): raise RuntimeError('engine is not an ELF binary')
            installed_files.add(str(dest))
            dest.write_bytes(data); dest.chmod(0o755)
        except Exception as exc:
            dest.unlink(missing_ok=True)
            raise RuntimeError(name + ' unavailable: ' + str(exc)) from exc
        finally: archive.unlink(missing_ok=True)
    return {n: find_tool(n) for n in names}

ui_lock = threading.Lock()
ui_shown = 0


def dispatch(op, k):
    global meter
    if op == "root": return str(root)
    if op == "run": return run(**k)
    if op == "which": return {x: find_tool(x) for x in k.get("names", [])}
    if op == "identity": return os.geteuid()
    if op == "machine": return platform.machine().lower()
    if op == "install_deps": return install_deps(k.get('names', []))
    if op == "install_engines": return install_engines(k.get("names", []))
    if op == "get_binary":
        p = find_tool(k["name"])
        return base64.b64encode(zlib.compress(pathlib.Path(p).read_bytes(), 6)).decode() if p and os.path.exists(p) else None
    if op == "put_binary":
        name = k['name']
        if name not in (*ENGINE_TOOLS, 'tuntunnel-core', 'gost-dtls'): raise ValueError('unknown engine')
        existing = find_tool(name)
        if existing: return existing
        data = zlib.decompress(base64.b64decode(k['b64']))
        if not data.startswith(b'\x7fELF'): raise ValueError('engine is not an ELF binary')
        bd = root / 'bin'; bd.mkdir(exist_ok=True)
        os.environ['PATH'] = str(bd) + os.pathsep + os.environ.get('PATH', '')
        dst = bd / name; installed_files.add(str(dst))
        dst.write_bytes(data); dst.chmod(0o755); return str(dst)
    if op == "ui_update":
        global ui_shown
        with ui_lock:
            ui_shown = draw_bench_board(sys.stderr, ui_shown, k.get('line'), k.get('live'), k.get('rows'))
        return True
    if op == "stage_quick_core":
        cache = os.environ.get('TT_QUICK_DIR')
        core = root / 'bin' / 'tuntunnel-core'
        if cache and core.is_file():
            try:
                shutil.copyfile(core, pathlib.Path(cache) / 'core')
            except OSError as exc:
                print(f'Quick-setup cache unavailable: {exc}', file=sys.stderr)
        return True
    if op == 'ui_done':
        with ui_lock:
            if k.get('final'):
                ui_shown = draw_bench_board(sys.stderr, ui_shown, **k['final'])
            ui_shown = draw_bench_board(sys.stderr, ui_shown, k['text'])
        try:
            rdir = pathlib.Path(os.environ.get('TT_REPORT_DIR') or (pathlib.Path.home() / 'tuntunnel'))
            rdir.mkdir(parents=True, exist_ok=True)
            import re as _re
            fname = os.path.basename(k.get('saved_name') or 'benchmark-result.txt')
            if not _re.fullmatch(r'benchmark-[A-Za-z0-9._-]+\.txt', fname):
                fname = 'benchmark-result.txt'
            clean = _re.sub(r'\x1b\[[0-9;]*m', '', k.get('saved_text') or k['text'])
            with tempfile.NamedTemporaryFile(dir=rdir, mode='w', encoding='utf-8', delete=False) as f:
                tmp = pathlib.Path(f.name)
                try:
                    f.write(clean)
                    f.close()
                    tmp.replace(rdir / fname)
                finally:
                    tmp.unlink(missing_ok=True)
            files = sorted(rdir.glob('benchmark-*.txt'), key=lambda p: (p.stat().st_mtime_ns, p.name), reverse=True)
            for old in files[3:]:
                old.unlink(missing_ok=True)
        except OSError as exc:
            raise RuntimeError(f"Could not save benchmark report: {exc}") from exc
        return True
    if op == 'benchmark_bins':
        files = [pathlib.Path(fp) for fp in installed_files if pathlib.Path(fp).is_file()]
        cache = pathlib.Path.home()/'.cache'/'tuntunnel-bench'
        cached = [cache/n for n in (*ENGINE_TOOLS,'tuntunnel-core','gost-dtls','spoof') if (cache/n).is_file()]
        if cache.is_symlink():
            raise ValueError('Unsafe benchmark cache path')
        if k.get('remove'):
            for path in cached:
                path.unlink()
            return dispatch('cleanup_installed',{})
        if k.get('keep') and files:
            cache.mkdir(mode=0o700,parents=True,exist_ok=True)
            for src in files:
                if src.parent != root/'bin' or src.is_symlink():
                    raise ValueError('Invalid benchmark binary')
                with tempfile.TemporaryDirectory(dir=cache) as tmp:
                    dst = pathlib.Path(tmp)/src.name
                    shutil.copyfile(src,dst); dst.chmod(0o700)
                    dst.replace(cache/src.name)
        return sorted({p.name for p in files+cached})
    if op == "cleanup_installed":
        removed = []
        for fp in sorted(list(installed_files)):
            try:
                if os.path.exists(fp):
                    os.remove(fp)
                    removed.append(os.path.basename(fp))
                installed_files.discard(fp)
            except OSError: pass
        return removed
    if op == "inventory":
        tools = {x: find_tool(x) for x in ["ip", "iperf3", "openssl", "tuntunnel-core", "gost-dtls", "spoof", *ENGINE_TOOLS]}
        versions = {}
        for x in ["iperf3"]:
            if tools[x]:
                r=run([tools[x], "-v" if x=="backpack" else "--version" if x=="iperf3" else "version"])
                versions[x]=(r["stdout"] or r["stderr"]).splitlines()[:2]
        addrs=run(["ip","-j","-d","address","show"])
        links=run(["ip","-j","-d","link","show"])
        routes={f:json.loads(run(["ip","-j",f,"route","show","table","all"])["stdout"]) for f in ["-4","-6"]}
        namespaces=run(["ip","netns","list"])
        interfaces = json.loads(addrs["stdout"])
        by_name = {link['ifname']: link for link in interfaces}
        networks = pathlib.Path('/etc/tunnel-extra/networks')
        for path in networks.glob('*.json') if os.access(networks, os.R_OK | os.X_OK) else ():
            try:
                rec = json.loads(path.read_text())
                name, kind = rec['name'], rec['carrier']
                if path.stem != name or rec['side'] not in ('iran', 'abroad'):
                    continue
                suffix = hashlib.sha256(name.encode()).hexdigest()[:12]
                dev = {'wg': 'wg-' + name[:11], 'gretap': 'gt-' + suffix}.get(kind, 'tn-' + suffix)
                link = by_name.get(dev) or by_name.get(kind + '-' + name[:9])
                if link:
                    link['managed_pair'] = [kind, rec['iran_ip'], rec['abroad_ip'], rec['subnet']]
                    link['side'] = rec['side']
            except (OSError, ValueError, TypeError, KeyError):
                continue
        return dict(addresses=interfaces, links=json.loads(links["stdout"]),
                    routes=routes, namespaces=namespaces["stdout"].splitlines(), tools=tools,
                    versions=versions, uid=os.geteuid())
    if op == "write":
        p=root/k["name"]
        if p.parent!=root: raise ValueError("invalid filename")
        p.write_bytes(base64.b64decode(k["data"])); p.chmod(0o600)
        return str(p)
    if op == "read": return (root/k["name"]).read_text()[-12000:]
    if op == "pkcs12":
        p=root/k['name']
        if p.parent != root: raise ValueError('invalid filename')
        r=run(['openssl','pkcs12','-export','-inkey',k['key'],'-in',k['cert'],
               '-out',str(p),'-passout','pass:'+k['password']])
        if r['code']: raise RuntimeError(r['stderr'])
        p.chmod(0o600)
        return str(p)
    if op == "port":
        family=socket.AF_INET6 if ":" in k["ip"] else socket.AF_INET
        # Reserve TCP and UDP on same candidate, avoiding occupied ports of either kind.
        for _ in range(30):
            tcp=socket.socket(family); udp=socket.socket(family, socket.SOCK_DGRAM)
            try:
                tcp.bind((k["ip"],0)); port=tcp.getsockname()[1]; udp.bind((k["ip"],port)); return port
            except OSError: pass
            finally: tcp.close(); udp.close()
        raise RuntimeError("no free port")
    if op == "route":
        f="-6" if ":" in k["dest"] else "-4"
        return run(["ip","-j",f,"route","get",k["dest"],"from",k["source"]])
    if op == "default_source":
        f=socket.AF_INET6 if ":" in k["dest"] else socket.AF_INET
        with socket.socket(f, socket.SOCK_DGRAM) as s:
            s.connect((k["dest"],9))
            return s.getsockname()[0]
    if op == "resources_start":
        mid = k.get('id', 'default')
        names = k['names']; baseline, rss = usage(names)
        m = dict(stop=threading.Event(), baseline=baseline, cpu=baseline, rss=rss)
        meters[mid] = m
        def sample(cur=m, ns=names):
            while not cur['stop'].wait(.1):
                cpu, rss = usage(ns)
                cur['cpu'] = max(cur['cpu'], cpu)
                cur['rss'] = max(cur['rss'], rss)
        m['thread'] = threading.Thread(target=sample, daemon=True); m['thread'].start()
        return True
    if op == "resources_end":
        mid = k.get('id', 'default')
        m = meters.pop(mid, None)
        if not m: return dict(cpu_seconds=0, rss_peak_bytes=0)
        m['stop'].set(); m['thread'].join(timeout=2)
        return dict(cpu_seconds=max(0, m['cpu']-m['baseline']), rss_peak_bytes=m['rss'])
    if op == "echo":
        code = """import socket,socketserver,sys
class Server(socketserver.ThreadingTCPServer):
    address_family=socket.AF_INET6 if ":" in sys.argv[1] else socket.AF_INET
    allow_reuse_address=True
    daemon_threads=True
class Echo(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(5)
        data=b""
        while len(data)<32:
            chunk=self.request.recv(32-len(data))
            if not chunk: return
            data+=chunk
        self.request.sendall(data)
with Server((sys.argv[1],int(sys.argv[2])),Echo) as server: server.serve_forever()
"""
        return dispatch("start", dict(name=k.get('name', 'latency'), argv=[sys.executable,"-c",code,
                        k["ip"],str(k["port"])], wait_port=k["port"]))
    if op == "start":
        name=k["name"]
        if name in children: stop(name)
        with open(root/(name+".log"),"wb") as log:
            p=subprocess.Popen(k["argv"],stdout=log,stderr=log,start_new_session=True,cwd=root)
        children[name]=p
        if k.get("wait_port"):
            deadline=time.monotonic()+5
            tables=[pathlib.Path("/proc/net/tcp"),pathlib.Path("/proc/net/tcp6")]
            while time.monotonic()<deadline:
                if p.poll() is not None: raise RuntimeError(name+" exited before listening")
                if any(int(row.split()[1].split(":")[1],16)==k["wait_port"] and row.split()[3]=="0A"
                       for table in tables if table.exists() for row in table.read_text().splitlines()[1:]):
                    return p.pid
                time.sleep(0.02)
            raise RuntimeError(name+" listen timeout")
        return p.pid
    if op == "stop": stop(k["name"]); return True
    if op == "status":
        return {n:p.poll() for n,p in children.items()}
    if op == "wait":
        p=children[k["name"]]
        return p.wait(timeout=k.get("timeout",60))
    if op == "latency":
        good=[]; failures=0
        f=socket.AF_INET6 if ":" in k["ip"] else socket.AF_INET
        for _ in range(k.get("count",7)):
            s=socket.socket(f);s.settimeout(k.get("timeout",3))
            t=time.monotonic()
            try:
                if k.get("source"): s.bind((k["source"],0))
                s.connect((k["ip"],k["port"]))
                # Fresh random echo proves bytes reached remote endpoint, not local accept().
                payload=secrets.token_bytes(32); s.sendall(payload); reply=b""
                while len(reply)<len(payload):
                    chunk=s.recv(len(payload)-len(reply))
                    if not chunk: raise OSError("remote echo closed")
                    reply+=chunk
                if reply!=payload: raise OSError("wrong remote echo")
                good.append((time.monotonic()-t)*1000)
            except OSError: failures+=1
            finally: s.close()
            time.sleep(0.1)
        return dict(ms=good, failures=failures)
    if op == "measure_start":
        # Return before iperf ends so other profiles and progress RPCs can run.
        name=k['name']; done=threading.Event()
        job=dict(done=done, loaded_ms=[], loaded_failures=0,
                 started=time.monotonic(), timeout=k['timeout'])
        dispatch('start', dict(name=name, argv=k['argv']))
        measurements[name]=job
        def probe():
            while not done.is_set():
                r=dispatch('latency', dict(ip=k['ip'], port=k['echo_port'], count=1, timeout=2))
                # ponytail: a probe cut off by iperf ending is not a loaded-echo failure
                if done.is_set(): break
                job['loaded_ms'].extend(r['ms']); job['loaded_failures']+=r['failures']
                done.wait(.1)
        job['thread']=threading.Thread(target=probe, daemon=True); job['thread'].start()
        return job['started']
    if op == "measure_poll":
        name=k['name']; job=measurements[name]; code=children[name].poll(); ended=time.monotonic()
        if code is None and ended-job['started'] < job['timeout']: return None
        job['done'].set(); stop(name)
        job['thread'].join(timeout=2.5)
        return dict(code=code, stdout=(root/(name+'.log')).read_text(errors='replace'),
                    loaded_ms=job['loaded_ms'], loaded_failures=job['loaded_failures'],
                    started=job['started'], ended=ended)
    if op == "finish": return True
    raise ValueError("unknown operation")

requests = queue.Queue()
def read_requests():
    try:
        for line in sys.stdin: requests.put(line)
    finally: os.kill(os.getpid(), signal.SIGTERM)
threading.Thread(target=read_requests, daemon=True).start()
while True:
    line = requests.get()
    try:
        req=json.loads(line); result=dispatch(req["op"],req.get("args",{}))
        print(json.dumps(dict(ok=True,result=result)),flush=True)
        if req["op"]=="finish": break
    except Exception as e:
        print(json.dumps(dict(ok=False,error=str(e))),flush=True)
'''.replace('# @BOARD_UI@', BOARD_UI).replace('@TT_VERSION@', TT_VERSION)


class PairHandler(socketserver.StreamRequestHandler):
    def handle(self):
        try:
            self.request.settimeout(self.server.pair_timeout)
            tls = self.server.context.wrap_socket(self.request, server_side=True)
            tls.settimeout(self.server.pair_timeout)
            reader, writer = tls.makefile('rb'), tls.makefile('wb')
            auth = json.loads(reader.readline(1024))
            try: supplied = bytes.fromhex(auth['token']) if isinstance(auth, dict) and auth.get('op') == 'pair' else b''
            except (KeyError, TypeError, ValueError): supplied = b''
            with self.server.pair_lock:
                accepted = (not self.server.consumed and
                            secrets.compare_digest(supplied, self.server.token))
                if accepted: self.server.consumed = True
            if not accepted:
                writer.write(json.dumps(dict(ok=False, error='invalid pairing key')).encode() + b'\n'); writer.flush()
                return
            writer.write(json.dumps(dict(ok=True, result=True, scope=self.server.scope)).encode() + b'\n'); writer.flush()
            tls.settimeout(None)
            proc = subprocess.Popen([sys.executable, '-u', '-c', AGENT], stdin=subprocess.PIPE,
                                    stdout=subprocess.PIPE, bufsize=0)
            with self.server.pair_lock: self.server.agent_procs.add(proc)
            def forward():
                try:
                    for line in reader:
                        request = json.loads(line)
                        if request.get('op') == 'select_transport':
                            if self.server.selector is None:
                                result = dict(ok=False,error='Quick setup requires the updated Iran launcher.')
                            else:
                                ready = threading.Event()
                                result = {}
                                self.server.selection = (request['args']['text'],result,ready)
                                ready.wait()
                            writer.write(json.dumps(result).encode()+b'\n'); writer.flush()
                            continue
                        proc.stdin.write(line); proc.stdin.flush()
                        if json.loads(line).get('op') == 'finish': return
                except (OSError, ValueError): pass
                finally:
                    if proc.poll() is None: proc.terminate()
            threading.Thread(target=forward, daemon=True).start()
            try:
                while reply := proc.stdout.readline():
                    writer.write(reply); writer.flush()
            finally:
                if proc.poll() is None: proc.terminate()
                try: proc.wait(timeout=5)
                except subprocess.TimeoutExpired: proc.kill(); proc.wait()
                with self.server.pair_lock: self.server.agent_procs.discard(proc)
                proc.stdin.close(); proc.stdout.close()
                try: tls.shutdown(socket.SHUT_RDWR)
                except OSError: pass
                reader.close(); writer.close(); tls.close()
                threading.Thread(target=self.server.shutdown, daemon=True).start()
        except (OSError, ValueError, json.JSONDecodeError, ssl.SSLError):
            return


class PairServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    selector = selection = None
    scope = 'all'

    def service_actions(self):
        if self.selection:
            text,result,ready = self.selection
            self.selection = None
            try:
                result.update(ok=True,result=self.selector(text))
            except Exception as exc:
                result.update(ok=False,error=str(exc) or 'Setup cancelled')
            finally:
                ready.set()

    def server_bind(self):
        if self.server_address[0] == '::' and socket.has_dualstack_ipv6():
            self.socket.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
        super().server_bind()

    def __init__(self, bind, port, timeout=15):
        self.pair_timeout = timeout
        if ':' in bind:
            self.address_family = socket.AF_INET6
        self.pair_lock = threading.Lock()
        self.agent_procs = set()
        self.consumed = False
        self.temp = tempfile.TemporaryDirectory(prefix='tunnel-bench-pair-')
        root = pathlib.Path(self.temp.name)
        cert, key = root/'cert.pem', root/'key.pem'
        try:
            subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
                            '-keyout', str(key), '-out', str(cert), '-days', '1',
                            '-subj', '/CN=tunnel-bench-pair'], check=True,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=30)
            der = ssl.PEM_cert_to_DER_cert(cert.read_text())
            self.token = secrets.token_bytes(32)
            self.code = base64.urlsafe_b64encode(self.token + hashlib.sha256(der).digest()).decode().rstrip('=')
            self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            self.context.minimum_version = ssl.TLSVersion.TLSv1_2
            self.context.load_cert_chain(str(cert), str(key))
            super().__init__((bind, port), PairHandler)
        except BaseException:
            self.temp.cleanup()
            raise

    def close(self):
        with self.pair_lock:
            for proc in list(self.agent_procs):
                if proc.poll() is None: proc.terminate()
                try: proc.wait(timeout=5)
                except subprocess.TimeoutExpired: proc.kill(); proc.wait()
        self.server_close()
        self.temp.cleanup()


def public_v6():
    try:
        links = json.loads(subprocess.check_output(['ip', '-j', '-d', '-6', 'address', 'show'], timeout=4))
        return [r['ip'] for r in visible_networks(addresses(links), []) if r['family'] == 'inet6']
    except (OSError, subprocess.SubprocessError, ValueError):
        return []


def run_pair_server(bind=None, port=47321, timeout=15, scope='all'):
    v6 = public_v6() if not bind and socket.has_dualstack_ipv6() else []
    bind = bind or ('::' if v6 else '0.0.0.0')
    try:
        server = PairServer(bind, port, timeout)
    except OSError as exc:
        raise RuntimeError(f'Pairing listener failed on {bind}:{port}: {exc}') from exc
    server.scope = scope
    server.selector = globals().get('select_transport')
    host, actual_port = server.server_address[:2]
    print(f'\n{B_LINE}')
    print(f'  {B_TITLE}◆ Iran Pairing Listener Ready{B_RST}')
    print(B_LINE)
    print(f'  {B_INFO}Listen Address :{B_RST} \033[1;97m{host}:{actual_port}{B_RST}')
    code = ','.join([server.code, *v6[:16]])
    print(f'  {B_INFO}One-Use Key    :{B_RST} \033[1;38;5;48m{code}{B_RST}')
    print(B_LINE)
    print(f'  {B_WARN}• Keep running and paste the key on the Foreign server. Press Ctrl+C to stop.{B_RST}')
    try: server.serve_forever(poll_interval=.25)
    except KeyboardInterrupt: pass
    finally: server.close()
    return 0


class PairTransportError(RuntimeError):
    """TCP or TLS transport failed before peer authentication."""


PAIR_CARRIERS = ('reality', 'stealth', 'udp', 'xhttp', 'http', 'ws', 'tcpraw', 'paqet')
PAIR_ENDPOINT_FORMAT = f"({'|'.join(PAIR_CARRIERS)})=HOST:PORT"


def pair_endpoint(value):
    kind, sep, address = value.partition('=')
    host, colon, port = address.rpartition(':')
    if (not sep or kind not in PAIR_CARRIERS or not colon or not host or
            any(c.isspace() for c in host) or not re.fullmatch(r'[0-9]{1,5}', port) or
            not 1 <= int(port) <= 65535):
        raise argparse.ArgumentTypeError(f'expected {PAIR_ENDPOINT_FORMAT}')
    if host.startswith('[') and host.endswith(']'):
        host = host[1:-1]
    if not host or any(c in host for c in '[]/=@'):
        raise argparse.ArgumentTypeError('invalid fallback host')
    return kind, host, int(port)


def temporary_gre(iran, abroad, remote):
    local = abroad.call('default_source', dest=remote)
    if local == remote or not any(r['ip'] == remote for r in addresses(iran.inventory()['addresses'])):
        raise ValueError('SSH host does not own the selected Iran IPv4 address')
    dev = 'tbpair' + secrets.token_hex(4)
    key = str(secrets.randbelow(2147483646) + 1)
    base = int(ipaddress.IPv4Address('10.0.0.0')) + 4 * secrets.randbelow(1 << 22)
    ir, ab = (str(ipaddress.IPv4Address(base + i)) for i in (1, 2))
    for node, peer in ((iran, ab), (abroad, ir)):
        routes = json.loads(checked(node, ['ip', '-j', 'route', 'get', peer, 'fibmatch']))
        if any(r.get('dst', 'default') not in ('default', '0.0.0.0/0') for r in routes):
            raise RuntimeError('Temporary GRE would overlap an existing route')
    # Both agents track links they create and delete them on close or SSH disconnect.
    for node, src, dst, addr in ((iran, remote, local, ir), (abroad, local, remote, ab)):
        checked(node, ['ip', 'link', 'add', 'name', dev, 'type', 'gre', 'local', src, 'remote', dst, 'key', key])
        checked(node, ['ip', 'addr', 'add', addr + '/30', 'dev', dev])
        checked(node, ['ip', 'link', 'set', 'dev', dev, 'mtu', '1400', 'up'])
    return ir


def pair_connect(host, port, key, overrides, timeout, fallbacks, ipv6=(), gre=None):
    key, *advertised = key.split(',')
    if len(advertised) > 16:
        raise ValueError('Too many IPv6 pairing addresses')
    if advertised and public_v6():
        ipv6 = [str(ip) for ip in map(ipaddress.IPv6Address, advertised) if ip.is_global and not ip.is_multicast]
    paths = [('TCP/TLS', host, port), *[('TCP/TLS', ip, port) for ip in ipv6],
             *sorted(fallbacks, key=lambda x: PAIR_CARRIERS.index(x[0]))]
    groups = {socket.AF_INET: [], socket.AF_INET6: []}
    for kind, addr, number in paths:
        try:
            resolved = socket.getaddrinfo(addr, number, type=socket.SOCK_STREAM)
        except socket.gaierror as exc:
            print(f'Pairing {kind}: {exc}', file=sys.stderr)
            continue
        for family, _, _, _, endpoint in resolved:
            groups[family].append((kind, endpoint[0], number))
    last = PairTransportError('No pairing address resolved')
    for family, attempts in groups.items():
        if family == socket.AF_INET6 and attempts and groups[socket.AF_INET]:
            print('All configured IPv4 pairing paths failed. Trying IPv6.', flush=True)
        for i, (kind, addr, number) in enumerate(attempts):
            try:
                node = PairedNode(addr, number, key, overrides, timeout=timeout)
            except PairTransportError as exc:
                last = exc
                if i + 1 < len(attempts):
                    print(f'Pairing {kind} unavailable: {exc}; trying {attempts[i+1][0]}', file=sys.stderr)
            else:
                print(f'Pairing connected via {kind} (pinned TLS)')
                return node
    primary = next((addr for kind, addr, _ in groups[socket.AF_INET] if kind == 'TCP/TLS'), None)
    if gre and primary and not ipaddress.ip_address(primary).is_loopback:
        print('All configured IPv4 pairing paths failed; IPv6 unavailable or failed. Temporary GRE requires authenticated SSH.', flush=True)
        peer = gre(primary)
        if peer:
            print('Using temporary GRE for pairing (pinned TLS).', flush=True)
            return PairedNode(peer, port, key, overrides, timeout=timeout)
    raise last


class PairedNode:
    def __init__(self, host, port, code, overrides=None, timeout=15):
        if not re.fullmatch(r'[A-Za-z0-9_-]+={0,2}', code):
            raise ValueError('invalid pairing key format')
        try: raw = base64.urlsafe_b64decode(code + '=' * (-len(code) % 4))
        except Exception as exc: raise ValueError('invalid pairing key format') from exc
        if len(raw) != 64: raise ValueError('invalid pairing key length')
        self.token, self.pin = raw[:32], raw[32:]
        self.target, self.overrides = 'Iran (paired TLS agent)', overrides or {}
        self.lock = threading.Lock()
        endpoint = f'[{host}]:{port}' if ':' in host else f'{host}:{port}'
        try:
            sock = socket.create_connection((host, port), timeout=timeout)
        except OSError as exc:
            raise PairTransportError(f'Pairing TCP connection failed to {endpoint}: {exc}. Check listener, port and route.') from exc
        context = ssl.create_default_context(); context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE  # Authenticate the peer by pin before sending the token.
        try:
            self.sock = context.wrap_socket(sock, server_hostname='tunnel-bench-pair')
        except OSError as exc:
            sock.close()
            raise PairTransportError(f'Pairing TLS handshake failed to {endpoint}: {exc}. Check that the port serves TunTunnel TLS.') from exc
        try:
            cert = self.sock.getpeercert(binary_form=True)
            if not cert or not secrets.compare_digest(hashlib.sha256(cert).digest(), self.pin):
                raise RuntimeError('Pairing certificate pin mismatch. Copy the key from the current Iran listener.')
            self.reader, self.writer = self.sock.makefile('rb'), self.sock.makefile('wb')
            try:
                reply = self._exchange(dict(op='pair', token=self.token.hex()))
                if not isinstance(reply, dict) or reply.get('ok') is not True:
                    raise RuntimeError('key rejected; use a fresh key from the current Iran listener')
                self.scope = reply.get('scope', 'all')
            except (OSError, ValueError, RuntimeError) as exc:
                raise RuntimeError(f'Pairing authentication failed: {exc}') from exc
            try:
                self.root = self.call('root')
            except (OSError, ValueError, RuntimeError) as exc:
                raise RuntimeError(f'Pairing agent startup failed: {exc}') from exc
            self.sock.settimeout(None)
        except BaseException:
            self.close()
            raise

    def _exchange(self, request):
        with self.lock:
            self.writer.write(json.dumps(request).encode() + b'\n'); self.writer.flush()
            line = self.reader.readline(16 * 1024 * 1024)
            if not line: raise RuntimeError('paired Iran agent disconnected')
            return json.loads(line)

    def call(self, op, **kwargs):
        data = self._exchange(dict(op=op, args=kwargs))
        if not data.get('ok'): raise RuntimeError(f'{self.target}: {data.get("error", "agent error")}')
        return data['result']

    def inventory(self):
        inv = self.call('inventory')
        for tool, path in self.overrides.items():
            if path:
                result = self.call('run', argv=[path, '-v' if tool == 'backpack' else 'version'])
                if result['code']: raise RuntimeError(f'{self.target}: invalid {tool} executable')
                inv['tools'][tool] = path
                inv['versions'][tool] = result['stdout'].splitlines()[:2]
        self.inv = inv
        return inv

    def write(self, name, content):
        return self.call('write', name=name, data=base64.b64encode(content.encode()).decode())

    def close(self):
        if not hasattr(self, 'sock') or self.sock.fileno() < 0: return
        try: self.sock.shutdown(socket.SHUT_RDWR)
        except OSError: pass
        for name in ('reader', 'writer', 'sock'):
            stream = getattr(self, name, None)
            if stream is not None:
                try: stream.close()
                except OSError: pass


PANEL_NODES = {}


class Node:
    def __init__(self, target, overrides=None):
        if target != 'local' and (target.startswith('-') or '\n' in target or any(c.isspace() for c in target)):
            raise ValueError('Use local or an SSH alias/user@host, without shell arguments')
        self.target = target
        self.overrides = overrides or {}
        self.lock = threading.Lock()
        agent = 'python3 -u -c ' + shlex.quote(AGENT)
        argv = [sys.executable, '-u', '-c', AGENT] if target == 'local' else [
            'ssh', '-T', '-o', 'BatchMode=yes', '-o', 'ConnectTimeout=10',
            '-o', 'ServerAliveInterval=15', '-o', 'ServerAliveCountMax=3', target, agent]
        self.proc = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                     stderr=subprocess.DEVNULL, text=True, bufsize=1)
        try: self.root = self.call('root')
        except BaseException:
            self.close()
            raise

    def call(self, op, **kwargs):
        with self.lock:
            self.proc.stdin.write(json.dumps(dict(op=op, args=kwargs)) + '\n')
            self.proc.stdin.flush()
            line = self.proc.stdout.readline()
        if not line:
            raise RuntimeError(f'{self.target}: agent disconnected; check SSH and python3')
        data = json.loads(line)
        if not data['ok']:
            raise RuntimeError(f'{self.target}: {data["error"]}')
        return data['result']

    def write(self, name, content):
        return self.call('write', name=name, data=base64.b64encode(content.encode()).decode())

    def inventory(self):
        inv = self.call('inventory')
        for tool, path in self.overrides.items():
            if path:
                result = self.call('run', argv=[path, '-v' if tool == 'backpack' else 'version'])
                if result['code']:
                    raise RuntimeError(f'{self.target}: invalid {tool} executable')
                inv['tools'][tool] = path
                inv['versions'][tool] = result['stdout'].splitlines()[:2]
        self.inv = inv
        return inv

    def close(self):
        try:
            self.proc.stdin.close()
        except (OSError, ValueError):
            pass
        finally:
            try:
                self.proc.wait(timeout=12)
            except subprocess.TimeoutExpired:
                self.proc.terminate()
                self.proc.wait(timeout=5)
            self.proc.stdout.close()


class PanelNode(Node):
    def __init__(self, side):
        self.target, self.overrides, self.lock = side, {}, threading.Lock()
        self.sock = socket.socket(socket.AF_UNIX)
        self.sock.settimeout(300)
        self.sock.connect(PANEL_NODES[side])
        self.reader = self.sock.makefile('rb')
        try: self.root = self.call('root')
        except BaseException:
            self.close()
            raise

    def call(self, op, **kwargs):
        with self.lock:
            self.sock.sendall((json.dumps(dict(op=op, args=kwargs))+'\n').encode())
            line = self.reader.readline(67108865)
        if not line: raise RuntimeError(f'{self.target}: node disconnected')
        data = json.loads(line)
        if not data['ok']: raise RuntimeError(f'{self.target}: {data["error"]}')
        return data['result']

    def close(self):
        self.reader.close()
        self.sock.close()


def show_networks(label, inv, rows):
    print(f'\n{B_LINE}')
    print(f'  {B_TITLE}◆ {label} Networks{B_RST}')
    print(B_LINE)
    for i, row in enumerate(rows, 1):
        print(f'  {B_TITLE}[{i:2}]{B_RST} {B_ACCENT}•{B_RST} \033[1;97m{row["interface"]:<14}{B_RST} '
              f'{B_INFO}{row["ip"]}/{row["prefix"]:<18}{B_RST} {row["kind"]} MTU={row["mtu"]} {row["state"]}'
              + (f' | Outer: {row["outer_local"] or "?"} to {row["outer_remote"] or "?"}'
                 if row.get('kind') in OVERLAYS else ''))
    print(f'  {B_INFO}Tools:{B_RST} ' + ', '.join(k + '=' + (f'{B_OK}yes{B_RST}' if v else f'{B_WARN}missing{B_RST}') for k, v in inv['tools'].items()))
    print(B_LINE)
    return rows


def choose(rows, label, explicit=None):
    while True:
        value = explicit if explicit else input(f'  {B_TITLE}{label} network/IP [1]:{B_RST} ').strip() or '1'
        if not explicit and value in ('0', '00', 'b', 'back'):
            raise KeyboardInterrupt
        row = next((r for r in rows if r['ip'] == value), None)
        if row is None and value.isdecimal() and 1 <= int(value) <= len(rows):
            row = rows[int(value)-1]
        if row and usable(row):
            return row
        if explicit:
            raise ValueError(f'{label}: selected IP absent, DOWN, or tentative: {explicit}')
        print(f'  {B_ERR}Invalid choice. Select an active local IP.{B_RST}')


def checked(node, argv, timeout=30):
    result = node.call('run', argv=argv, timeout=timeout)
    if result['code']:
        raise RuntimeError((result['stderr'] or result['stdout'] or 'command failed')[-1800:])
    return result['stdout']


def command(engine, binary, path):
    if str(path).endswith('.sh'):
        return ['bash', path]
    if engine == 'gost':
        return [binary, '-C', path]
    if engine == 'tuntunnel-core':
        return [binary, '-config', path]
    if engine in ('backpack', 'backhaul'):
        return [binary, '-c', path]
    if engine == 'rathole':
        return [binary, path]
    return [binary, 'run', '-c', path]


def percentile(xs, quantile):
    ordered = sorted(xs)
    return ordered[max(0, math.ceil(len(ordered) * quantile) - 1)]


def choose_test_network(a, bi, iran_rows, abroad_rows):
    rows = show_networks('Abroad', bi, abroad_rows)
    if not rows:
        raise ValueError('No active foreign network available')
    return match_iran_network(a, choose(rows, 'Abroad'), iran_rows)


def check_path(a, b, ar, br):
    if ar['family'] != br['family']:
        raise ValueError('IP families must match: IPv4 with IPv4 or IPv6 with IPv6')
    for node, src, dst in [(a, ar, br), (b, br, ar)]:
        route = node.call('route', source=src['ip'], dest=dst['ip'])
        if route['code']:
            raise ValueError('No route from chosen source: ' + route['stderr'].strip())
        routes = json.loads(route['stdout'])
        if not routes or routes[0].get('dev') != src['interface']:
            raise ValueError(f'{node.target}: chosen source routes through another interface; '
                             'use correct routed address/interface; script will not alter routing')
        print(f'Route {node.target}: {src["ip"]} dev={routes[0]["dev"]} to={dst["ip"]}')


def first_path(a, b, iran_rows, abroad_rows):
    for br in abroad_rows:
        try:
            preferred, _ = match_iran_network(a, br, iran_rows)
        except ValueError:
            preferred = None
        for ar in sorted(iran_rows, key=lambda row: row != preferred):
            if ar['family'] != br['family'] or ar['ip'] == br['ip']:
                continue
            if any(r.get('kind') in OVERLAYS or r.get('managed_pair') for r in (ar, br)) and not paired_network(ar, br):
                continue
            print(f"Checking {ar['ip']} / {br['ip']} ...", flush=True)
            try:
                check_path(a, b, ar, br)
            except (OSError, RuntimeError, ValueError) as exc:
                print(f'Route unavailable: {exc}')
                continue
            for src, dst, left, right in ((a,b,ar,br), (b,a,br,ar)):
                name = 'path-' + secrets.token_hex(6)
                try:
                    port = dst.call('port', ip=right['ip'])
                    dst.call('echo', name=name, ip=right['ip'], port=port)
                    sample = src.call('latency', source=left['ip'], ip=right['ip'], port=port, count=1, timeout=3)
                    if sample['ms']:
                        print(f"Verified byte exchange: {left['ip']} to {right['ip']}")
                        return ar, br
                except (OSError, RuntimeError, ValueError) as exc:
                    print(f'Probe failed: {exc}')
                finally:
                    dst.call('stop', name=name)
    raise RuntimeError('No working benchmark path: all candidate addresses exhausted.')


GLOBAL_ALLOC_PORTS = set()
GLOBAL_ALLOC_LOCK = threading.Lock()
IPIP_LOCK = threading.Lock()


def profile_engines(p):
    if p.get('extended'):
        return list(dict.fromkeys([p['engine'], 'tuntunnel-core']))
    if p['engine'] == 'native':
        return []
    engines = ['gost-dtls' if p['engine'] == 'gost' and p['transport'] == 'relay+dtls' else p['engine']]
    if p.get('outer_tls'):
        engines.append('sing-box')
    if p['engine'] in ('backhaul', 'backpack', 'rathole') and 'direct' in benchmark_directions(p):
        engines.append('tuntunnel-core')
    return engines



def direction_pair(p):
    return _find_pair(p, PROFILES)


def benchmark_directions(p):
    return ('reverse' if carrier_reverse(p) else 'direct',)


def run_profile(p, a, b, ar, br, opts, step_cb=None, probe_only=False, swapped=False):
    def step(msg, **kwargs):
        if step_cb:
            try: step_cb(msg, **kwargs)
            except TypeError: step_cb(msg)
    result = dict(profile=p['id'], engine=p['engine'], crypto=p['crypto'], url=p['url'],
                  status='failed', runs=[], udp_runs=[], latency_ms=[], loaded_latency_ms=[],
                  latency_failures=0, loaded_failures=0, objective=opts.objective)
    # Both orientations can be live at once; don't share process or config names.
    if swapped or (p.get('direction') == 'direct' and p['engine'] in ('backpack', 'backhaul', 'rathole')):
        p = dict(p, id=p['id'] + ('-peer-swap' if swapped else '-direct-run'))
    if p.get('unsupported'):
        result.update(status='unsupported', reason=p.get('unsupported'))
        return result
    if p['engine'] == 'native':
        if a.target == b.target or ar['ip'] == br['ip']:
            result.update(status='unsupported', reason='IPIP requires two distinct IPv4 endpoints')
            return result
    engines = profile_engines(p)
    wrapped = p.get('direction') == 'direct' and p['engine'] in ('backhaul', 'backpack', 'rathole')
    missing = [n.target+':'+e for n in (a, b) for e in engines if not n.inv['tools'].get(e)]
    if missing:
        result.update(status='skipped', reason='missing tools: '+', '.join(missing))
        return result
    if p.get('transport') == 'pck' and any(n.inv['uid'] != 0 for n in (a, b)):
        result.update(status='skipped', reason='FakeTCP requires root privileges')
        return result
    if p.get('raw') and any(n.inv['uid'] != 0 for n in (a, b)):
        result.update(status='skipped', reason='Raw sockets require root privileges')
        return result
    if p.get('raw') and ar['family'] != 'inet':
        result.update(status='unsupported', reason='Selected raw carrier requires IPv4')
        return result
    reverse = carrier_reverse(p)
    way = 'reverse' if (reverse != swapped) else 'direct'
    result['carrier_direction'] = 'symmetric' if p['engine'] == 'native' else way
    if p.get('one_way'):
        result['one_way'] = p['one_way']
    server, client = (a, b) if reverse else (b, a)
    sr, cr = (ar, br) if reverse else (br, ar)
    loop = '::1' if ':' in ar['ip'] and p['engine'] != 'backhaul' else '127.0.0.1'
    def free(node, ip):
        with GLOBAL_ALLOC_LOCK:
            for _ in range(100):
                port = node.call('port', ip=ip)
                key = (node.target, ip, port)
                key_any = (node.target, '0.0.0.0', port)
                if key not in GLOBAL_ALLOC_PORTS and key_any not in GLOBAL_ALLOC_PORTS:
                    GLOBAL_ALLOC_PORTS.add(key)
                    GLOBAL_ALLOC_PORTS.add(key_any)
                    return port
            raise RuntimeError('cannot allocate distinct test ports')
    tunnel = free(server, sr['ip'])
    entry, backend = free(a, loop), free(b, loop)
    echo_entry, echo_backend = free(a, loop), free(b, loop)
    token = secrets.token_hex(32)
    if p['engine'] == 'xray':
        import uuid
        token = str(uuid.uuid4())
    cert, key, ca = f"{server.root}/{p['id']}-cert.pem", f"{server.root}/{p['id']}-key.pem", f"{client.root}/{p['id']}-ca.pem"
    started, metered = [], []
    def launch(node, role, config, engine):
        pname = f"{p['id']}-{role}"
        suffix = '.sh' if engine in ('gost', 'gost-dtls') and isinstance(config,str) else ('.toml' if engine in ('backpack', 'backhaul', 'kariz', 'rathole') else '.json')
        if suffix == '.sh':
            config = config.replace('/usr/local/bin/gost', shlex.quote(node.inv['tools'][engine]))
        path = node.write(pname + suffix,
                          config if isinstance(config, str) else json.dumps(config))
        binary = node.inv['tools'][engine]
        if engine=='tuntunnel-core' and p.get('extended') and p['engine']==engine:
            checked(node,[binary,'-extended-support'])
        if engine in ('sing-box', 'kariz'):
            checked(node, [binary, 'check', '-c', path])
        elif engine == 'xray':
            checked(node, [binary, 'run', '-test', '-c', path])
        elif suffix == '.sh':
            checked(node, ['bash', '-n', path])
        elif engine == 'tuntunnel-core':
            if any(m.get('network') in ('udp', 'both') for m in config['maps']):
                checked(node, [binary, '-udp-support'])
            checked(node, [binary, '-check', path])
        started.append((node, pname))
        node.call('start', name=pname, argv=command(engine, binary, path))
    iperf_name = f"{p['id']}-iperf"
    def restart_backend():
        b.call('stop', name=iperf_name)
        b.call('start', name=iperf_name, argv=[b.inv['tools']['iperf3'], '-s', '-B', loop,
                                              '-p', str(backend)], wait_port=backend)
    def measure(trial, udp=False, gaming=False):
        # ponytail: a cold mux/WS session can yield 0 bytes in the first window; retry once after a pause
        rows = measure_once(trial, udp, gaming)
        if any(r['status'] != 'ok' for r in rows):
            time.sleep(2)
            again = measure_once(trial, udp, gaming)
            if all(r['status'] == 'ok' for r in again): rows = again
        return rows
    def measure_once(trial, udp=False, gaming=False):
        step(f'Round {trial+1}/{opts.rounds}: {"UDP" if udp else "TCP"} both ways')
        argv = [a.inv['tools']['iperf3'], '-c', loop, '-p', str(entry), '-J',
                '-t', str(opts.seconds), '-P', str(1 if gaming else opts.streams),
                '-O', str(opts.omit), '--connect-timeout', '5000', '--get-server-output', '--bidir']
        if udp: argv += ['-u', '-b', '128K' if gaming else opts.udp_rate,
                         '-l', '96' if gaming else '1000']
        name = f"{p['id']}-speed"
        rows = [dict(direction=d, round=trial+1) for d in ('up', 'down')]
        try:
            restart_backend()
            a.call('measure_start', name=name, argv=argv, timeout=opts.seconds+opts.omit+25,
                   ip=loop, echo_port=echo_entry)
            while (raw := a.call('measure_poll', name=name)) is None:
                time.sleep(.15)
            result['loaded_latency_ms'].extend(raw['loaded_ms'])
            result['loaded_failures'] += raw['loaded_failures']
            if raw['code'] is None: raise RuntimeError('iperf3 timed out')
            if raw['code']: raise RuntimeError(raw['stdout'] or 'iperf3 exited with an error')
            doc = json.loads(raw['stdout'])
        except (ValueError, RuntimeError, OSError) as exc:
            for row in rows:
                row.update(status='failed', error=str(exc).replace(token, '[REDACTED]')[-1200:])
            return rows
        for row in rows:
            row.update(started=raw['started'], ended=raw['ended'])
            try:
                row.update(iperf_result(doc, reverse=(row['direction'] == 'down') != swapped,
                                        min_seconds=opts.seconds / 2), status='ok')
            except ValueError as exc:
                row.update(status='failed', error=str(exc).replace(token, '[REDACTED]')[-1200:])
        return rows
    created_interfaces = []
    notrack_applied = []
    mtu = min(1200, ar.get('mtu', 1500)-100, br.get('mtu', 1500)-100)
    try:
        if p['engine'] == 'native' and p.get('transport') == 'ipip':
            step('Setting up IPIP tunnel')
            name = 'tb' + secrets.token_hex(4)
            net = int(ipaddress.IPv4Address('198.18.0.0')) + 4 * secrets.randbelow(1 << 15)
            left, right = (str(ipaddress.IPv4Address(net + i)) for i in (1, 2))
            mtu = min(ar['mtu'], br['mtu']) - 20
            for node, src, dst, addr, peer in ((a, ar, br, left, right), (b, br, ar, right, left)):
                checked(node, ['ip', 'link', 'add', 'name', name, 'type', 'ipip',
                               'local', src['ip'], 'remote', dst['ip'], 'dev', src['interface']], timeout=5)
                created_interfaces.append((node, name))
                checked(node, ['ip', 'addr', 'add', addr, 'peer', peer, 'dev', name], timeout=5)
                checked(node, ['ip', 'link', 'set', 'dev', name, 'mtu', str(mtu), 'up'], timeout=5)

            loop = right
            entry = backend = free(b, loop)
            echo_entry = echo_backend = free(b, loop)
            echo_name = f"{p['id']}-latency"
            started.append((b, echo_name))
            b.call('echo', name=echo_name, ip=loop, port=echo_backend)
        elif p['engine'] == 'tuntunnel-core' and p.get('transport') == 'tun':
            step('Setting up L3 TUN tunnel')
            if a.target == b.target or ar['ip'] == br['ip']:
                raise RuntimeError('tt-tun requires two distinct endpoints')
            name = 'tt' + secrets.token_hex(4)
            net = int(ipaddress.IPv4Address('198.18.0.0')) + 4 * secrets.randbelow(1 << 15)
            left, right = (str(ipaddress.IPv4Address(net + i)) for i in (1, 2))
            auth = base64.b64encode(hashlib.sha256(('tuntunnel-core:' + token).encode()).digest()).decode()
            srv_local, srv_remote = (left, right) if reverse else (right, left)
            cli_local, cli_remote = (right, left) if reverse else (left, right)
            tmtu = min(1420, ar.get('mtu', 1500) - 80, br.get('mtu', 1500) - 80)
            launch(server, 'server', dict(
                mode='tun', listen=endpoint(sr['ip'], tunnel), connect=False,
                transport='tcpraw', token=auth, tun_name=name,
                tun_local=srv_local, tun_remote=srv_remote, tun_mtu=tmtu,
                heartbeat_sec=15, idle_timeout_sec=90, maps=[],
            ), 'tuntunnel-core')
            launch(client, 'client', dict(
                mode='tun', peer=endpoint(sr['ip'], tunnel), connect=True,
                transport='tcpraw', token=auth, tun_name=name,
                tun_local=cli_local, tun_remote=cli_remote, tun_mtu=tmtu,
                heartbeat_sec=15, idle_timeout_sec=90, maps=[],
            ), 'tuntunnel-core')
            created_interfaces.extend([(server, name), (client, name)])
            time.sleep(0.5)
            loop = right
            entry = backend = free(b, loop)
            echo_entry = echo_backend = free(b, loop)
            echo_name = f"{p['id']}-latency"
            started.append((b, echo_name))
            b.call('echo', name=echo_name, ip=loop, port=echo_backend)
        elif p['engine'] == 'spoof':
            step('Setting up Spoof + WireGuard tunnel')
            for node in (a, b):
                if not node.call('which', names=['wg']).get('wg'):
                    raise RuntimeError('spoof-wg requires wireguard-tools (wg) on both hosts')
            if ':' in ar['ip'] or ':' in br['ip']:
                raise RuntimeError('spoof-wg requires IPv4 endpoints')
            name = 'wg' + secrets.token_hex(4)
            net = int(ipaddress.IPv4Address('198.18.0.0')) + 4 * secrets.randbelow(1 << 15)
            left, right = (str(ipaddress.IPv4Address(net + i)) for i in (1, 2))
            recv_port = free(a, '0.0.0.0')
            local_wg_udp = free(a, '127.0.0.1')
            remote_wg_port = free(b, '0.0.0.0')
            a_priv = checked(a, ['wg', 'genkey'], timeout=5).strip()
            a_pub = checked(a, ['sh', '-c', f"printf '%s\\n' {shlex.quote(a_priv)} | wg pubkey"], timeout=5).strip()
            b_priv = checked(b, ['wg', 'genkey'], timeout=5).strip()
            b_pub = checked(b, ['sh', '-c', f"printf '%s\\n' {shlex.quote(b_priv)} | wg pubkey"], timeout=5).strip()
            a_key_path = a.write(f"{name}.key", a_priv + '\n')
            b_key_path = b.write(f"{name}.key", b_priv + '\n')
            spoof_ips = '\n'.join((
                '178.22.122.100', '185.51.200.2', '213.176.96.1', '194.225.62.1',
                '91.99.0.1', '2.144.0.2', '5.22.0.1', '31.7.6.1',
                '85.185.244.1', '79.127.127.4', '185.143.234.1', '2.188.0.1',
                '185.166.104.30', '2.189.68.126', '5.106.8.151', '5.106.10.204',
            )) + '\n'
            ip_file = a.write(f"{name}-ips.txt", spoof_ips)
            launch(b, 'server', dict(
                mode='remote', listen_port=tunnel, forward=f'127.0.0.1:{remote_wg_port}',
                client_ip=ar['ip'], client_port=recv_port, spoof_ip=br['ip'], spoof_port=tunnel,
                send_transport='udp', recv_transport='tcp',
            ), 'spoof')
            launch(a, 'client', dict(
                mode='local', listen=f'127.0.0.1:{local_wg_udp}', remote=br['ip'], remote_port=tunnel,
                recv_port=recv_port, spoof_ip_file=ip_file, spoof_port=443,
                send_transport='tcp', recv_transport='udp',
            ), 'spoof')
            for node, addr, peer, key_p, peer_pub, extra in (
                (b, right, left, b_key_path, a_pub, ['listen-port', str(remote_wg_port)]),
                (a, left, right, a_key_path, b_pub, ['endpoint', f'127.0.0.1:{local_wg_udp}', 'persistent-keepalive', '10']),
            ):
                checked(node, ['ip', 'link', 'add', name, 'type', 'wireguard'], timeout=5)
                created_interfaces.append((node, name))
                wg_args = ['wg', 'set', name] + (extra[:2] if extra[0] == 'listen-port' else []) + [
                    'private-key', key_p, 'peer', peer_pub, 'allowed-ips', f'{peer}/32'
                ] + (extra if extra[0] == 'endpoint' else [])
                checked(node, wg_args, timeout=5)
                checked(node, ['ip', 'addr', 'add', f'{addr}/30', 'dev', name], timeout=5)
                checked(node, ['ip', 'link', 'set', 'dev', name, 'mtu', '1280', 'up'], timeout=5)
            loop = right
            entry = backend = free(b, loop)
            echo_entry = echo_backend = free(b, loop)
            echo_name = f"{p['id']}-latency"
            started.append((b, echo_name))
            b.call('echo', name=echo_name, ip=loop, port=echo_backend)
        elif p.get('transport') == 'split-xhttp':
            # Measure upload across Iran-Abroad, and direct download locally on Abroad.
            if opts.udp or opts.objective == 'gaming':
                result.update(status='unsupported', reason='split-xhttp carries TCP/HTTP upload only')
                return result
            for node in (a, b):
                chk = node.call('run', argv=[node.inv['tools']['tuntunnel-core'], '-split-xhttp-support'], timeout=5)
                if chk.get('code') != 0:
                    result.update(status='unsupported', reason=f'{node.target}: tuntunnel-core lacks -split-xhttp-support')
                    return result
            step('Starting Split-XHTTP (Iran -> Foreign)')
            shared = getattr(opts, '_shared_cert', None)
            if shared:
                cert_pem, key_pem = shared
                b.write(f"{p['id']}-cert.pem", cert_pem)
                b.write(f"{p['id']}-key.pem", key_pem)
            else:
                checked(b, ['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
                            '-keyout', key, '-out', cert, '-days', '1', '-subj', '/CN=tunnel-bench.local',
                            '-addext', 'subjectAltName=DNS:tunnel-bench.local'], timeout=30)
                cert_pem = b.call('read', name=f"{p['id']}-cert.pem")
                key_pem = b.call('read', name=f"{p['id']}-key.pem")
            a_cert = a.write(f"{p['id']}-cert.pem", cert_pem)
            a_key = a.write(f"{p['id']}-key.pem", key_pem)
            pin = hashlib.sha256(ssl.PEM_cert_to_DER_cert(cert_pem)).hexdigest()
            dl_port = free(b, br['ip'])
            sink_code = (
                "import http.server, json, sys, time\n"
                "class H(http.server.BaseHTTPRequestHandler):\n"
                " protocol_version = 'HTTP/1.1'\n"
                " def log_message(self, *a): pass\n"
                " def do_GET(self):\n"
                "  body = b'0' * 262144 if self.path.endswith('/down') else b'ok'\n"
                "  self.send_response(200); self.send_header('Content-Length', str(len(body))); self.end_headers(); self.wfile.write(body)\n"
                " def do_POST(self):\n"
                "  rem = int(self.headers.get('Content-Length','0')); t0 = time.monotonic(); got = 0\n"
                "  while rem > 0:\n"
                "   chunk = self.rfile.read(min(65536, rem))\n"
                "   if not chunk: break\n"
                "   got += len(chunk); rem -= len(chunk)\n"
                "  body = json.dumps({'bytes': got, 'seconds': max(1e-6, time.monotonic()-t0)}).encode()\n"
                "  self.send_response(200); self.send_header('Content-Length', str(len(body))); self.end_headers(); self.wfile.write(body)\n"
                "http.server.ThreadingHTTPServer(('127.0.0.1', int(sys.argv[1])), H).serve_forever()\n"
            )
            sink_path = b.write(f"{p['id']}-sink.py", sink_code)
            sink_name = f"{p['id']}-sink"
            started.append((b, sink_name))
            b.call('start', name=sink_name, argv=['python3', sink_path, str(backend)], wait_port=backend)
            xpath = '/s/ttbench01'
            launch(b, 'server', dict(
                mode='split-xhttp-exit', listen=endpoint(br['ip'], tunnel),
                download_listen=endpoint(br['ip'], dl_port), xhttp_path=xpath,
                local_target=f'http://127.0.0.1:{backend}', cert=cert, key=key, max_streams=512, maps=[],
            ), 'tuntunnel-core')
            launch(a, 'client', dict(
                mode='split-xhttp-iran', listen=f'127.0.0.1:{entry}', xhttp_path=xpath,
                upload_target=f'https://{endpoint(br["ip"], dl_port)}', cert=a_cert, key=a_key,
                pin=pin, max_streams=512, rotate_min_sec=90, rotate_max_sec=150, maps=[],
            ), 'tuntunnel-core')
            probe_code = (
                "import http.client, json, ssl, sys, time\n"
                "ctx = ssl._create_unverified_context()\n"
                "host, port, xpath, count = sys.argv[1], int(sys.argv[2]), sys.argv[3], int(sys.argv[4])\n"
                "ms = []; fails = 0\n"
                "for i in range(count):\n"
                " try:\n"
                "  c = http.client.HTTPSConnection(host, port, timeout=4, context=ctx)\n"
                "  t0 = time.monotonic(); c.request('GET', xpath + '/ping'); r = c.getresponse(); r.read()\n"
                "  if r.status != 200: raise RuntimeError(f'status={r.status}')\n"
                "  ms.append(round((time.monotonic()-t0)*1000, 3))\n"
                "  if i == 0 and len(sys.argv) > 5:\n"
                "   c.request('GET', '/not-xhttp'); r2 = c.getresponse(); r2.read()\n"
                "   if r2.status != 404: raise RuntimeError(f'dpi404={r2.status}')\n"
                "  c.close()\n"
                " except Exception:\n"
                "  fails += 1\n"
                "print(json.dumps({'ms': ms, 'failures': fails}))\n"
            )
            a_probe = a.write(f"{p['id']}-probe.py", probe_code)
            b_probe = b.write(f"{p['id']}-probe.py", probe_code)
            deadline = time.monotonic() + opts.start_timeout
            first_ms = []
            while time.monotonic() < deadline:
                for node, name in started:
                    if node.call('status').get(name) is not None:
                        raise RuntimeError(f'{name} exited: ' + node.call('read', name=name + '.log')[-800:])
                pr = a.call('run', argv=['python3', a_probe, '127.0.0.1', str(entry), xpath, '1', 'dpi'], timeout=8)
                if pr.get('code') == 0 and pr.get('stdout'):
                    info = json.loads(pr['stdout'])
                    if info['ms']:
                        first_ms = info['ms']
                        break
                time.sleep(0.15)
            else:
                raise RuntimeError('split-xhttp upload probe failed before start timeout')
            dl_chk = b.call('run', argv=['python3', b_probe, br['ip'], str(dl_port), xpath, '1'], timeout=8)
            dl_ok = dl_chk.get('code') == 0 and bool(json.loads(dl_chk.get('stdout') or '{}').get('ms'))
            if not dl_ok:
                raise RuntimeError('split-xhttp foreign download listener check failed')
            if probe_only:
                result.update(status='ok', latency_ms=first_ms, download_listener_ok=True)
                return result
            step('Probing Split-XHTTP RTT')
            pr4 = json.loads(checked(a, ['python3', a_probe, '127.0.0.1', str(entry), xpath, '4'], timeout=20))
            result['latency_ms'] = pr4['ms']
            result['latency_failures'] = pr4['failures']
            result['download_listener_ok'] = True
            up_code = (
                "import concurrent.futures, hashlib, http.client, json, ssl, sys, time\n"
                "port, xpath, secs, streams = int(sys.argv[1]), sys.argv[2], float(sys.argv[3]), int(sys.argv[4])\n"
                "download = len(sys.argv) > 5; host = sys.argv[5] if download else '127.0.0.1'\n"
                "ctx = ssl._create_unverified_context(); payload = b'0' * 262144; stop = time.monotonic() + secs\n"
                "buckets = {}\n"
                "def worker():\n"
                " tot = 0; c = http.client.HTTPSConnection(host, port, timeout=10, context=ctx)\n"
                " while time.monotonic() < stop:\n"
                "  if download:\n"
                "   if c.sock is None:\n"
                "    c.connect()\n"
                "    if hashlib.sha256(c.sock.getpeercert(binary_form=True)).hexdigest() != sys.argv[6]: raise RuntimeError('download TLS pin mismatch')\n"
                "   c.request('GET', xpath + '/down')\n"
                "  else: c.request('POST', xpath + '/up', body=payload)\n"
                "  r = c.getresponse(); raw = r.read()\n"
                "  if r.status != 200: raise RuntimeError(f'HTTP status={r.status}')\n"
                "  got = len(raw) if download else json.loads(raw)['bytes']\n"
                "  if got != len(payload): raise RuntimeError('incomplete transfer')\n"
                "  tot += got\n"
                "  sec = int(time.monotonic()); buckets[sec] = buckets.get(sec, 0) + got\n"
                " c.close(); return tot\n"
                "t0 = time.monotonic()\n"
                "with concurrent.futures.ThreadPoolExecutor(max_workers=streams) as ex:\n"
                " total = sum(ex.map(lambda _: worker(), range(streams)))\n"
                "dt = max(1e-6, time.monotonic() - t0)\n"
                "ivs = [round(v * 8 / 1e6, 3) for _, v in sorted(buckets.items()) if v > 0] or [round(total * 8 / dt / 1e6, 3)]\n"
                "print(json.dumps({'bytes_received': total, 'mbps': round(total * 8 / dt / 1e6, 3), 'interval_mbps': ivs, 'retransmits': 0}))\n"
            )
            a_up = a.write(f"{p['id']}-up.py", up_code)
            b_down = b.write(f"{p['id']}-down.py", up_code)
            foreign_runs = []
            for node in (a, b):
                names = [name for n, name in started if n is node and not name.endswith('-sink')]
                node.call('resources_start', id=p['id'], names=names)
                metered.append(node)
            for trial in range(opts.rounds):
                step(f'Round {trial+1}/{opts.rounds}: Split-XHTTP upload (IR->AB)')
                t_start = time.monotonic()
                ur = a.call('run', argv=['python3', a_up, str(entry), xpath, str(opts.seconds), str(opts.streams)],
                            timeout=opts.seconds + opts.omit + 25)
                t_end = time.monotonic()
                if ur.get('code') == 0 and ur.get('stdout'):
                    m = json.loads(ur['stdout'])
                    result['runs'].append(dict(direction='up', round=trial+1, status='ok', started=t_start, ended=t_end, **m))
                else:
                    result['runs'].append(dict(direction='up', round=trial+1, status='failed', started=t_start, ended=t_end,
                                               error=(ur.get('stderr') or ur.get('stdout') or 'upload failed')[-400:]))
                lr = a.call('run', argv=['python3', a_probe, '127.0.0.1', str(entry), xpath, '2'], timeout=12)
                if lr.get('code') == 0 and lr.get('stdout'):
                    li = json.loads(lr['stdout'])
                    result['loaded_latency_ms'].extend(li['ms'])
                    result['loaded_failures'] += li['failures']
                dr = b.call('run', argv=['python3', b_down, str(dl_port), xpath, str(opts.seconds),
                                        str(opts.streams), br['ip'], pin], timeout=opts.seconds + 25)
                dl = json.loads(dr['stdout']) if dr.get('code') == 0 and dr.get('stdout') else {}
                if dl.get('bytes_received', 0) > 0 and dl.get('mbps', 0) > 0:
                    foreign_runs.append(dict(round=trial+1, status='ok', **dl))
                else:
                    foreign_runs.append(dict(round=trial+1, status='failed', reason='no complete Foreign download'))
            foreign_rates = [r['mbps'] for r in foreign_runs if r['status'] == 'ok']
            result['foreign_download'] = dict(origin='abroad', scope='local-exit', runs=foreign_runs,
                status='ok' if len(foreign_rates) == opts.rounds else 'partial' if foreign_rates else 'failed',
                mbps=statistics.median(foreign_rates) if foreign_rates else None)
            resources = [node.call('resources_end', id=p['id']) for node in metered]
            metered.clear()
            split = summarize_directions(result['runs'], [], result['latency_ms'], result['loaded_latency_ms'], opts.rounds, expected='up')
            result['direct'], result['reverse'] = split['direct'], split['reverse']
            summary = split['summary']
            if summary:
                transferred = sum(r.get('bytes_received', 0) for r in result['runs'])
                summary.update(rss_peak_mib=sum(r['rss_peak_bytes'] for r in resources)/2**20,
                               cpu_seconds=sum(r['cpu_seconds'] for r in resources),
                               cpu_seconds_per_gib=sum(r['cpu_seconds'] for r in resources)/(transferred/2**30) if transferred else None)
                result['summary'] = summary
                if result['foreign_download']['status'] != 'ok':
                    result['reason'] = 'Foreign local download incomplete'
                result['status'] = 'ok' if (split['status'] == 'ok' and summary['stability'] == 1
                                            and result['foreign_download']['status'] == 'ok'
                                            and not result['latency_failures'] and not result['loaded_failures']) else 'partial'
            else:
                result['status'] = 'failed'
                result['reason'] = split['reason'] or 'split-xhttp upload failed'
            result['parameters'] = dict(OBJECTIVES[opts.objective], streams=opts.streams,
                                        seconds=opts.seconds, rounds=opts.rounds, pool=opts.pool, mtu=mtu)
            result['mode'] = 'HTTP/2 upload (Direct AB download)'
            result['ports'] = dict(tunnel=tunnel, download=dl_port, entry=entry, backend=backend)
            return result
        else:
            step('Starting tunnel & TLS')
            naive = (p.get('transport') or '').startswith('naive-')
            shared = None if naive else getattr(opts, '_shared_cert', None)
            if shared:
                cert_pem, key_pem = shared
                server.write(f"{p['id']}-cert.pem", cert_pem)
                server.write(f"{p['id']}-key.pem", key_pem)
            else:
                checked(server, ['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
                                 '-keyout', key, '-out', cert, '-days', '1', '-subj', '/CN=tunnel-bench.local',
                                 '-addext', 'subjectAltName=DNS:tunnel-bench.local' + (',IP:'+sr['ip'] if naive else '')], timeout=30)
                cert_pem = server.call('read', name=f"{p['id']}-cert.pem")
            client.write(f"{p['id']}-ca.pem", cert_pem)
            if p['engine'] == 'rathole' and p['transport'] == 'tls':
                server.call('pkcs12', name=f"{p['id']}-key.pem.p12", key=key, cert=cert, password=token)
            if p.get('extended'):
                ap, dest = free(client,'127.0.0.1'), free(server,'127.0.0.1')
                maps = [dict(entry=endpoint(loop,src), target=endpoint(loop,dst),network='both' if src==entry and (opts.udp or opts.objective=='gaming') else 'tcp')
                        for src,dst in ((entry,backend),(echo_entry,echo_backend))]
                echo_name = f"{p['id']}-latency"
                started.append((b, echo_name))
                b.call('echo', name=echo_name, ip=loop, port=echo_backend)
                for node,role in ((server,'server'),(client,'client')):
                    items = extended_bundle(p,node is server,sr['ip'],sr['ip'],tunnel,ap,dest,maps,token,
                                            cert if node is server else ca,key,cert_pem,'tunnel-bench.local',opts.objective)
                    for item in items:
                        launch(node,role+'-'+item['engine'],item['config'],item['engine'])
            else:
                bp_ip, bp_client_ip, bp_port = sr['ip'], cr['ip'], tunnel
                if p.get('outer_tls'):
                    inner, bridge = free(server, loop), free(client, loop)
                    adapter = dict(engine='sing-box', transport=None)
                    ss, cs = configs(adapter, sr['ip'], cr['ip'], tunnel, bridge, inner, token,
                                     cert, key, cert_pem, ca, objective=opts.objective)
                    launch(server, 'tls-server', ss, 'sing-box')
                    launch(client, 'tls-client', cs, 'sing-box')
                    bp_ip, bp_client_ip, bp_port = loop, loop, inner
                mtu = min(1200, ar['mtu']-100, br['mtu']-100)
                if mtu < 576: raise ValueError('selected interface MTU too small')
                profile = dict(p, camouflage=getattr(opts, 'camouflage', 'www.microsoft.com:443'))
                if p['engine'] == 'gost' and p['transport'] == 'relay+dtls':
                    profile['reliable_ports'] = (free(client, loop), free(server, loop))
                if wrapped:
                    relay, bridge_dst = free(server, loop), free(client, loop)
                    profile = dict(profile, direction='reverse')
                else:
                    relay, bridge_dst = entry, backend
                sc, cc = configs(profile, bp_ip, bp_client_ip, bp_port, relay, bridge_dst, token, cert, key,
                                 cert_pem, ca, opts.streams, opts.pool, opts.objective, mtu,
                                 not wrapped and (opts.udp or opts.objective == 'gaming'),
                                 None if wrapped else echo_entry, None if wrapped else echo_backend)
                if p.get('notrack'):
                    tag = f"tb-{p['id'][:16]}-{tunnel}"
                    for node, inf, outf in ((server, '--dport', '--sport'), (client, '--sport', '--dport')):
                        for ch, fl in (('PREROUTING', inf), ('OUTPUT', outf)):
                            rule = ['iptables', '-t', 'raw', '-A', ch, '-p', 'tcp', fl, str(tunnel), '-m', 'comment', '--comment', tag, '-j', 'NOTRACK']
                            checked(node, rule, timeout=5)
                            notrack_applied.append((node, ['iptables', '-t', 'raw', '-D', *rule[4:]]))
                if p.get('outer_tls'):
                    cc = cc.replace(endpoint(loop, inner), endpoint(loop, bridge))
                echo_name = f"{p['id']}-latency"
                started.append((b, echo_name))
                b.call('echo', name=echo_name, ip=loop, port=echo_backend)
                launch(server, 'server', sc, engines[0])
                launch(client, 'client', cc, engines[0])
                if wrapped:
                    auth = base64.b64encode(hashlib.sha256(('tuntunnel-core:' + token).encode()).digest()).decode()
                    core = dict(mode='reverse', token=auth, maps=[
                        dict(entry=endpoint(loop, src), target=endpoint(loop, dst),
                             network='both' if (opts.udp or opts.objective == 'gaming') and src == entry else 'tcp')
                        for src, dst in ((entry, backend), (echo_entry, echo_backend))])
                    launch(client, 'core-listener', dict(core, listen=endpoint(loop, bridge_dst), connect=False), 'tuntunnel-core')
                    launch(server, 'core-dialer', dict(core, peer=endpoint(loop, relay), connect=True), 'tuntunnel-core')
        step('Waiting handshake')
        deadline = time.monotonic()+opts.start_timeout
        while time.monotonic() < deadline:
            for node, name in started:
                if node.call('status').get(name) is not None:
                    raise RuntimeError(name+' exited: '+node.call('read', name=name+'.log')[-1500:])
            probe = a.call('latency', ip=loop, port=echo_entry, count=1, timeout=2)
            if probe['ms']:
                break
            time.sleep(.15)
        else: raise RuntimeError('no end-to-end echo before start timeout')
        if probe_only:
            result.update(status='ok', latency_ms=probe['ms'])
            return result
        step('Probing RTT')
        probes = a.call('latency', ip=loop, port=echo_entry, count=4, timeout=4)
        result['latency_ms'] = probes['ms']
        result['latency_failures'] = probes['failures']
        for node in (a, b):
            names = [name for n, name in started if n is node and not name.endswith('-latency')]
            node.call('resources_start', id=p['id'], names=names)
            metered.append(node)
        started.append((b, iperf_name))
        started.append((a, f"{p['id']}-speed"))
        for trial in range(opts.rounds):
            result['runs'].extend(measure(trial, opts.udp))
            if opts.objective == 'gaming':
                result['udp_runs'].extend(measure(trial, udp=True, gaming=True))
        resources = [node.call('resources_end', id=p['id']) for node in metered]
        metered.clear()
        split = summarize_directions(result['runs'], result['udp_runs'],
                                     result['latency_ms'], result['loaded_latency_ms'], opts.rounds)
        result['direct'] = split['direct']
        result['reverse'] = split['reverse']
        summary = split['summary']
        if summary:
            transferred = sum(r.get('bytes_received', 0) for r in result['runs']+result['udp_runs'])
            summary.update(rss_peak_mib=sum(r['rss_peak_bytes'] for r in resources)/2**20,
                           cpu_seconds=sum(r['cpu_seconds'] for r in resources),
                           cpu_seconds_per_gib=sum(r['cpu_seconds'] for r in resources)/(transferred/2**30)
                           if transferred else None)
            udp = result['udp_runs']
            result['gaming_udp_ok'] = bool(udp) and all(r['status'] == 'ok' and
                r.get('loss_percent') is not None and r.get('jitter_ms') is not None for r in udp)
            if result['gaming_udp_ok']:
                summary.update(udp_loss_percent=max(r['loss_percent'] for r in udp),
                               udp_jitter_ms=max(r['jitter_ms'] for r in udp))
            result['summary'] = summary
            result['status'] = 'ok' if (split['status'] == 'ok' and summary['stability'] == 1
                and not result['latency_failures'] and not result['loaded_failures']
                and (opts.objective != 'gaming' or result['gaming_udp_ok'])) else 'partial'
            if result['status'] == 'partial':
                result['reason'] = split['reason'] or (
                    'incomplete transfer, idle/loaded echo failure, or missing gaming UDP metrics')
        else:
            result['status'] = 'failed'
            result['reason'] = split['reason'] or 'missing successful transfer in measured direction'
        result['parameters'] = dict(OBJECTIVES[opts.objective], streams=opts.streams,
                                    seconds=opts.seconds, rounds=opts.rounds, pool=opts.pool, mtu=mtu)
        result['mode'] = 'UDP application' if opts.udp else 'TCP application'
        result['ports'] = dict(tunnel=tunnel, entry=entry, backend=backend,
                               echo_entry=echo_entry, echo_backend=echo_backend)
    except (ValueError, RuntimeError, OSError) as e:
        result['reason'] = str(e).replace(token, '[REDACTED]')[-2500:]
    finally:
        for node in metered:
            try: node.call('resources_end', id=p['id'])
            except (RuntimeError, OSError): pass
        for node, name in reversed(started):
            try: node.call('stop', name=name)
            except (RuntimeError, OSError): pass
        try: b.call('stop', name=f"{p['id']}-iperf")
        except (RuntimeError, OSError): pass
        for node, del_cmd in notrack_applied:
            try: node.call('run', argv=del_cmd, timeout=5)
            except Exception: pass
        for node, ifname in created_interfaces:
            try: node.call('run', argv=['ip', 'link', 'del', 'dev', ifname], timeout=5)
            except Exception: pass
    return result


SCRIPT_GUIDE = {
    'gost': {
        'short': 'GOST v3',
        'direct_script': 'GOST (Direct: Iran=-F -> Abroad=-L)',
        'reverse_script': 'GOST (Reverse: Iran=-L ?bind=true <- Abroad=-F rtcp://)',
        'install_cmd': 'https://github.com/go-gost/gost',
    },
    'rathole': {
        'short': 'Rathole (Rust)',
        'direct_script': 'Rathole Direct (Iran=client -> Abroad=server)',
        'reverse_script': 'Rathole Reverse (Iran=server <- Abroad=client)',
        'install_cmd': 'https://github.com/rathole-org/rathole',
    },
    'backhaul': {
        'short': 'Backhaul (Musixal)',
        'direct_script': 'Backhaul Direct (Iran=client -> Abroad=server)',
        'reverse_script': 'Backhaul Reverse (Iran=server <- Abroad=client)',
        'install_cmd': 'https://github.com/Musixal/Backhaul',
    },
    'backpack': {
        'short': 'BackPack / Backhaul',
        'direct_script': 'BackPack (Direct: Iran=client -> Abroad=server) / Backhaul',
        'reverse_script': 'BackPack (Reverse: Iran=server <- Abroad=client) / Backhaul',
        'install_cmd': 'bash <(curl -fsSL https://raw.githubusercontent.com/AminMGMT/BackPack/main/install.sh)',
    },
    'sing-box': {
        'short': 'sing-box / 3x-ui',
        'direct_script': 'sing-box / 3x-ui (Direct: Iran=outbound -> Abroad=inbound)',
        'reverse_script': 'BackPack or FRP+sing-box (Reverse: Iran=server <- Abroad=client)',
        'install_cmd': 'bash <(curl -fsSL https://sing-box.app/install.sh)  # or 3x-ui / BackPack',
    },
    'xray': {
        'short': '3x-ui / Xray-core',
        'direct_script': '3x-ui / Xray (Direct: Iran=outbound -> Abroad=inbound)',
        'reverse_script': '3x-ui / Xray Reverse (Iran=Bridge <- Abroad=Portal) or BackPack',
        'install_cmd': 'bash <(curl -Ls https://raw.githubusercontent.com/mhsanaei/3x-ui/master/install.sh)',
    },
    'kariz': {
        'short': 'Kariz Panel',
        'direct_script': 'Kariz (Direct: Entry -> Exit)',
        'reverse_script': 'Kariz (Reverse: Entry <- Exit)',
        'install_cmd': 'bash <(curl -fsSL https://raw.githubusercontent.com/Erfan-XRay/Kariz/main/scripts/kariz.sh)',
    },
    'pango': {
        'short': 'Pango / Pangolin',
        'direct_script': 'Pangolin (Direct Tunnel)',
        'reverse_script': 'Pangolin (Reverse Tunnel / Newt Client)',
        'install_cmd': 'bash <(curl -fsSL https://install.pangolin.network)  # or docker run fosrl/pangolin',
    },
    'native': {
        'short': 'Linux Native Kernel',
        'direct_script': 'ip tunnel add ... mode ipip / gre (Kernel Native)',
        'reverse_script': 'ip tunnel add ... mode ipip / gre (Kernel Native)',
        'install_cmd': 'apt-get install -y iproute2 iptables',
    },
    'spoof': {
        'short': 'Spoof Tunnel + WireGuard',
        'direct_script': 'tuntunnel create --profile spoof-wg (Iran local -> Foreign remote)',
        'reverse_script': 'Direct only (Iran local -> Foreign remote)',
        'install_cmd': 'apt-get install -y wireguard-tools; tuntunnel spoof-test',
    },

    'tuntunnel-core': {
        'short': 'TunTunnel Core',
        'direct_script': 'TunTunnel Core (Direct: IR->AB)',
        'reverse_script': 'TunTunnel Core (Reverse: AB->IR)',
        'install_cmd': 'Built-in tuntunnel-core',
    },
}


def tunnel_scripts(profile_id, engine=None):
    if not engine:
        engine = next((p['engine'] for p in PROFILES if p['id'] == profile_id), 'backpack')
    if profile_id.startswith('kariz-'):
        return dict(SCRIPT_GUIDE['kariz'])
    if profile_id.startswith('pango-'):
        return dict(SCRIPT_GUIDE['pango'])

    if profile_id.startswith('native-'):
        return dict(SCRIPT_GUIDE['native'])

    info = dict(SCRIPT_GUIDE.get(engine, SCRIPT_GUIDE['backpack']))
    if profile_id in ('bp-tcpmux-tls', 'bp-wsmux-tls', 'bp-wssmux', 'kcp-aes'):
        info['short'] = 'BackPack / Backhaul'
    elif profile_id in ('tuic-udp', 'hysteria2-udp', 'quic-tls'):
        info['short'] = 'sing-box / Hysteria2'
    return info


def display_metrics(row):
    summary = row.get('summary') or {}
    idle = row.get('latency_ms') or []
    loaded = row.get('loaded_latency_ms') or []
    samples = loaded or idle
    rtt = summary.get('loaded_rtt_p95_ms') or summary.get('rtt_p95_ms') or (percentile(samples, .95) if samples else None)
    ping = f'{rtt:.1f}' if rtt is not None else '-'
    score = row['stability_score'] if 'stability_score' in row else stability_score(row)
    return ping, '-' if score is None else f'{score}/10'


def stability_score(row):
    status = row.get('status')
    if status in ('filtered', 'failed'):
        return 0
    if status not in ('ok', 'partial'):
        return None
    summary = row.get('summary') or {}
    stability, cv = summary.get('stability'), summary.get('throughput_cv')
    echo_ok = len(row.get('latency_ms', [])) + len(row.get('loaded_latency_ms', []))
    if stability is None or not math.isfinite(stability) or cv is None or not math.isfinite(cv) or cv < 0 or not echo_ok:
        return 0
    # Short-run completion × echo success × throughput consistency, not uptime.
    echo_total = echo_ok + row.get('latency_failures', 0) + row.get('loaded_failures', 0)
    return round(10 * max(0, min(1, stability)) * (echo_ok / echo_total) / (1 + cv))


def top_recommendations(report):
    rows = {r['profile']: r for r in report.get('results', [])}
    labels = {'direct': 'Direct (Iran initiates)', 'reverse': 'Reverse (Foreign initiates)', 'symmetric': 'Symmetric (IPIP)'}
    return [(pid, labels.get(rows.get(pid, {}).get('carrier_direction') or
                             rows.get(pid, {}).get('speed_orientation'), 'Not recorded'))
            for pid in report.get('ranking', [])[:4]]


def setup_commands(report, top=None):
    """One `tuntunnel create` per top-ranked transport, carrying the exact tested objective params."""
    obj = report.get('objective') or 'balance-speed'
    a_ip = (report.get('a') or {}).get('chosen', {}).get('ip')
    b_ip = (report.get('b') or {}).get('chosen', {}).get('ip')
    maps = report.get('settings', {}).get('maps') or '443=443'
    if not (a_ip and b_ip):
        return []
    rows = {r.get('profile'): r for r in report.get('results', [])}
    out = []
    for pid in report.get('ranking', [])[:top]:
        r = rows.get(pid) or {}
        cmd = (f'tuntunnel create --profile {pid} --iran-ip {a_ip} --abroad-ip {b_ip} --side iran '
               f'--maps {maps} --tune {obj} --pool {report.get("settings", {}).get("pool", 48)}')
        way = r.get('carrier_direction') or r.get('speed_orientation')
        if way in ('direct', 'reverse') and r.get('engine') != 'native':
            cmd += f' --direction {way}'
        out.append((pid, cmd + ' -y'))
    return out


def report_rates(row):
    s = row.get('summary') or {}
    return (s.get('up_mbps', (row.get('direct') or {}).get('mbps')),
            s.get('down_mbps', (row.get('reverse') or {}).get('mbps')))


def download_label(row, fallback):
    if row.get('one_way') != 'up':
        return fallback
    dl = row.get('foreign_download')
    if dl is None:
        return 'DIRECT AB'
    value = dl.get('mbps')
    return f'{value:.2f} AB' if value else 'FAILED AB'


def measured_rows(report):
    rows = [r for r in report.get('results', []) if r.get('status') in ('ok', 'partial')
            and any(type(v) in (float, int) and math.isfinite(v) and v > 0 for v in report_rates(r))]
    objective = report.get('objective') or report.get('settings', {}).get('objective') or 'balance-speed'
    return sorted(rows, key=lambda r: (r['status'] == 'ok', rank_key(r, objective)), reverse=True)


def top_lines(report):
    rows = {r['profile']: r for r in measured_rows(report)}
    def rate(x):
        return f'{x:.1f}' if x and x > 0 else '-'
    for i, (pid, way) in enumerate(top_recommendations(report), 1):
        if pid not in rows:
            continue
        row = rows[pid]
        up, down = report_rates(row)
        ping, score = display_metrics(row)
        mode = {'Direct': 'D', 'Reverse': 'R', 'Symmetric': 'S'}.get(way.split()[0], '-')
        yield f'{i}. {pid} [{mode}]'
        yield (f'   ↓{download_label(row, rate(down))} ↑{rate(up)} Mbps'
               f' | Ping {ping} ms | Stability {score}')


def print_results(report, board=None):
    results = measured_rows(report)
    ranking = [r['profile'] for r in results]
    obj_key = report.get('objective') or report.get('settings', {}).get('objective') or 'balance-speed'
    obj_name = OBJECTIVES.get(obj_key, {}).get('name', obj_key)
    line = '+' + '-' * 143 + '+'
    title = f'TUNTUNNEL BENCHMARK SUMMARY · {obj_name}'
    path_line = selected_path(report.get('a', {}).get('chosen', {}), report.get('b', {}).get('chosen', {}))
    hdr = f'| {"#":>2} | {"PROFILE":<22} | {"MODE":<8} | {"STATUS":<8} | {"UPLOAD (IR-AB)":>15} | {"DOWNLOAD (AB-IR)":>16} | {"RTT p95":>9} | {"STABILITY":>9} | {"DETAILS / REASON":<25} |'
    rows = [line,hdr,line]
    for i, r in enumerate(results, 1):
        pid = r.get('profile', '-')
        scr = (r.get('carrier_direction') or r.get('speed_orientation') or '-').upper()[:8]
        st = (r.get('status') or 'failed').upper()

        s = r.get('summary') or {}
        d_mbps, rev_mbps = report_rates(r)
        d_str = f'{d_mbps:.2f} Mbps' if isinstance(d_mbps, (int, float)) and d_mbps > 0 else '-'
        r_str = download_label(r, f'{rev_mbps:.2f} Mbps' if isinstance(rev_mbps, (int, float)) and rev_mbps > 0 else '-')
        ping, score = display_metrics(r)
        rtt_str = f'{ping} ms' if ping != '-' else '-'
        if s.get('udp_jitter_ms') is not None:
            note = f'jit={s["udp_jitter_ms"]:.1f}ms loss={s.get("udp_loss_percent", 0):.1f}%'
        elif s.get('rtt_p50_ms') is not None:
            note = f'p50={s["rtt_p50_ms"]:.1f}ms rtx={s.get("retransmits", 0)}'
        else:
            note = r.get('speed_orientation', 'measured')
        rows.append(f'| {i:>2} | {pid:<22} | {scr:<8} | {st:<8} | {d_str:>15} | {r_str:>16} | {rtt_str:>9} | {score:>9} | {note[:25]:<25} |')
    rows.append(line)
    if board is None:
        print(title, path_line, *rows, sep='\n')
    else:
        board.update(line=title, rows=rows)
        print(path_line)
    if any(r.get('foreign_download') for r in results):
        print('AB = Mbps measured locally at the Foreign exit; not used for ranking.')
    if ranking:
        print('TOP TRANSPORTS | ↓ Download ↑ Upload | Ping p95 | Stability')
        print(*top_lines(dict(report, ranking=ranking)), sep='\n')
    else:
        print('No transport qualified.')


def both_links_failed(connection):
    statuses = {connection.get(side, {}).get('status') for side in ('direct', 'reverse')}
    return 'failed' in statuses and statuses <= {'failed', 'not-applicable'}


def format_saved_table(report):
    """Keep full diagnostics in JSON; show measured transports only."""
    obj_key = report.get('objective') or report.get('settings', {}).get('objective') or 'balance-speed'
    obj_name = OBJECTIVES.get(obj_key, {}).get('name', obj_key)
    a_ip = (report.get('a') or {}).get('chosen', {}).get('ip') or '-'
    b_ip = (report.get('b') or {}).get('chosen', {}).get('ip') or '-'
    dur = report.get('duration_seconds', 0)
    pool = report.get('settings', {}).get('pool', 48)
    ts = time.strftime('%Y-%m-%d %H:%M:%S UTC', time.gmtime())

    all_rows = report.get('results', [])
    passed = []
    for r in measured_rows(report):
        s = r.get('summary') or {}
        d, rv = report_rates(r)
        d_ok = isinstance(d, (int, float)) and d > 0
        r_ok = isinstance(rv, (int, float)) and rv > 0
        passed.append((r, d if d_ok else None, rv if r_ok else None, s))

    cols = [('#', 3, '>'), ('TRANSPORT', 24, '<'), ('ENGINE', 14, '<'),
            ('UPLOAD (IR-AB)', 15, '>'), ('DOWNLOAD (AB-IR)', 16, '>'),
            ('PING p50', 9, '>'), ('PING p95', 9, '>'), ('STABILITY', 9, '>'), ('RAM', 8, '>'), ('STATUS', 8, '^')]
    bar = lambda l, m, r: l + m.join('─' * (w + 2) for _, w, _ in cols) + r
    row_line = lambda vals: '│' + '│'.join(f' {v:{al}{w}} ' for v, (_, w, al) in zip(vals, cols)) + '│'
    inner_w = sum(w + 2 for _, w, _ in cols) + len(cols) - 1

    out = [
        f'┌{"─" * inner_w}┐',
        f'│ {f"TUNTUNNEL BENCHMARK RESULT · {ts}":<{inner_w - 2}} │',
        f'│ {f"Profile: {obj_name} ({obj_key}) | Path: {a_ip} <-> {b_ip} | Shown: {len(passed)}/{len(all_rows)} | {dur:.1f}s | Pool: {pool}"[:inner_w - 2]:<{inner_w - 2}} │',
        bar('├', '┬', '┤'),
        row_line([t for t, _, _ in cols]),
        bar('├', '┼', '┤'),
    ]
    if not passed:
        out.append(f'│ {"No transport to display.":<{inner_w - 2}} │')
    else:
        for i, (r, d, rv, s) in enumerate(passed, 1):
            p50 = s.get('rtt_p50_ms')
            ping, score = display_metrics(r)
            ram = s.get('rss_peak_mib')
            connection = r.get('connection', {})
            def rate(value):
                if value is not None:
                    return f'{value:.1f} Mbps'
                return '-' if connection else '✗'
            status = 'OK' if r.get('status') == 'ok' else 'PARTIAL'

            vals = [
                str(i),
                r.get('profile') or '-',
                (r.get('engine') or '-')[:14],
                rate(d),
                download_label(r, rate(rv)),
                f'{p50:.1f} ms' if isinstance(p50, (int, float)) and p50 > 0 else '✗',
                f'{ping} ms' if ping != '-' else '-',
                score,
                f'{ram:.1f} M' if isinstance(ram, (int, float)) and ram > 0 else '-',
                status,
            ]
            out.append(row_line(vals))
    out.append(bar('└', '┴', '┘'))
    if any(r.get('foreign_download') for r, *_ in passed):
        out.append('AB = Mbps measured locally at the Foreign exit; not used for ranking.')
    out.append(selected_path(report.get('a', {}).get('chosen', {}), report.get('b', {}).get('chosen', {})))

    if 'results' in report:
        report = dict(report, ranking=[r['profile'] for r, *_ in passed])
    if report.get('ranking'):
        out.append('TOP TRANSPORTS | ↓ Download ↑ Upload | Ping p95 | Stability')
        out.extend(top_lines(report))
    cmds = setup_commands(report)
    if cmds:
        out.append('')
        out.append('ONE-COMMAND SETUP (run on Iran server; then on Foreign: tuntunnel link apply <link>):')
        for i, (pid, cmd) in enumerate(cmds, 1):
            out.append(f'  {i}. {pid}')
            out.append(f'     {cmd}')

    return '\n'.join(out) + '\n'


def save_text_report(text, directory=None, filename=None, keep=3):
    """Save timestamped benchmark text report in ~/tuntunnel (/root/tuntunnel), keeping the 3 newest."""
    rdir = pathlib.Path(directory or os.environ.get('TT_REPORT_DIR') or (pathlib.Path.home() / 'tuntunnel')).expanduser()
    rdir.mkdir(parents=True, exist_ok=True)
    if not filename:
        filename = f"benchmark-{time.strftime('%Y%m%d-%H%M%S', time.gmtime())}.txt"
    dst = rdir / filename
    n = 1
    while dst.exists():
        stem = filename[:-4] if filename.endswith('.txt') else filename
        dst = rdir / f'{stem}-{n}.txt'
        n += 1
    clean = re.sub(r'\x1b\[[0-9;]*m', '', text)
    with tempfile.NamedTemporaryFile(dir=rdir, mode='w', encoding='utf-8', delete=False) as f:
        tmp = pathlib.Path(f.name)
        try:
            f.write(clean)
            f.close()
            tmp.replace(dst)
        finally:
            tmp.unlink(missing_ok=True)
    files = sorted(rdir.glob('benchmark-*.txt'), key=lambda p: (p.stat().st_mtime_ns, p.name), reverse=True)
    for old in files[keep:]:
        old.unlink(missing_ok=True)
    return dst


def save_report(path, report):
    # Temp configs/tokens stay on hosts and are removed on EOF; report contains no secrets.
    path = pathlib.Path(path).expanduser().resolve()
    path.parent.mkdir(parents=True, exist_ok=True)
    def json_value(value):
        if isinstance(value, dict):
            return {k: json_value(v) for k, v in value.items()}
        if isinstance(value, (list, tuple)):
            return [json_value(v) for v in value]
        return None if isinstance(value, float) and not math.isfinite(value) else value

    temporary = path.with_suffix(path.suffix + '.tmp')
    with open(os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), 'w') as f:
        json.dump(json_value(report), f, ensure_ascii=False, indent=2, allow_nan=False)
    temporary.replace(path)
    return path


def benchmark_batches(tasks, size, pause=8):
    """Split tasks into worker-sized batches, pausing so the link settles between them."""
    for start in range(0, len(tasks), size):
        if start and pause:
            time.sleep(pause)
        yield tasks[start:start + size]


def benchmark_scopes():
    labels = {'sing-box-xray':'sing-box + Xray', 'gost':'GOST', 'tuntunnel-core':'TunTunnel Core'}
    groups = {}
    for p in PROFILES:
        engine = p['engine']
        key = 'sing-box-xray' if engine in ('sing-box', 'xray') else engine
        groups.setdefault(key, []).append(p['id'])
    scopes = {'all': ('All transports', [p['id'] for p in PROFILES])}
    for way in ('reverse', 'direct'):
        scopes[way] = (way.title() + ' only', [p['id'] for p in PROFILES if way in benchmark_directions(p)])
    other = []
    for engine in dict.fromkeys([*labels, *groups]):
        if engine == 'backpack' or len(groups.get(engine, [])) < 10:
            other.extend(groups.get(engine, []))
        else:
            scopes[engine] = (labels.get(engine, engine), groups[engine])
    if other:
        scopes['other'] = ('Other engines', other)
    return scopes


def resolve_scope(local, peer):
    if peer not in benchmark_scopes() or (local != peer and 'all' not in (local, peer)):
        raise ValueError('Different benchmark scopes. Select the same category on both servers.')
    return peer if local == 'all' else local


def choose_scope(scopes):
    print(f'\n{B_LINE}\n  {B_TITLE}◆ Select Benchmark Scope{B_RST}\n{B_LINE}')
    for i, (label, ids) in enumerate(scopes.values(), 1):
        print(f'  {B_TITLE}[{i}]{B_RST} {label} {B_INFO}({len(ids)}){B_RST}')
    small = set(scopes.get('other', ('', []))[1])
    if small:
        engines = sorted({p['engine'] for p in PROFILES if p['id'] in small})
        print(f'      {B_INFO}{", ".join(engines)}{B_RST}')
    print('  [0] Back' + ('    [00] Main Menu' if __name__ == '__bench__' else ''))
    while True:
        try: value = input('  Select an option [1]: ').strip().lower() or '1'
        except EOFError: return None
        if value in ('0','00','b','back','q','quit','exit'): return None
        if value in map(str, range(1, len(scopes)+1)): return list(scopes)[int(value)-1]
        print('  Invalid value. Try again.')


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--role', choices=('iran', 'abroad'), help='Host role; omit for interactive choice')
    parser.add_argument('--iran-host', help='Iran pairing IP/Domain (abroad role only)')
    parser.add_argument('--iran-ssh', help='Use an authenticated SSH alias/user@host instead of TLS pairing (abroad role only)')
    parser.add_argument('--pair-via', type=pair_endpoint, action='append', default=[],
                        help=f'Preconfigured TCP stream ingress for pinned TLS: {PAIR_ENDPOINT_FORMAT}; repeatable')
    parser.add_argument('--pair-key', help='One-use pairing key from Iran server (prompted if omitted)')
    parser.add_argument('--pair-bind', help='Iran listener bind address (default: auto dual-stack)')
    parser.add_argument('--pair-gre-ssh', default=os.environ.get('TT_PAIR_GRE_SSH'), help='Trusted Iran SSH alias for temporary GRE after pairing failure')
    parser.add_argument('--pair-port', type=int, default=47321, help='one-use pairing port; allow TCP from abroad host')
    parser.add_argument('--pair-timeout', type=int, default=15, help='Pairing TCP, TLS and authentication timeout in seconds (both hosts)')
    parser.add_argument('--a-ip', help='Explicit selected source IP on Iran')
    parser.add_argument('--b-ip', help='Explicit selected source IP on abroad server')
    parser.add_argument('--inventory', action='store_true', help='List networks only; no traffic/processes')
    parser.add_argument('--list', action='store_true', help='List encrypted transport+crypto+tool matrix')
    parser.add_argument('--concurrency', type=int, default=0, help='Parallel transports per batch (default: 25, maximum: 64; 8s between batches)')
    scopes = benchmark_scopes()
    subset = parser.add_mutually_exclusive_group()
    subset.add_argument('--scope', choices=scopes, help='Benchmark category')
    subset.add_argument('--profiles', help='Comma-separated IDs; default all (missing tools recorded skipped)')
    parser.add_argument('--camouflage', default='microsoft.com:443', help='TLS1.3 host:port for ShadowTLS/REALITY (HTTP/2 for gRPC/XHTTP)')
    parser.add_argument('--objective', choices=OBJECTIVES, help='Speed profile; interactive selector before path probes')
    parser.add_argument('--seconds', type=int, help='Override selected speed profile duration')
    parser.add_argument('--rounds', type=int, help='Override selected speed profile trial count')
    parser.add_argument('--streams', type=int, help='Override selected speed profile parallel streams')
    parser.add_argument('--pool', type=int, default=48, help='BackPack connection_pool')
    parser.add_argument('--maps', default='443=443', help='Port maps put into the printed one-command setups (entry=target,...)')
    parser.add_argument('--omit', type=int, default=1, help='iperf warmup seconds')
    parser.add_argument('--start-timeout', type=int, default=12)
    parser.add_argument('--udp', action='store_true', help='Measure UDP app payload (not merely UDP carrier); TCP ranking is separate')
    parser.add_argument('--udp-rate', default='20M', help='iperf3 offered UDP rate PER STREAM')
    parser.add_argument('--yes', action='store_true', help='Confirm ephemeral benchmark; auto-select path unless both IPs supplied')
    parser.add_argument('--output', default='tunnel-bench-results.json')
    for side in ('a', 'b'):
        for tool in ('backpack', 'sing-box', 'xray'):
            parser.add_argument(f'--{side}-{tool}', help=f'Existing {tool} executable path on {side.upper()}')
    opts = parser.parse_args()
    if opts.list:
        for p in PROFILES:
            sc = tunnel_scripts(p['id'], p['engine'])
            print(f'{p["id"]:20} {p["crypto"]}\n  {p["engine"]}: {p["url"]}\n  Direct : {sc["direct_script"]}\n  Reverse: {sc["reverse_script"]}\n  Install: {sc["install_cmd"]}')
        return 0
    if not sys.stdin.isatty() and os.environ.get('TE_SUBPROCESS') != '1':
        try:
            sys.stdin = open('/dev/tty', 'r')
        except OSError:
            pass
    interactive = opts.role is None
    ask_scope = interactive and not opts.scope and not opts.profiles
    while interactive:
        if ask_scope:
            opts.scope = choose_scope(scopes)
            if not opts.scope: return 0
        rule = B_LINE.replace('─' * 58, '─' * min(86, shutil.get_terminal_size().columns - 1))
        print(f'\n{rule}')
        print(f'  {B_TITLE}◆ Find Best Tunnel Method{B_RST}')
        print(rule)
        print(f'  {B_TITLE}[1]{B_RST} {B_ACCENT}•{B_RST} \033[1;97mIran Server{B_RST}     {B_INFO}(Generate key & wait){B_RST}')
        print(f'  {B_TITLE}[2]{B_RST} {B_ACCENT}•{B_RST} \033[1;97mForeign Server{B_RST}  {B_INFO}(Run benchmark){B_RST}')
        home = f'    {B_ACCENT}[00]{B_RST} Main Menu' if __name__ == '__bench__' else ''
        print(f'\n  {B_ERR}[0]{B_RST} {B_ACCENT}•{B_RST} \033[38;5;252mBack{B_RST}{home}')
        print(rule)
        while True:
            try:
                role = input(f'  {B_TITLE}Select an option [1/2/0]:{B_RST} ').strip().lower()
            except EOFError:
                return 0
            if role in ('0', 'b', 'back', 'exit', 'q', 'quit'):
                if ask_scope: break
                return 0
            if role in ('1', 'iran'):
                opts.role = 'iran'; break
            if role in ('2', 'abroad', 'foreign'):
                opts.role = 'abroad'; break
            print(f'  {B_ERR}Invalid value: choose 1 (Iran), 2 (Abroad), or 0 (Back).{B_RST}')
        if opts.role: break
    opts.scope = opts.scope or 'all'
    if opts.role == 'abroad' and not opts.iran_ssh and not opts.pair_via:
        try:
            opts.pair_via = [pair_endpoint(v.strip()) for v in os.environ.get('TT_PAIR_VIA', '').split(',') if v.strip()]
        except argparse.ArgumentTypeError as exc:
            parser.error(str(exc))
    if not 1 <= opts.pair_port <= 65535:
        parser.error('--pair-port must be between 1 and 65535')
    if not 1 <= opts.pair_timeout <= 300:
        parser.error('--pair-timeout must be between 1 and 300')
    if opts.role == 'iran':
        if opts.a_ip or opts.b_ip or opts.yes or opts.inventory or opts.iran_ssh or opts.pair_via:
            parser.error('Iran role only starts the one-use paired agent; networks are tested from the abroad server')
        return run_pair_server(opts.pair_bind, opts.pair_port, opts.pair_timeout, opts.scope)
    pair_key = ''
    if PANEL_NODES:
        iran_host = 'Iran node'
    elif opts.iran_ssh:
        if opts.iran_host or opts.pair_key or opts.pair_via or opts.iran_ssh == 'local':
            parser.error('--iran-ssh requires a remote SSH target and cannot be combined with --iran-host, --pair-key or --pair-via')
        iran_host = opts.iran_ssh
    else:
        iran_host = opts.iran_host or input(f'  {B_TITLE}Iran server IP/Domain (0 to go back):{B_RST} ').strip()
        if iran_host.lower() in ('0', 'b', 'back'):
            return 0
        if not iran_host or any(c.isspace() for c in iran_host):
            parser.error('valid --iran-host is required')
        pair_key = (opts.pair_key or input(f'  {B_TITLE}One-use key from Iran (0 to go back):{B_RST} ')).strip()
        if pair_key.lower() in ('0', 'b', 'back'):
            return 0
    for flag, value, low, high in [('--seconds', opts.seconds, 1, 600), ('--rounds', opts.rounds, 1, 20),
                                   ('--streams', opts.streams, 1, 128), ('--pool', opts.pool, 1, 256),
                                   ('--omit', opts.omit, 0, 30), ('--start-timeout', opts.start_timeout, 1, 120),
                                   ('--concurrency', opts.concurrency, 0, MAX_WORKERS)]:
        if value is not None and not low <= value <= high:
            parser.error(f'{flag} must be {low}..{high}, got {value}')
    if bool(opts.a_ip) != bool(opts.b_ip):
        parser.error('Specify both --a-ip and --b-ip or neither')
    if opts.yes and not opts.objective and not opts.inventory:
        parser.error('--yes requires --objective; never auto-select a speed profile')
    import re
    if not re.fullmatch(r'[1-9][0-9]*(?:\.[0-9]+)?[KMG]?', opts.udp_rate):
        parser.error('invalid --udp-rate')
    if not re.fullmatch(r'\d{1,5}(=\d{1,5})?(,\d{1,5}(=\d{1,5})?)*', opts.maps):
        parser.error('invalid --maps (use entry=target,entry=target)')
    selected = set(opts.profiles.split(',')) if opts.profiles else {p['id'] for p in PROFILES}
    unknown = selected - {p['id'] for p in PROFILES}
    if unknown:
        parser.error('unknown profiles: ' + ', '.join(sorted(unknown)))
    nodes = []
    try:
        overrides = {t: getattr(opts, 'a_' + t.replace('-', '_')) for t in ('backpack', 'sing-box', 'xray')}
        b = PanelNode('abroad') if PANEL_NODES else Node('local', {t: getattr(opts, 'b_' + t.replace('-', '_')) for t in ('backpack', 'sing-box', 'xray')})
        nodes.append(b)
        def gre_fallback(remote):
            target = opts.pair_gre_ssh
            if not target and interactive and not opts.yes:
                target = input('Iran SSH alias for temporary GRE [0 Back]: ').strip()
            if target in ('0', 'back'):
                raise KeyboardInterrupt
            if not target:
                return None
            if target == 'local':
                raise ValueError('GRE requires a remote SSH host')
            control = Node(target)
            nodes.append(control)
            return temporary_gre(control, b, remote)
        a = (PanelNode('iran') if PANEL_NODES else Node(iran_host, overrides) if opts.iran_ssh else
             pair_connect(iran_host, opts.pair_port, pair_key, overrides, opts.pair_timeout, opts.pair_via,
                          gre=gre_fallback if not opts.inventory and (interactive or opts.pair_gre_ssh) else None))
        nodes.append(a)
        opts.scope = resolve_scope(opts.scope, getattr(a, 'scope', 'all'))
        label, allowed = scopes[opts.scope]
        selected.intersection_update(allowed)
        if not selected: raise ValueError('No requested profiles match the paired benchmark scope.')
        print(f'Benchmark scope: {label} | {len(selected)} transports')
        if not opts.inventory:
            if not confirm_and_install_test_cores([('Foreign Server' if PANEL_NODES else 'Foreign Server (Local)', b), (f'Iran Server ({iran_host})', a)], selected=selected, auto_yes=opts.yes):
                return 0
        ai = a.inventory()
        bi = b.inventory()
        ar, br = addresses(ai['addresses']), addresses(bi['addresses'])
        ar_all, br_all = visible_networks(ar, br), visible_networks(br, ar)
        if opts.inventory:
            show_networks('Iran', ai, ar_all)
            show_networks('Abroad', bi, br_all)
            return 0
        for node in (a, b):
            binary = node.inv['tools'].get('iperf3')
            if not binary or '--bidir' not in checked(node, [binary, '--help'], timeout=5):
                raise RuntimeError(f'{node.target}: iperf3 with --bidir is required')
        opts.objective = opts.objective or choose_objective()
        tuning = OBJECTIVES[opts.objective]
        for name in ('seconds', 'rounds', 'streams'):
            if getattr(opts, name) is None:
                setattr(opts, name, tuning[name])
        print(f'Profile: {tuning["name"]}')
        if not opts.yes and not opts.concurrency:
            opts.concurrency = choose_workers()
        if opts.a_ip and opts.b_ip:
            show_networks('Iran', ai, ar_all)
            show_networks('Abroad', bi, br_all)
            aa = choose(ar_all, 'Iran', opts.a_ip)
            bb = choose(br_all, 'Abroad', opts.b_ip)
            if any(r.get('kind') in OVERLAYS or r.get('managed_pair') for r in (aa, bb)) and not paired_network(aa, bb):
                raise ValueError('Selected networks do not belong to the same pair')
            check_path(a, b, aa, bb)
        elif opts.yes:
            aa, bb = first_path(a, b, ar_all, br_all)
        else:
            aa, bb = choose_test_network(a, bi, ar_all, br_all)
            check_path(a, b, aa, bb)
        print('\nSelected path:', selected_path(aa, bb))
        print(f'Runs: {opts.rounds} × {opts.seconds}s | Streams: {opts.streams} | Parallel: {worker_count(opts.concurrency, len(selected))}')
        print('Selected transports get a connection check. Reachable transports are speed-tested in both payload directions except Split-XHTTP, whose download is measured at the Foreign exit.')
        print('No service, firewall or sysctl changes.')
        report = dict(schema=2, created_utc=time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()),
                      objective=opts.objective, scope=opts.scope if not opts.profiles else 'custom',
                      a=dict(host='Iran (paired agent)', chosen=aa, inventory=ai),
                      b=dict(host='Abroad (node)' if PANEL_NODES else 'Abroad (local)', chosen=bb, inventory=bi),
                      settings={k: getattr(opts, k) for k in ['objective', 'seconds', 'rounds', 'streams', 'pool', 'omit', 'concurrency', 'udp', 'udp_rate', 'maps']},
                      results=[], ranking=[], notes=[
                          'Upload is Iran to Abroad; download is Abroad to Iran; received application goodput',
                          'connection keys refer to which host initiates the carrier; IPIP uses the sending host',
                          'each reachable orientation is measured independently; parallel profiles share bandwidth',
                          'rtt=TCP connect plus verified random echo from remote backend, not ICMP ping',
                          'stability score: 10 × transfer completion × echo success / (1 + throughput CV); null if not tested',
                          'OK before partial; speed profiles rank download first, Balance Speed breaks ties by stability; Foreign local exit is excluded'])
        run_list = [p for p in PROFILES if p['id'] in selected]
        total = len(run_list)
        try:
            b_root = b.call('root', timeout=5)
            checked(b, ['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
                        '-keyout', f'{b_root}/shared-key.pem', '-out', f'{b_root}/shared-cert.pem',
                        '-days', '1', '-subj', '/CN=tunnel-bench.local',
                        '-addext', 'subjectAltName=DNS:tunnel-bench.local'], timeout=15)
            opts._shared_cert = (b.call('read', name='shared-cert.pem'), b.call('read', name='shared-key.pem'))
        except Exception:
            pass
        import concurrent.futures
        concurrency = worker_count(opts.concurrency, total)
        started = time.monotonic()
        shown = 0
        def ui(line=None, live=None, rows=None):
            nonlocal shown
            shown = draw_bench_board(sys.stderr, shown, line, live, rows)
            if PANEL_NODES:return
            for node in (a, b):
                try: node.call('ui_update', line=line, live=live, rows=rows)
                except (RuntimeError, OSError, NameError): pass

        def table(progress, rows, snapshot=False, speed=False):
            if os.environ.get('TT_PANEL_LIVE'):
                path = pathlib.Path(os.environ['TT_PANEL_LIVE'])
                tmp = path.with_suffix('.new')
                cells = [[c.strip() for c in row.split('|')[1:-1]] for row in rows]
                count = progress.split()[-1].split('/')
                done, size = map(int,count) if len(count)==2 else (total if 'results' in progress else 0,total)
                tmp.write_text(json.dumps(dict(speed=speed,done=done,total=size,rows=cells,iran=aa['ip'],abroad=bb['ip'])))
                tmp.replace(path)
            left, right = ('UPLOAD (IR-AB)', 'DOWNLOAD (AB-IR)') if speed else ('MODE', 'LINK')
            header = f'| {"#":>3} | {"PROFILE":<23} | {"ENGINE":<9} | {left:>16} | {right:>16} | {"STATUS":<10} | {"RTT ms":>7} | {"STAB":>5} |'
            rule = '+' + '-' * (len(header) - 2) + '+'
            lines = [rule, header, rule, *rows, rule]
            if snapshot:
                ui(line=progress, rows=lines)
            else:
                ui(live=progress, rows=lines if rows else None)

        speed_results = {}

        def table_row(number, p, col1, col2, status, metrics=('-', '-')):
            return (f'| {number:>3} | {p["id"]:<23} | {p["engine"][:9]:<9} | '
                    f'{col1:>16} | {col2:>16} | {status:<10} | {metrics[0]:>7} | {metrics[1]:>5} |')

        def connection_board(progress, tasks, snapshot=False):
            rows = []
            for p in run_list:
                pid = p['id']
                way = benchmark_directions(p)[0]
                raw_st = tasks.get((pid, way)) or checks[pid].get(way, {}).get('status', 'QUEUED').upper()
                if not PANEL_NODES and raw_st not in ('TESTING', 'QUEUED', 'OK'):
                    continue
                mode_str = 'REV' if way == 'reverse' else 'DIR'
                samples = checks[pid].get(way, {}).get('latency_ms', [])
                rows.append(table_row(len(rows)+1, p, mode_str, raw_st, raw_st, display_metrics(dict(latency_ms=samples))))
            table(progress, rows, snapshot=snapshot)

        def speed_board(progress, tasks):
            rows = []
            for p in run_list:
                pid = p['id']
                way = benchmark_directions(p)[0]
                row = speed_results.get((pid, way))
                check = checks[pid][way]
                if check['status'] != 'ok' or (row and row['status'] not in ('ok','partial')):
                    if PANEL_NODES:
                        rows.append(table_row(len(rows)+1,p,'-','-','FAILED' if row else 'SKIPPED'))
                    continue
                if row:
                    up_r, dn_r = report_rates(row)
                    up_s = f'{up_r:.2f} Mbps' if isinstance(up_r, (int, float)) and up_r > 0 else '✗'
                    dn_s = download_label(row, f'{dn_r:.2f} Mbps' if isinstance(dn_r, (int, float)) and dn_r > 0 else '✗')
                    st = row['status'].upper()
                else:
                    st = tasks.get((pid, way), 'QUEUED')
                    up_s = dn_s = '..' if st == 'TESTING' else 'Q'
                metrics = display_metrics(row or dict(latency_ms=check.get('latency_ms', [])))
                rows.append(table_row(len(rows)+1, p, up_s, dn_s, st, metrics))
            table(progress, rows, speed=True)

        def run(p, swapped, probe_only=False):
            way = benchmark_directions(p)[0]
            if not p.get('extended') and p['engine'] in ('sing-box', 'xray') and way == 'reverse':
                p, swapped = dict(p, direction='direct'), True
            else:
                swapped = False
            src, dst, src_ip, dst_ip = (b, a, bb, aa) if swapped else (a, b, aa, bb)
            try:
                # ponytail: Linux IPIP cannot open two links with the same outer endpoints.
                if p['engine'] == 'native':
                    with IPIP_LOCK:
                        return run_profile(p, src, dst, src_ip, dst_ip, opts, probe_only=probe_only, swapped=swapped)
                return run_profile(p, src, dst, src_ip, dst_ip, opts, probe_only=probe_only, swapped=swapped)
            except Exception as exc:
                return dict(profile=p['id'], engine=p['engine'], status='failed', reason=str(exc))

        def phase(executor, tasks, name, worker, board, pause=8):
            futures = {}
            pending = set()
            done = submitted = 0

            def redraw():
                states = {(p['id'], direction(p, swapped)): 'QUEUED' for p, swapped in tasks[submitted:]}
                states.update({(p['id'], direction(p, swapped)): 'TESTING' if f.running() else 'QUEUED'
                               for f in pending if not f.done() for p, swapped in (futures[f],)})
                board(f'{name}  {done}/{len(tasks)}', states)

            try:
                for batch in benchmark_batches(tasks, concurrency, pause):
                    futures = {executor.submit(worker, *task): task for task in batch}
                    pending = set(futures)
                    submitted += len(batch)
                    redraw()
                    while pending:
                        ready, pending = concurrent.futures.wait(pending, timeout=1,
                            return_when=concurrent.futures.FIRST_COMPLETED)
                        for future in ready:
                            p, swapped = futures[future]
                            yield p, swapped, future.result()
                            done += 1
                        redraw()
            except BaseException:
                for future in futures: future.cancel()
                for node in reversed(nodes):
                    try: node.close()
                    except Exception: pass
                raise

        def direction(p, swapped):
            return 'reverse' if carrier_reverse(p) != swapped else 'direct'

        ui(f'TUNTUNNEL PARALLEL BENCHMARK · {total} transports')
        ui('1/2  Connection checks')
        checks = {p['id']: {way: dict(status='not-applicable') for way in ('direct', 'reverse')
                            if way not in benchmark_directions(p)} for p in run_list}
        connection_board(f'Connection catalog · {total} transports', {}, snapshot=True)
        eligible = []
        with concurrent.futures.ThreadPoolExecutor(max_workers=concurrency) as executor:
            # ponytail: probe supported orientations, then measure each reachable orientation.
            # This keeps open test processes bounded by workers, not catalog size.
            tasks = [(p, False) for p in run_list]
            # ponytail: connectivity probes measure nothing, so they skip the settle pause.
            for p, swapped, r in phase(executor, tasks, '  Checking links',
                                      lambda p, swapped: run(p, swapped, probe_only=True), connection_board,
                                      pause=0):
                way = direction(p, swapped)
                check = {k: r[k] for k in ('status', 'reason', 'latency_ms') if k in r}
                checks[p['id']][way] = check

            connection_board(f'Connection results · {total} tested', {}, snapshot=True)
            for p in run_list:
                connection = checks[p['id']]
                reachable = [(p, False)] if connection[benchmark_directions(p)[0]]['status'] == 'ok' else []
                if reachable:
                    eligible.extend(reachable)
                    continue
                statuses = {c['status'] for c in connection.values()}
                status = 'filtered' if both_links_failed(connection) else 'unsupported' if statuses <= {'unsupported', 'not-applicable'} else 'skipped'
                reason = '; '.join(f'{way}: {check.get("reason", check["status"])}' for way, check in sorted(connection.items()))
                report['results'].append(dict(profile=p['id'], engine=p['engine'], status=status,
                                              connection=connection, reason=reason, runs=[], udp_runs=[],
                                              stability_score=0 if status == 'filtered' else None))

            passed = len({p['id'] for p, _ in eligible})
            ui(f'     Passed: {passed}/{total} transports')
            ui(f'2/2  Speed tests · {len(eligible)} transports')
            speed_results.clear()
            for p, swapped, r in phase(executor, eligible, '  Measured', run, speed_board, pause=1 if PANEL_NODES else 8):
                r.update(connection=checks[p['id']], speed_orientation=direction(p, swapped))
                r['stability_score'] = stability_score(r)
                if r.get('summary') is not None:
                    r['summary']['stability_score'] = r['stability_score']
                speed_results[p['id'], direction(p, swapped)] = r
            for p in run_list:
                pid = p['id']
                measured = {way: speed_results[pid, way] for way in ('direct', 'reverse') if (pid, way) in speed_results}
                if not measured:
                    continue
                winner = max(measured.values(), key=lambda row: (rank_key(row, opts.objective), row['status'] == 'ok', row['status'] == 'partial'))
                report['results'].append(dict(winner, speed_by_orientation=measured))


        report['ranking'] = [r['profile'] for r in measured_rows(report)]
        report['duration_seconds'] = round(time.monotonic() - started, 2)
        path = save_report(opts.output, report)
        ui(f'Finished | elapsed {report["duration_seconds"]:.1f}s')
        import contextlib, io
        buf = io.StringIO()
        final = {}
        with contextlib.redirect_stdout(buf):
            print_results(report, final)
        draw_bench_board(sys.stdout, 0, **final)
        print(buf.getvalue(), end='')
        saved_text = format_saved_table(report)
        obj_slug = re.sub(r'[^A-Za-z0-9_-]+', '-', str(report.get('objective') or 'bench')).strip('-')
        saved_name = f"benchmark-{time.strftime('%Y%m%d-%H%M%S', time.gmtime())}-{obj_slug}.txt"
        txt_path = save_text_report(saved_text, filename=saved_name, keep=3)
        if report['ranking']:
            for node in nodes:
                try:
                    node.call('stage_quick_core', timeout=5)
                except Exception as exc:
                    print(f'Quick-setup core unavailable: {exc}', file=sys.stderr)
        # The local side already saved the report; send it only to the Iran peer.
        try:
            if not PANEL_NODES:
                a.call('ui_done', final=final, text=buf.getvalue(), saved_text=saved_text, saved_name=txt_path.name, timeout=3)
        except Exception as exc:
            print(f'Could not confirm report delivery to Iran: {exc}', file=sys.stderr)
        print('Saved JSON report:', path)
        print('Saved text report:', txt_path)
        if interactive and not opts.yes:
            if any(node.call('benchmark_bins') for node in nodes):
                try:
                    remove = input('Remove benchmark-only binaries and cache on both servers? [y/N]: ').strip().lower() in ('y','yes','1')
                except EOFError:
                    remove = False
                for node in nodes:
                    node.call('benchmark_bins',remove=remove,keep=not remove)
            if report['ranking'] and isinstance(a,PairedNode) and 'apply_transport' in globals():
                print('Enter the transport number on the Iran server to establish the tunnel.',flush=True)
                code = a.call('select_transport',text=saved_text)
                if code:
                    globals()['apply_transport'](code,report)
        return 0 if report['ranking'] else 2
    finally:
        for node in reversed(nodes):
            try: node.close()
            except Exception as exc: print(f'Cleanup failed for {node.target}: {exc}', file=sys.stderr)


if __name__ == '__main__':
    def cancel(*_): raise KeyboardInterrupt
    signal.signal(signal.SIGTERM, cancel)
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print('\nStopped. Temporary processes and files cleaned up.', file=sys.stderr)
        sys.exit(130)
    except (RuntimeError, ValueError, OSError) as exc:
        print('Error: ' + str(exc), file=sys.stderr)
        sys.exit(1)
