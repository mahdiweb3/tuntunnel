#!/usr/bin/env bash
set -euo pipefail
if ! command -v python3 >/dev/null 2>&1; then
    [ "$(id -u)" -eq 0 ] || { printf '%s\n' 'python3 required; run as root.' >&2; exit 1; }
    if command -v apt-get >/dev/null 2>&1; then
        apt-get update && apt-get install -y python3
    elif command -v dnf >/dev/null 2>&1; then
        dnf install -y python3
    elif command -v apk >/dev/null 2>&1; then
        apk add python3
    else
        printf '%s\n' 'Please install python3 first.' >&2; exit 1
    fi
fi
TE_SOURCE="$(readlink -f "${BASH_SOURCE[0]}")"
export TE_SOURCE
exec 3<&0
python3 - "$@" 3<&3 <<'__TUNNEL_EXTRA_PY__'
import argparse
import base64
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import platform
import re
import secrets
import shlex
import shutil
import socket
import subprocess
import sys
import tarfile
import datetime
import tempfile
import time
import urllib.request
import urllib.error
from urllib.parse import quote, urlsplit
import uuid
import zipfile
import zlib

# ponytail: BackPack-inspired Blue ANSI palette
B_DEEP = '\033[1;38;5;27m'
B_MAIN = '\033[1;38;5;33m'
B_BRIGHT = '\033[1;38;5;39m'
B_CYAN = '\033[1;38;5;45m'
B_ICE = '\033[1;38;5;51m'
B_SOFT = '\033[38;5;117m'
B_LINE = '\033[38;5;33m' + ('─' * 58) + '\033[0m'
C_WHITE = '\033[1;97m'
C_GREEN = '\033[38;5;48m'
C_YELLOW = '\033[38;5;220m'
C_RED = '\033[1;38;5;196m'
C_DIM = '\033[2;37m'
C_RST = '\033[0m'

VERSION = '2.8.3'
PROXY_PROTOCOLS = ('off', 'v1', 'v2')
SPOOF_TRANSPORTS = ('tcp', 'udp', 'icmp')
SPLIT_UPLINKS = ('reality', 'h2tls', 'carrier')
DEFAULT_SPOOF_IPS = (
    '178.22.122.100', '185.51.200.2', '213.176.96.1', '194.225.62.1',
    '91.99.0.1', '2.144.0.2', '5.22.0.1', '31.7.6.1',
    '85.185.244.1', '79.127.127.4', '185.143.234.1', '2.188.0.1',
    '185.166.104.30', '2.189.68.126', '5.106.8.151', '5.106.10.204',
    '5.106.11.218', '2.189.58.6', '2.189.58.5', '185.60.137.26',
    '195.225.232.37', '89.45.51.168', '185.147.179.11', '195.225.232.6',
    '185.143.232.10', '91.98.130.50', '217.218.155.155', '217.218.127.127',
    '194.225.70.1',
)

BANNER = (
    f'{B_DEEP}    ______            ______                      __{C_RST}\n'
    f'{B_MAIN}   /_  __/_  ______  /_  __/_  ______  ____  ___  / /{C_RST}\n'
    f'{B_BRIGHT}    / / / / / / __ \\  / / / / / / __ \\/ __ \\/ _ \\/ / {C_RST}\n'
    f'{B_CYAN}   / / / /_/ / / / / / / / /_/ / / / / / / /  __/ /  {C_RST}\n'
    f'{B_ICE}  /_/  \\__,_/_/ /_/ /_/  \\__,_/_/ /_/_/ /_/\\___/_/   {C_RST}\n\n'
    f'  {B_SOFT}Multi-Core Tunnel & Transport Benchmark Tool •{C_RST} {B_BRIGHT}v{VERSION}{C_RST}'
)


class Back(Exception):
    pass

ROOT = Path('/etc/tunnel-extra')
BIN = Path('/opt/tunnel-extra/bin')
SELF = Path('/usr/local/lib/tunnel-extra/tunnel-extra.sh')
UNITS = Path('/etc/systemd/system')
BUNDLE_RUNNER_SOURCE = '"""Run one tunnel bundle; child failure stops the whole bundle for systemd restart."""\nimport json\nimport os\nfrom pathlib import Path\nimport signal\nimport subprocess\nimport sys\nimport time\n\n\ndef main(path):\n    manifest = Path(path)\n    commands = json.loads(manifest.read_text())\n    if not isinstance(commands, list) or not commands:\n        raise ValueError(\'Empty tunnel bundle\')\n    for argv in commands:\n        if not isinstance(argv, list) or not argv or not all(isinstance(a, str) and a for a in argv):\n            raise ValueError(\'Invalid bundle command\')\n    children = []\n    stopping = False\n\n    def stop(signum, frame):\n        nonlocal stopping\n        stopping = True\n\n    for signum in (signal.SIGTERM, signal.SIGINT):\n        signal.signal(signum, stop)\n    try:\n        for argv in commands:\n            if stopping:\n                return 0\n            children.append(subprocess.Popen(argv, cwd=manifest.parent, start_new_session=True))\n        while not stopping:\n            for child in children:\n                status = child.poll()\n                if status is not None:\n                    print(f\'Tunnel component exited: status={status}\', file=sys.stderr)\n                    return status if 0 < status < 126 else 1\n            time.sleep(.1)\n        return 0\n    finally:\n        for child in children:\n            if child.poll() is None:\n                try:\n                    os.killpg(child.pid, signal.SIGTERM)\n                except ProcessLookupError:\n                    pass\n        deadline = time.monotonic() + 5\n        for child in children:\n            try:\n                child.wait(timeout=max(.01, deadline - time.monotonic()))\n            except subprocess.TimeoutExpired:\n                try:\n                    os.killpg(child.pid, signal.SIGKILL)\n                except ProcessLookupError:\n                    pass\n                child.wait()\n\n\nif __name__ == \'__main__\':\n    sys.exit(main(sys.argv[1]))\n'


def _self_path():
    # ponytail: stdin heredoc (`tunnel-extra.sh`) omits __file__; resolve TE_SOURCE -> __file__ -> SELF.
    if os.environ.get('TE_SOURCE'):
        return Path(os.environ['TE_SOURCE']).resolve()
    if '__file__' in globals():
        return Path(__file__).resolve()
    return SELF

PROFILES = {
    'tcp-tls': dict(engine='sing-box'),

    # --- GOST v3 ---
    'gost-relay-tls': dict(engine='gost', transport='relay+tls'),
    'gost-relay-ws': dict(engine='gost', transport='relay+ws'),
    'gost-relay-wss': dict(engine='gost', transport='relay+wss'),
    'gost-relay-kcp': dict(engine='gost', transport='relay+kcp', udp=True),
    'gost-relay-quic': dict(engine='gost', transport='relay+quic', udp=True),
    'gost-relay-grpc': dict(engine='gost', transport='relay+grpc'),
    'gost-relay-h2': dict(engine='gost', transport='relay+h2'),

    'gost-relay-pht': dict(engine='gost', transport='relay+pht'),
    'gost-reverse-tls': dict(engine='gost', transport='relay+tls', direction='reverse'),
    'gost-reverse-ws': dict(engine='gost', transport='relay+ws', direction='reverse'),
    'gost-reverse-wss': dict(engine='gost', transport='relay+wss', direction='reverse'),
    'gost-reverse-kcp': dict(engine='gost', transport='relay+kcp', udp=True, direction='reverse'),
    'gost-reverse-quic': dict(engine='gost', transport='relay+quic', udp=True, direction='reverse'),
    'gost-reverse-grpc': dict(engine='gost', transport='relay+grpc', direction='reverse'),
    'gost-reverse-h2': dict(engine='gost', transport='relay+h2', direction='reverse'),

    'gost-reverse-pht': dict(engine='gost', transport='relay+pht', direction='reverse'),

    # --- Rathole ---
    'rathole-tcp': dict(engine='rathole', transport='tcp', direction='reverse'),
    'rathole-noise': dict(engine='rathole', transport='noise', direction='reverse'),
    'rathole-tls': dict(engine='rathole', transport='tls', direction='reverse'),
    'rathole-ws': dict(engine='rathole', transport='websocket', direction='reverse'),
    'rathole-direct-tcp': dict(engine='rathole', transport='tcp', direction='direct'),
    'rathole-direct-noise': dict(engine='rathole', transport='noise', direction='direct'),
    'rathole-direct-tls': dict(engine='rathole', transport='tls', direction='direct'),
    'rathole-direct-ws': dict(engine='rathole', transport='websocket', direction='direct'),

    # Compatibility: existing links and tunnel edits still resolve these engines.
    **{'backhaul-' + prefix + t: dict(engine='backhaul', transport=t, direction=direction)
       for prefix, direction in (('', 'reverse'), ('direct-', 'direct'))
       for t in ('tcp', 'tcpmux', 'ws', 'wsmux', 'wssmux')},
    # --- Kariz Native ---
    **{'kariz-' + prefix + t: dict(engine='kariz', transport=t, direction=direction)
       for prefix, direction in (('', 'direct'), ('reverse-', 'reverse'))
       for t in ('tcp', 'tcpmux', 'ws', 'wss')},
    'kariz-quic': dict(engine='kariz', transport='quic', udp=True, direction='direct'),
    'kariz-kcp': dict(engine='kariz', transport='kcp', udp=True, direction='direct'),
    'kariz-paqet': dict(engine='kariz', transport='paqet', raw=True, direction='direct'),
    'kariz-reverse-quic': dict(engine='kariz', transport='quic', udp=True, direction='reverse'),
    'kariz-reverse-kcp': dict(engine='kariz', transport='kcp', udp=True, direction='reverse'),
    'kariz-reverse-paqet': dict(engine='kariz', transport='paqet', raw=True, direction='reverse'),

    # --- Sing-box & Xray ---
    'tuic-tls': dict(engine='sing-box', transport='tuic', udp=True),
    'tuic-udp': dict(engine='sing-box', transport='tuic', udp=True),
    'hysteria2-udp': dict(engine='sing-box', transport='hysteria2', udp=True),
    'vless-reality': dict(engine='sing-box', transport='reality'),
    'shadowtls-v3': dict(engine='sing-box', transport='shadowtls'),
    'reality-grpc': dict(engine='xray', transport='reality-grpc'),
    'reality-xhttp': dict(engine='xray', transport='reality-xhttp'),

    # --- BackPack Direct ---
    **{'bp-direct-' + t: dict(engine='backpack', transport=t, direction='direct') for t in ('tcp', 'ws')},
    'bp-direct-faketcp': dict(engine='backpack', transport='pck', raw=True, direction='direct'),
    'bp-direct-kcp': dict(engine='backpack', transport='kcp', udp=True, direction='direct'),

    # --- Pango (Pangolin-compatible Tunnels) ---
    'pango-tcp': dict(engine='sing-box'),
    'pango-ws': dict(engine='sing-box', transport='ws', mux='smux'),
    'pango-tls': dict(engine='sing-box', transport='httpupgrade', mux='smux'),
    'pango-grpc': dict(engine='sing-box', transport='grpc'),

    'smux-tls': dict(engine='sing-box', mux='smux'),
    'yamux-tls': dict(engine='sing-box', mux='yamux'),
    'h2mux-tls': dict(engine='sing-box', mux='h2mux'),
    'wss': dict(engine='sing-box', transport='ws'),
    'wss-smux': dict(engine='sing-box', transport='ws', mux='smux'),
    'grpc-tls': dict(engine='sing-box', transport='grpc'),
    'h2-tls': dict(engine='sing-box', transport='http'),
    'httpupgrade-tls': dict(engine='sing-box', transport='httpupgrade', mux='smux'),
    'quic-tls': dict(engine='sing-box', transport='hysteria2'),
    'xhttp-tls': dict(engine='xray', transport='xhttp'),
    'xray-wss': dict(engine='xray', transport='ws'),
    'xray-grpc': dict(engine='xray', transport='grpc'),
    'mkcp-chacha': dict(engine='xray', transport='kcp', cipher='chacha20-poly1305'),
    'mkcp-aes': dict(engine='xray', transport='kcp', cipher='aes-128-gcm'),
    'tcp-stealth': dict(engine='backpack', transport='stealth', raw=True),
    **{'bp-' + t: dict(engine='backpack', transport=t) for t in ('tcp', 'tcpmux', 'ws', 'wss', 'wssmux')},
    'bp-quic': dict(engine='backpack', transport='quic', udp=True),
    'faketcp-aes': dict(engine='backpack', transport='pck', raw=True),
    'faketcp-pck': dict(engine='backpack', transport='pck', raw=True),
    'kcp-aes': dict(engine='backpack', transport='kcp', udp=True),
    'icmp-aes': dict(engine='backpack', transport='xdi', raw=True),


    'native-ipip': dict(engine='native', transport='ipip', direction='direct'),
    'spoof-wg': dict(engine='spoof', transport='spoof-wg', raw=True, direction='direct'),
    'split-xhttp': dict(engine='split-xhttp', transport='split-xhttp', direction='direct', label='Zero-DL Resilient Split-XHTTP'),
    **{'tt-' + t: dict(engine='tuntunnel-core', transport=t, direction='direct')
       for t in ('tcp', 'tcpraw', 'tcpmux', 'ws', 'wss', 'wsmux', 'wssmux')},
    **{'tt-reverse-' + t: dict(engine='tuntunnel-core', transport=t, direction='reverse')
       for t in ('tcp', 'tcpraw', 'tcpmux', 'ws', 'wss', 'wsmux', 'wssmux')},
}
CREATE_PROFILES = {
    name: p for name, p in PROFILES.items()
    if not (p['engine'] in ('backhaul', 'backpack', 'kariz') and
            p['transport'] in ('tcp', 'tcpraw', 'tcpmux', 'ws', 'wsmux', 'wss', 'wssmux'))
}
GOST_DTLS_PIN = 'v3.2.6'  # gost 3.3.x DTLS dialer fails (pre-connected WriteTo); 3.2.6 verified
# reverse-only engines: direct mode = engine dialled Iran->abroad + tuntunnel-core reverse bridge on top
CORE_WRAPPED = ('backhaul', 'rathole', 'backpack')
RELEASES = {
    'sing-box': ('SagerNet/sing-box', 'v1.14.4'),
    'xray': ('XTLS/Xray-core', 'v26.11.9'),

    'backpack': ('AminMGMT/BackPack', 'v1.8.5'),
    'kariz': ('Erfan-XRay/Kariz', 'v2.8.1'),  # paqet needs >=2.8.0; 2.8.1 = version the matrix ran
    'gost': ('go-gost/gost', 'v3.3.3'),
    'rathole': ('rathole-org/rathole', 'v0.5.0'),
    'backhaul': ('Musixal/Backhaul', 'v0.6.5'),
    'spoof': ('ParsaKSH/spoof-tunnel', 'v3.1.0-beta.0'),
}

def run(argv, check=True, timeout=60):
    p = subprocess.run([str(x) for x in argv], capture_output=True, text=True, timeout=timeout)
    if check and p.returncode:
        raise RuntimeError(f'Command failed: {argv[0]} (exit {p.returncode})')
    return p


def write(path, content, mode=0o600):
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + '.tmp')
    with open(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode), 'w') as handle:
        handle.write(content)
    os.chmod(tmp, mode)
    tmp.replace(path)


def port(value, label='Port'):
    try:
        number = int(str(value).strip())
    except ValueError as exc:
        raise ValueError(f'{label} must be an integer.') from exc
    if not 1 <= number <= 65535:
        raise ValueError(f'{label} must be between 1 and 65535.')
    return number


def name_ok(name):
    name = name.strip().lower()
    if not re.fullmatch(r'[a-z0-9][a-z0-9_-]{0,19}', name):
        raise ValueError('Connection name must be 1..20 lowercase letters/digits/dash.')
    return name


def parse_maps(value, network='tcp'):
    if network not in ('tcp', 'udp', 'both'):
        raise ValueError('Network protocol must be tcp, udp, or both.')
    items, used = [], set()
    for raw in [x.strip() for x in value.split(',') if x.strip()]:
        left, sep, right = raw.partition('=' if '=' in raw else ':')
        entry = port(left, 'Entry port')
        target = port(right if sep else left, 'Target port')
        if entry in used:
            raise ValueError(f'Duplicate entry port: {entry}')
        used.add(entry)
        items.append({'entry': entry, 'target': target, 'network': network})
    if not items:
        raise ValueError('At least one port mapping is required (e.g. 18080=8080).')
    return items


def next_free_port(base, forbidden):
    p = base + 1 if base < 65000 else base - 1000
    while p in forbidden or not (1 <= p <= 65535):
        p += 1
        if p > 65535:
            p = 20000
    return p


def parse_spoof_ips(raw):
    items = []
    if isinstance(raw, (list, tuple)):
        tokens = [str(x).strip() for x in raw]
    else:
        text = str(raw or '').strip()
        p = Path(text)
        if text and '\n' not in text and ',' not in text and ' ' not in text and p.is_file():
            text = p.read_text(encoding='utf-8', errors='ignore')
        tokens = []
        for line in text.splitlines():
            line = line.split('#', 1)[0].strip()
            if line:
                tokens.extend(re.split(r'[,\s]+', line))
    seen = set()
    for tok in tokens:
        if not tok:
            continue
        ip = ipaddress.ip_address(tok)
        if ip.version != 4 or ip.is_unspecified or ip.is_multicast:
            raise ValueError(f'Spoof IP must be unicast IPv4: {tok}')
        s = str(ip)
        if s not in seen:
            seen.add(s)
            items.append(s)
    if not items:
        raise ValueError('At least one valid IPv4 spoof IP is required.')
    return items


def wg_keys(secret):
    out = {}
    for side in ('iran', 'abroad'):
        raw = bytearray(hashlib.sha256(f'wg-{side}:{secret}'.encode()).digest())
        raw[0] &= 248
        raw[31] &= 127
        raw[31] |= 64
        priv = bytes(raw)
        out[f'{side}_priv'] = base64.b64encode(priv).decode()
        out[f'{side}_pub'] = base64.b64encode(x25519_pub(priv)).decode()
    return out


def spoof_ports(d):
    used = {int(d['port'])} | {int(m['entry']) for m in d['maps']} | {int(m['target']) for m in d['maps']}
    recv_port = int(d.get('spoof_recv_port') or d.get('adapter_port') or next_free_port(5002, used))
    used.add(recv_port)
    local_wg_udp = next_free_port(51821, used)
    used.add(local_wg_udp)
    remote_wg_port = next_free_port(51820, used)
    return recv_port, local_wg_udp, remote_wg_port


def new_pair(name, profile, iran, abroad, tunnel_port, maps, carrier='none', subnet='10.203.88.0/30', direction=None, adapter_port=None, link_id=None, vxlan_port=4789, proxy_protocol='off', spoof_ips=None, spoof_send='tcp', spoof_recv='udp', spoof_port=443, xhttp_path=None, download_address=None, download_tls_name=None, download_port=None, split_uplink=None):
    if profile not in PROFILES:
        raise ValueError('Unknown transport profile.')
    engine = PROFILES[profile]['engine']
    if engine == 'native' and carrier == 'none':
        carrier = 'ipip'
    if engine == 'spoof':
        carrier = 'wg'
    if direction is None:
        direction = profile_direction(profile)
    if direction not in ('direct', 'reverse'):
        raise ValueError('Direction must be direct or reverse.')
    tp = port(tunnel_port, 'Tunnel port')
    used_ports = {tp} | {m['entry'] for m in maps} | {m['target'] for m in maps}
    ap = port(adapter_port, 'Adapter port') if adapter_port else next_free_port(tp, used_ports)
    secret = str(uuid.uuid4()) if engine in ('xray', 'split-xhttp') else secrets.token_urlsafe(24)
    data = dict(
        version=1, name=name_ok(name), profile=profile, direction=direction,
        iran_ip=str(ipaddress.ip_address(iran.strip())),
        abroad_ip=str(ipaddress.ip_address(abroad.strip())),
        port=tp, adapter_port=ap, target='127.0.0.1',
        entry_bind='0.0.0.0', maps=maps, secret=secret,
        carrier=carrier, subnet=subnet,
        link_id=link_id or (int.from_bytes(hashlib.sha256(name.encode()).digest()[:3], 'big') % 16000000 + 100),
        vxlan_port=vxlan_port or 4789, pool=48, server_name='tunnel-extra.local', certificate='',
        proxy_protocol=proxy_protocol or 'off',
    )
    if engine == 'spoof':
        data['spoof_ips'] = parse_spoof_ips(spoof_ips or list(DEFAULT_SPOOF_IPS))
        data['spoof_send'] = spoof_send or 'tcp'
        data['spoof_recv'] = spoof_recv or 'udp'
        data['spoof_port'] = port(spoof_port or 443, 'Spoof source port')
    if engine == 'split-xhttp':
        data['xhttp_path'] = xhttp_path or ('/s/' + secrets.token_hex(8))
        data['download_address'] = (download_address or data['abroad_ip']).strip()
        data['download_tls_name'] = (download_tls_name or '').strip()
        data['download_port'] = port(download_port or maps[0]['entry'], 'Download port')
        data['split_uplink'] = split_uplink or ('carrier' if carrier != 'none' else 'reality')
    validate(data)
    return data


CARRIERS = ('gre', 'gretap', 'vxlan', 'ipip')
CORE_WS = ('ws', 'wss', 'wsmux', 'wssmux')


def cdn_url(value):
    u = urlsplit(value)
    if (u.scheme != 'wss' or not u.hostname or
            not re.fullmatch(r'[A-Za-z0-9.-]+(?::[0-9]+)?', u.netloc) or
            not re.fullmatch(r'/[A-Za-z0-9_~-]+(?:/[A-Za-z0-9_~-]+)*', u.path) or
            u.port == 0 or u.query or u.fragment or value != u.geturl()):
        raise ValueError('CDN URL must look like wss://cdn.example.com/tunnel (no query or credentials).')
    return u


def validate(d):
    if not isinstance(d, dict):
        raise ValueError('Connection settings must be an object.')
    if 'dtls' in str(d.get('profile', '')).lower():
        raise ValueError('DTLS retired: choose another transport and create a new peer link.')
    if d.get('profile') not in PROFILES:
        raise ValueError('Unknown transport profile.')
    if d.get('direction', 'direct') not in ('direct', 'reverse'):
        raise ValueError('Direction must be direct or reverse.')
    name_ok(str(d.get('name', '')))
    for key in ('iran_ip', 'abroad_ip', 'target', 'entry_bind'):
        ipaddress.ip_address(str(d.get(key, '')))
    port(d.get('port', 0), 'Tunnel port')
    port(d.get('adapter_port', d.get('port', 30443) + 1), 'Adapter port')
    port(d.get('vxlan_port', 4789), 'VXLAN port')
    if not 1 <= int(d.get('pool', 48)) <= 256:
        raise ValueError('Pool size must be between 1 and 256.')
    if d.get('carrier') not in ('none', 'wg', *CARRIERS):
        raise ValueError('Carrier type is invalid.')
    if d['carrier'] == 'wg' and PROFILES[d['profile']]['engine'] != 'spoof':
        raise ValueError('WireGuard carrier is reserved for spoof-wg profiles.')
    if d['carrier'] != 'none':
        endpoints = [ipaddress.ip_address(d[k]) for k in ('iran_ip', 'abroad_ip')]
        if endpoints[0] == endpoints[1] or any(ip.version != 4 or ip.is_unspecified or ip.is_multicast for ip in endpoints):
            raise ValueError('Overlay requires two distinct unicast IPv4 endpoints.')
        if d['carrier'] not in ('ipip', 'wg'):
            valid_link_id(d.get('link_id', 0))
        if 'mtu' in d and not 576 <= int(d['mtu']) <= 65535:
            raise ValueError('Overlay MTU must be between 576 and 65535.')
    if d.get('cdn'):
        cdn_url(d['cdn'])
        profile = PROFILES[d['profile']]
        if profile['engine'] != 'tuntunnel-core' or profile['transport'] not in CORE_WS or d['carrier'] != 'none':
            raise ValueError('CDN requires a native WebSocket profile without an overlay.')
    net = ipaddress.ip_network(str(d.get('subnet', '10.203.88.0/30')), strict=False)
    if net.version != 4 or net.prefixlen > 30 or not net.is_private:
        raise ValueError('Private IPv4 /30 (or larger) subnet is required.')
    if not d.get('maps') or len(d['maps']) > 64:
        raise ValueError('Between 1 and 64 port mappings are required.')
    used = set()
    for item in d['maps']:
        entry, target = port(item['entry'], 'Entry port'), port(item['target'], 'Target port')
        if entry in used:
            raise ValueError(f'Duplicate entry port: {entry}')
        used.add(entry)
        if item.get('network') not in ('tcp', 'udp', 'both'):
            raise ValueError('Mapping protocol is invalid.')
    if len(str(d.get('secret', ''))) < 16:
        raise ValueError('Connection secret is invalid.')
    if 'camouflage' in d:
        d['camouflage'] = camouflage(d)
    direction_for(d)
    p = PROFILES[d['profile']]
    if p.get('transport', 'tcp') == 'paqet':
        iran, abroad = addresses(d)
        if d['carrier'] != 'none' or ':' in iran or ':' in abroad:
            raise ValueError('Paqet needs public IPv4 on both sides and no GRE/VXLAN/IPIP carrier (Kariz docs/paqet.md).')

    if p['engine'] in CORE_WRAPPED and direction_for(d) == 'direct' and any(m['network'] != 'tcp' for m in d['maps']):
        raise ValueError(f"{p['engine']} direct mode runs through tuntunnel-core and carries TCP mappings only.")
    if p['engine'] == 'native':
        if direction_for(d) != 'direct':
            raise ValueError('IPIP is symmetric and has no reverse dial mode.')
        if ':' in d['iran_ip'] or ':' in d['abroad_ip']:
            raise ValueError('native-ipip requires IPv4 endpoints.')
        if d['iran_ip'] == d['abroad_ip'] or ipaddress.ip_address(d['iran_ip']).is_loopback or ipaddress.ip_address(d['abroad_ip']).is_loopback:
            raise ValueError('native-ipip requires distinct non-loopback IPv4 endpoints.')
        if d.get('carrier') != 'ipip':
            raise ValueError('native-ipip requires carrier=ipip.')
        if any(ipaddress.ip_address(d.get(k, v)).version != 4 for k, v in
               (('entry_bind', '0.0.0.0'), ('target', '127.0.0.1'))):
            raise ValueError('native-ipip mappings require IPv4 addresses.')
    if p['engine'] == 'spoof':
        if direction_for(d) != 'direct':
            raise ValueError('spoof-wg uses direct mode (Iran local -> Foreign remote).')
        if d.get('carrier') != 'wg':
            raise ValueError('spoof-wg requires carrier=wg.')
        if d.get('spoof_send', 'tcp') not in SPOOF_TRANSPORTS or d.get('spoof_recv', 'udp') not in SPOOF_TRANSPORTS:
            raise ValueError('Spoof send/recv transport must be tcp, udp, or icmp.')
        port(d.get('spoof_port', 443), 'Spoof source port')
        d['spoof_ips'] = parse_spoof_ips(d.get('spoof_ips') or list(DEFAULT_SPOOF_IPS))
    if p['engine'] == 'split-xhttp':
        if direction_for(d) != 'direct':
            raise ValueError('split-xhttp uses direct upload path (Iran -> Foreign) with direct Foreign download.')
        xp = str(d.get('xhttp_path', ''))
        if not re.fullmatch(r'/[A-Za-z0-9_./-]{3,64}', xp):
            raise ValueError('xhttp_path must start with / and contain 3-64 safe path characters.')
        if d.get('split_uplink', 'reality') not in SPLIT_UPLINKS:
            raise ValueError('split_uplink must be reality, h2tls, or carrier.')
        if d.get('split_uplink') == 'carrier' and d.get('carrier') == 'none':
            raise ValueError('split_uplink=carrier requires a private carrier (gre, gretap, vxlan, or ipip).')
        port(d.get('download_port', d['maps'][0]['entry']), 'Download port')
        if not str(d.get('download_address', '')).strip():
            raise ValueError('download_address is required for split-xhttp.')
    if p['engine'] == 'backhaul' and any(m['network'] != 'tcp' for m in d['maps']):
        raise ValueError('Backhaul profiles support TCP mappings only.')
    if p['engine'] == 'xray':
        try:
            uuid.UUID(d['secret'])
        except (ValueError, TypeError, AttributeError) as exc:
            raise ValueError('Xray secret must be a UUID.') from exc
    if d.get('adapter_port') == d['port'] or any(m['entry'] == d['port'] for m in d['maps']):
        raise ValueError('Tunnel, adapter and entry listeners must use distinct ports.')
    pp = d.get('proxy_protocol', 'off')
    if pp not in PROXY_PROTOCOLS:
        raise ValueError('Proxy protocol must be off, v1, or v2.')
    if pp != 'off' and p['engine'] == 'native':
        raise ValueError('native-ipip is a kernel L3 tunnel and does not support Proxy Protocol.')
    if pp != 'off' and all(m.get('network') == 'udp' for m in d['maps']):
        raise ValueError('Proxy Protocol requires TCP mappings (select tcp or both).')


def encode_code(d):
    validate(d)
    raw = json.dumps(d, separators=(',', ':'), sort_keys=True).encode()
    return 'TE1:' + base64.urlsafe_b64encode(raw).decode().rstrip('=')


def setup_link(d):
    return 'tuntunnel://' + encode_code(d)[4:]


def decode_code(code):
    code = code.strip().strip("'\"")
    if code.startswith('tuntunnel://'):
        raw_body = code[len('tuntunnel://'):]
    elif code.startswith('TE1:'):
        raw_body = code[4:]
    else:
        raise ValueError('Setup link must start with tuntunnel:// or TE1:.')
    body = raw_body + '=' * (-len(raw_body) % 4)
    try:
        data = json.loads(base64.urlsafe_b64decode(body.encode()).decode())
    except Exception as exc:
        raise ValueError('Connection code is corrupted or invalid.') from exc
    if not isinstance(data, dict):
        raise ValueError('Connection settings must be an object.')
    if 'direction' not in data:
        data['direction'] = profile_direction(data.get('profile'))
    if 'adapter_port' not in data:
        tp = int(data.get('port', 30443))
        used = {tp} | {int(m['entry']) for m in data.get('maps', [])} | {int(m['target']) for m in data.get('maps', [])}
        data['adapter_port'] = next_free_port(tp, used)
    validate(data)
    return data


def addresses(d):
    if d['carrier'] == 'none':
        return d['iran_ip'], d['abroad_ip']
    hosts = ipaddress.ip_network(d['subnet'], strict=False).hosts()
    return str(next(hosts)), str(next(hosts))


def profile_direction(profile):
    p = PROFILES.get(profile, {})
    return p.get('direction', 'reverse' if p.get('engine') in ('backpack', 'backhaul', 'rathole') else 'direct')


def direction_for(d):
    direction = d.get('direction', profile_direction(d.get('profile')))
    if direction not in ('direct', 'reverse'):
        raise ValueError('Direction must be direct or reverse.')
    return direction


def side_for(d, role):
    if role not in ('server', 'client'):
        raise ValueError('Role must be server or client.')
    direction = direction_for(d)
    if direction == 'reverse':
        return 'iran' if role == 'server' else 'abroad'
    return 'abroad' if role == 'server' else 'iran'


def needs_adapter(d):
    engine = PROFILES[d['profile']]['engine']
    return engine in ('sing-box', 'xray') and direction_for(d) == 'reverse'


def camouflage(d):
    value = d.get('camouflage', 'www.microsoft.com:443')
    if not isinstance(value, str) or not value or re.search(r'\s', value):
        raise ValueError('Camouflage must be a hostname/IP and optional port.')
    parsed = urllib.parse.urlsplit('//' + value)
    try:
        host, number = parsed.hostname, parsed.port
    except ValueError as exc:
        raise ValueError('Invalid camouflage port.') from exc
    if not host or parsed.username is not None or parsed.password is not None or parsed.path or parsed.query or parsed.fragment:
        raise ValueError('Invalid camouflage address.')
    if ':' in host:
        ipaddress.IPv6Address(host)
    elif not all(re.fullmatch(r'[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?', label) for label in host.split('.')):
        raise ValueError('Invalid camouflage hostname.')
    if value.endswith(':'):
        raise ValueError('Invalid camouflage port.')
    return endpoint(host, port(number if number is not None else 443, 'Camouflage port'))


def x25519_pub(priv):
    # RFC 7748 ladder, stdlib only: REALITY needs the public key at config time on both sides
    if len(priv) != 32:
        raise ValueError('X25519 private key must contain 32 bytes.')
    P, k = 2**255 - 19, bytearray(priv)
    k[0] &= 248; k[31] = (k[31] & 127) | 64
    k = int.from_bytes(k, 'little')
    x1, x2, z2, x3, z3, swap = 9, 1, 0, 9, 1, 0
    for t in range(254, -1, -1):
        bit = (k >> t) & 1
        if swap ^ bit:
            x2, x3, z2, z3 = x3, x2, z3, z2
        swap = bit
        a, b, aa, bb = (x2 + z2) % P, (x2 - z2) % P, 0, 0
        aa, bb = a * a % P, b * b % P
        e, c, d_ = (aa - bb) % P, (x3 + z3) % P, (x3 - z3) % P
        da, cb = d_ * a % P, c * b % P
        x3, z3 = (da + cb) ** 2 % P, x1 * (da - cb) ** 2 % P
        x2, z2 = aa * bb % P, e * (aa + 121665 * e) % P
    if swap:
        x2, z2 = x3, z3
    return (x2 * pow(z2, P - 2, P) % P).to_bytes(32, 'little')


def reality_keys(secret):
    priv = hashlib.sha256(('reality:' + secret).encode()).digest()
    b64 = lambda b: base64.urlsafe_b64encode(b).decode().rstrip('=')
    return b64(priv), b64(x25519_pub(priv)), hashlib.sha256(('sid:' + secret).encode()).hexdigest()[:16]


def endpoint(host, number):
    return f'[{host}]:{number}' if ':' in host else f'{host}:{number}'


def cert_pin(path):
    import hashlib, ssl
    return hashlib.sha256(ssl.PEM_cert_to_DER_cert(Path(path).read_text())).hexdigest()


def make_certificate(directory):
    run(['openssl', 'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256',
         '-nodes', '-days', '3650', '-subj', '/CN=tunnel-extra.local',
         '-addext', 'subjectAltName=DNS:tunnel-extra.local',
         '-addext', 'basicConstraints=critical,CA:TRUE',
         '-keyout', str(directory / 'key.pem'), '-out', str(directory / 'cert.pem')])
    (directory / 'key.pem').chmod(0o600)
    (directory / 'cert.pem').chmod(0o600)


def make_config(d, role, directory):
    validate(d)
    side_for(d, role)
    directory = Path(directory)
    p = PROFILES[d['profile']]
    iran, abroad = addresses(d)
    direction = direction_for(d)
    remote = iran if direction == 'reverse' else abroad
    ip_obj = ipaddress.ip_address(remote)
    # ponytail: bind carrier/private GRE IP directly so internal tunnel ports stay off public NICs.
    listen = remote if (d.get('carrier', 'none') != 'none' or (ip_obj.is_private and not ip_obj.is_loopback)) else ('::' if ':' in remote else '0.0.0.0')
    cert, key = str(directory / 'cert.pem'), str(directory / 'key.pem')
    if role == 'client' and d.get('certificate'):
        cert_p = directory / 'cert.pem'
        if not cert_p.exists():
            try:
                write(cert_p, d['certificate'])
            except OSError as exc:
                raise RuntimeError('Unable to write trusted peer certificate.') from exc
    if p['engine'] == 'sing-box':
        inbound = dict(type='trojan', tag='tunnel', listen=listen, listen_port=d['port'],
                       users=[dict(password=d['secret'])],
                       tls=dict(enabled=True, min_version='1.3', certificate_path=cert, key_path=key))
        outbound = dict(type='trojan', tag='tunnel', server=remote, server_port=d['port'],
                        password=d['secret'], tls=dict(enabled=True, min_version='1.3',
                        server_name=d['server_name'], certificate=d['certificate'].splitlines()))
        transport = p.get('transport')
        if transport == 'reality':
            host, _, number = camouflage(d).rpartition(':')
            host = host.strip('[]')
            uid = str(uuid.uuid5(uuid.NAMESPACE_DNS, d['secret']))
            priv, pub, sid = reality_keys(d['secret'])
            inbound.update(type='vless', users=[dict(uuid=uid)], tls=dict(enabled=True, server_name=host,
                reality=dict(enabled=True, handshake=dict(server=host, server_port=int(number)), private_key=priv, short_id=[sid])))
            outbound.update(type='vless', uuid=uid, tls=dict(enabled=True, server_name=host,
                utls=dict(enabled=True, fingerprint='chrome'), reality=dict(enabled=True, public_key=pub, short_id=sid)))
            outbound.pop('password')
        elif transport == 'hysteria2':
            inbound['type'] = outbound['type'] = transport
        elif transport == 'tuic':
            uid = str(uuid.uuid5(uuid.NAMESPACE_DNS, d['secret']))
            inbound.update(type='tuic', users=[dict(uuid=uid, password=d['secret'])])
            outbound.update(type='tuic', uuid=uid)
        elif transport and transport != 'shadowtls':
            tr = dict(type=transport)
            if transport in ('ws', 'httpupgrade', 'http'):
                tr['path'] = '/tunnel'
            if transport == 'grpc':
                tr['service_name'] = 'tunnel'
            if transport == 'http':
                tr['host'] = [d['server_name']]
            inbound['transport'] = outbound['transport'] = tr
            if transport == 'httpupgrade':
                # ponytail: keep HTTPUpgrade; VLESS handles fragmented request headers.
                uid = str(uuid.uuid5(uuid.NAMESPACE_DNS, d['secret']))
                inbound.update(type='vless', users=[dict(uuid=uid)])
                outbound.update(type='vless', uuid=uid)
                outbound.pop('password', None)
                inbound['tls']['alpn'] = outbound['tls']['alpn'] = ['http/1.1']
        inbounds, outbounds = [inbound], [outbound]
        if transport == 'shadowtls':
            host, _, port = camouflage(d).rpartition(':')
            host = host.strip('[]')
            key = base64.b64encode(hashlib.sha256(d['secret'].encode()).digest()[:16]).decode()
            ss = dict(type='shadowsocks', tag='tunnel', method='2022-blake3-aes-128-gcm', password=key)
            ss['multiplex'] = dict(enabled=True)
            inbounds = [dict(type='shadowtls', tag='stls', listen=listen, listen_port=d['port'], version=3,
                             users=[dict(name='tunnel', password=d['secret'])], handshake=dict(server=host, server_port=int(port)),
                             strict_mode=True, detour='tunnel'), ss]
            # ponytail: camouflage cert not verified; auth is the ShadowTLS v3 HMAC + inner AEAD key
            outbounds = [dict(ss, server=None, detour='stls'),
                         dict(type='shadowtls', tag='stls', server=remote, server_port=d['port'], version=3, password=d['secret'],
                              tls=dict(enabled=True, server_name=host, insecure=True))]
            outbounds[0].pop('server')
            outbounds[0]['multiplex'] = dict(enabled=True, protocol='smux')
        if p.get('mux'):
            inbound['multiplex'] = dict(enabled=True)
            inbound['tcp_fast_open'] = True
            outbound['tcp_fast_open'] = True
            outbound['multiplex'] = dict(enabled=True, protocol=p['mux'], max_connections=d['pool'],
                                         min_streams=4, max_streams=128, padding=False)
        if role == 'server':
            return dict(log=dict(level='warn'), inbounds=inbounds, outbounds=[dict(type='direct', tag='backend')],
                        route=dict(rules=[dict(inbound=['tunnel'], ip_cidr=[d['target'] + ('/128' if ':' in d['target'] else '/32')],
                        port=sorted(set(m['target'] for m in d['maps'])), action='route', outbound='backend'),
                        dict(inbound=['tunnel'], action='reject')], final='backend'))
        entries = [dict(type='direct', tag='entry' + str(m['entry']), listen=d['entry_bind'],
                        listen_port=m['entry'], override_address=d['target'], override_port=m['target'],
                        **({} if m['network'] == 'both' else dict(network=m['network']))) for m in d['maps']]
        return dict(log=dict(level='warn'), inbounds=entries, outbounds=outbounds, route=dict(final='tunnel'))
    if p['engine'] == 'xray':
        kcp = p['transport'] == 'kcp'
        real = p['transport'].startswith('reality-')
        net = p['transport'].split('-', 1)[1] if real else p['transport']
        stream = dict(network=net, security='reality' if real else 'none' if kcp else 'tls')
        if real:
            host = camouflage(d).rpartition(':')[0]
            priv, pub, sid = reality_keys(d['secret'])
            stream['realitySettings'] = (dict(show=False, dest=camouflage(d), serverNames=[host], privateKey=priv, shortIds=[sid])
                                         if role == 'server' else dict(serverName=host, fingerprint='chrome', publicKey=pub, shortId=sid, spiderX='/'))
            stream[net + 'Settings'] = dict(serviceName='tunnel') if net == 'grpc' else dict(path='/tunnel', mode='auto')
        elif kcp:
            stream['kcpSettings'] = dict(mtu=1350, tti=20, uplinkCapacity=100, downlinkCapacity=100,
                                        congestion=True, readBufferSize=16, writeBufferSize=16,
                                        seed=d['secret'], header=dict(type='none'))
        else:
            stream['tlsSettings'] = (dict(minVersion='1.3', certificates=[dict(certificateFile=cert, keyFile=key)])
                                     if role == 'server' else dict(minVersion='1.3', serverName=d['server_name'],
                                     certificates=[dict(usage='verify', certificateFile=cert, certificate=d['certificate'].splitlines())]))
            tr = p['transport']
            stream[tr + 'Settings'] = dict(serviceName='tunnel') if tr == 'grpc' else dict(path='/tunnel', **(dict(mode='auto') if tr == 'xhttp' else {}))
        protocol = 'vmess' if kcp else 'vless'
        if role == 'server':
            settings = dict(clients=[dict(id=d['secret'])], **({} if kcp else dict(decryption='none')))
            return dict(log=dict(loglevel='warning'), inbounds=[dict(tag='tunnel', listen=listen, port=d['port'],
                        protocol=protocol, settings=settings, streamSettings=stream)],
                        outbounds=[dict(tag='blocked', protocol='blackhole'),
                                   dict(tag='backend', protocol='freedom', settings=dict(finalRules=[dict(action='allow'), dict(action='block')]))],
                        routing=dict(rules=[dict(type='field', inboundTag=['tunnel'], ip=[d['target']],
                        port=','.join(str(m['target']) for m in d['maps']), outboundTag='backend'),
                        dict(type='field', inboundTag=['tunnel'], outboundTag='blocked')]))
        user = dict(id=d['secret'], **(dict(security=p['cipher']) if kcp else dict(encryption='none')))
        return dict(log=dict(loglevel='warning'),
                    inbounds=[dict(tag='entry' + str(m['entry']), listen=d['entry_bind'], port=m['entry'],
                    protocol='dokodemo-door', settings=dict(address=d['target'], port=m['target'],
                    network='tcp,udp' if m['network'] == 'both' else m['network'])) for m in d['maps']],
                    outbounds=[dict(tag='tunnel', protocol=protocol, settings=dict(vnext=[dict(address=remote,
                    port=d['port'], users=[user])]), streamSettings=stream)])
    if p['engine'] == 'backpack':
        transport = p['transport']
        mappings = [f"{endpoint(d['entry_bind'], m['entry'])}={endpoint(d['target'], m['target'])}" for m in d['maps']]
        has_udp = any(m['network'] in ('udp', 'both') for m in d['maps'])
        direction = d.get('direction', 'reverse')
        if direction == 'direct':
            if role == 'client':
                cfg = dict(role='client', transport=transport, token=d['secret'], remote_addr=endpoint(remote, d['port']),
                           ports=mappings, accept_udp=has_udp,
                           connection_pool=max(1, min(d['pool'], 32)), retry_interval=1, dial_timeout=5, skip_optz=True,
                           log_level='warn', nodelay=True, keepalive=60, mux_con=8, mux_version=2, mux_framesize=32768,
                           mux_recievebuffer=16777216, mux_streambuffer=1048576)
            else:
                cfg = dict(role='server', transport=transport, token=d['secret'], bind_addr=endpoint(listen, d['port']),
                           skip_optz=True, log_level='warn', nodelay=True, keepalive=60,
                           mux_con=8, mux_version=2, mux_framesize=32768, mux_recievebuffer=16777216, mux_streambuffer=1048576,
                           channel_size=2048, heartbeat=20, web_port=0)
        else:
            if role == 'server':
                cfg = dict(role='server', transport=transport, token=d['secret'], bind_addr=endpoint(listen, d['port']),
                           ports=mappings, accept_udp=has_udp, skip_optz=True, log_level='warn', nodelay=True, keepalive=60,
                           mux_con=8, mux_version=2, mux_framesize=32768, mux_recievebuffer=16777216, mux_streambuffer=1048576,
                           channel_size=2048, heartbeat=20, web_port=0)
            else:
                cfg = dict(role='client', transport=transport, token=d['secret'], remote_addr=endpoint(remote, d['port']),
                           connection_pool=max(1, min(d['pool'], 32)), retry_interval=1, dial_timeout=5, skip_optz=True,
                           log_level='warn', nodelay=True, keepalive=60, mux_con=8, mux_version=2, mux_framesize=32768,
                           mux_recievebuffer=16777216, mux_streambuffer=1048576)
            if transport == 'stealth':
                local_ip = abroad if direction == 'reverse' else iran
                cfg['local_addr'] = '127.0.0.1' if ipaddress.ip_address(remote).is_loopback else local_ip
        if transport in ('kcp', 'pck', 'xdi'):
            cfg.update(kcp_mtu=1200, kcp_interval=20, kcp_resend=2, kcp_nodelay=1, kcp_nocongestion=0,
                       kcp_sndwnd=2048, kcp_rcvwnd=2048, kcp_acknodelay=True, kcp_datashards=10, kcp_parityshards=3)
        return cfg
    if p['engine'] == 'kariz':
        transport = p['transport']
        profile_mode = p.get('mode', 'ultraspeed')
        is_entry = (role == 'client') if direction == 'direct' else (role == 'server')
        kariz_role = 'entry' if is_entry else 'exit'
        cfg = {
            'role': kariz_role,
            'mode': direction,
            'profile': profile_mode,
            'tunnel': {
                'transport': transport,
                'token': d['secret'],
            },
            'log': {'level': 'warn'}
        }
        if role == 'server':
            cfg['tunnel']['listen'] = endpoint(listen, d['port'])
        else:
            cfg['tunnel']['remote'] = endpoint(remote, d['port'])
        if is_entry:
            cfg['forwards'] = [
                {'listen': endpoint(d['entry_bind'], m['entry']), 'target': endpoint(d['target'], m['target']), 'protocol': 'tcp+udp' if m['network'] == 'both' else m['network']}
                for m in d['maps']
            ]
        if transport == 'wss':
            cfg['tunnel']['tls'] = ({'cert': cert, 'key': key} if role == 'server' else {'sni': d['server_name'], 'pin_sha256': cert_pin(cert)})
        return cfg
    if p['engine'] == 'backhaul':
        transport = p['transport']
        mappings = [f"{endpoint(d['entry_bind'], m['entry'])}={endpoint(d['target'], m['target'])}" for m in d['maps']]
        if role == 'server':
            return {
                'server': {
                    'bind_addr': endpoint(listen, d['port']),
                    'transport': transport,
                    'token': d['secret'],
                    'channel_size': 2048,
                    'keepalive': 60,
                    'nodelay': True,
                    'heartbeat': 20,
                    'ports': mappings,
                    **({'tls_cert': cert, 'tls_key': key} if transport in ('wss', 'wssmux') else {}),
                }
            }
        else:
            return {
                'client': {
                    'remote_addr': endpoint(remote, d['port']),
                    'transport': transport,
                    'token': d['secret'],
                    'connection_pool': max(1, min(d['pool'], 48)),
                    'nodelay': True,
                    'keepalive': 60,
                    'retry_interval': 1,
                }
            }
    if p['engine'] == 'gost':
        transport = p['transport'].split('+', 1)[1]
        auth = dict(username='tunnel', password=d['secret'])
        encrypted = transport in ('tls', 'wss', 'quic', 'grpc', 'h2', 'dtls')
        if role == 'server':
            listener = dict(type=transport)
            if encrypted:
                listener['tls'] = dict(certFile=cert, keyFile=key)
            if transport == 'dtls':
                listener['metadata'] = dict(mtu='1200', flightInterval='1000ms')  # gost dtls rejects zero defaults
            return dict(log=dict(level='warn'), services=[dict(name='tunnel', addr=endpoint(listen, d['port']),
                listener=listener, handler=dict(type='relay', auth=auth, metadata=dict(bind=direction == 'reverse')))])
        node = dict(name='peer', addr=endpoint(remote, d['port']), connector=dict(type='relay', auth=auth), dialer=dict(type=transport))
        if encrypted:
            node['dialer']['tls'] = dict(caFile=cert, serverName=d['server_name'], secure=True)
        if transport == 'dtls':
            node['dialer']['metadata'] = dict(mtu='1200', flightInterval='1000ms')
        if transport == 'grpc':
            node['dialer']['metadata'] = dict(host=d['server_name'])  # gRPC authority must match cert name, not dial IP
        services = []
        for m in d['maps']:
            for network in ('tcp', 'udp') if m['network'] == 'both' else (m['network'],):
                kind = ('r' if direction == 'reverse' else '') + network
                services.append(dict(name=f"entry-{m['entry']}-{network}", addr=endpoint(d['entry_bind'], m['entry']),
                    listener=dict(type=kind, **(dict(chain='tunnel') if direction == 'reverse' else {})),
                    handler=dict(type=kind, **(dict(chain='tunnel') if direction == 'direct' else {})),
                    forwarder=dict(nodes=[dict(name='backend', addr=endpoint(d['target'], m['target']))])))
        return dict(log=dict(level='warn'), services=services, chains=[dict(name='tunnel', hops=[dict(name='peer', nodes=[node])])])
    if p['engine'] == 'rathole':
        transport = dict(type=p['transport'])
        if p['transport'] == 'noise':
            transport['noise'] = dict(pattern='Noise_NN_25519_ChaChaPoly_BLAKE2s')
        elif p['transport'] == 'tls':
            if role == 'server':
                identity = directory / 'identity.p12'
                if not identity.exists():
                    run(['openssl', 'pkcs12', '-export', '-inkey', key, '-in', cert, '-out', identity, '-passout', 'pass:'])
                    identity.chmod(0o600)
                transport['tls'] = dict(pkcs12=str(identity), pkcs12_password='')
            else:
                transport['tls'] = dict(trusted_root=cert, hostname=d['server_name'])
        elif p['transport'] == 'websocket':
            transport['websocket'] = dict(tls=False)
        services = {}
        for m in d['maps']:
            for network in ('tcp', 'udp') if m['network'] == 'both' else (m['network'],):
                services[f"entry_{m['entry']}_{network}"] = dict(type=network, **({'bind_addr': endpoint(d['entry_bind'], m['entry'])} if role == 'server' else {'local_addr': endpoint(d['target'], m['target'])}))
        cfg = dict(default_token=d['secret'], transport=transport, services=services)
        cfg['bind_addr' if role == 'server' else 'remote_addr'] = endpoint(listen if role == 'server' else remote, d['port'])
        return {role: cfg}
    if p['engine'] == 'tuntunnel-core':
        token = base64.b64encode(hashlib.sha256(('tuntunnel-core:' + d['secret']).encode()).digest()).decode()
        maps = [dict(entry=endpoint(d['entry_bind'], m['entry']), target=endpoint(d['target'], m['target']),
                     network=m['network']) for m in d['maps']]
        tr = p['transport']
        pool = d.get('pool', 16) if 'mux' in tr else 0
        pp_kw = {'proxy_protocol': d['proxy_protocol']} if d.get('proxy_protocol', 'off') != 'off' else {}
        if d.get('cdn'):
            ws_path = cdn_url(d['cdn']).path
            if role == 'server':
                return dict(listen=endpoint('127.0.0.1', d['port']), connect=False, mode=direction,
                            transport='wsmux' if 'mux' in tr else 'ws', ws_path=ws_path,
                            pool=pool, token=token, maps=maps, **pp_kw)
            return dict(peer=endpoint(remote, d['port']), connect=True, mode=direction, transport=tr,
                        cdn=d['cdn'], ws_path=ws_path, pool=pool, token=token, maps=maps, **pp_kw)
        if role == 'server':
            cfg = dict(listen=endpoint(listen, d['port']), connect=False, mode=direction, transport=tr, pool=pool, token=token, maps=maps, **pp_kw)
            if tr in ('wss', 'wssmux'):
                cfg['cert'], cfg['key'] = cert, key
            return cfg
        cfg = dict(peer=endpoint(remote, d['port']), connect=True, mode=direction, transport=tr, pool=pool, token=token, maps=maps, **pp_kw)
        if tr in ('wss', 'wssmux'):
            der = base64.b64decode(''.join(ln for ln in d['certificate'].splitlines() if not ln.startswith('-----')))
            cfg['pin'] = hashlib.sha256(der).hexdigest()
        return cfg
    if p['engine'] == 'spoof':
        is_iran = side_for(d, role) == 'iran'
        recv_port, local_wg_udp, remote_wg_port = spoof_ports(d)
        if is_iran:
            ip_file = directory / 'spoof-ips.txt'
            write(ip_file, '\n'.join(d['spoof_ips']) + '\n')
            return dict(
                mode='local',
                listen=f'127.0.0.1:{local_wg_udp}',
                remote=d['abroad_ip'],
                remote_port=int(d['port']),
                recv_port=recv_port,
                spoof_ip_file=str(ip_file),
                spoof_port=int(d.get('spoof_port', 443)),
                send_transport=d.get('spoof_send', 'tcp'),
                recv_transport=d.get('spoof_recv', 'udp'),
            )
        return dict(
            mode='remote',
            listen_port=int(d['port']),
            forward=f'127.0.0.1:{remote_wg_port}',
            client_ip=d['iran_ip'],
            client_port=recv_port,
            spoof_ip=d['abroad_ip'],
            spoof_port=int(d['port']),
            send_transport=d.get('spoof_recv', 'udp'),
            recv_transport=d.get('spoof_send', 'tcp'),
        )
    raise ValueError('No native configuration available for selected engine.')


def reliable_dtls_config(d, role, directory):
    """Keep DTLS on wire; KCP retransmits/reorders the inner relay stream."""
    cfg = make_config(d, role, directory)
    forbidden = {d['port'], d['adapter_port']} | {m[k] for m in d['maps'] for k in ('entry', 'target')}
    a = next_free_port(d['adapter_port'], forbidden)
    b = next_free_port(a, forbidden | {a})
    kcp = {'kcp.key': d['secret'], 'kcp.crypt': 'none', 'kcp.mtu': 1000,
           'kcp.nocomp': True, 'kcp.mode': 'fast', 'kcp.sndwnd': 256, 'kcp.rcvwnd': 256}
    if role == 'server':
        outer = cfg['services'][0]
        auth = outer['handler']['auth']
        outer['handler'] = dict(type='udp', chain='local-datagrams')
        cfg['chains'] = [dict(name='local-datagrams', hops=[dict(name='local', nodes=[
            dict(name='reliable-peer', addr=endpoint('127.0.0.1', b),
                 connector=dict(type='forward'), dialer=dict(type='udp'))])])]
        outer['forwarder'] = dict(nodes=[dict(name='reliable-peer', addr=endpoint('127.0.0.1', b))])
        cfg['services'].append(dict(name='reliable-relay', addr=endpoint('127.0.0.1', b),
            listener=dict(type='kcp', metadata=kcp),
            handler=dict(type='relay', auth=auth,
                         metadata=dict(bind=d.get('direction') == 'reverse'))))
    else:
        dtls = cfg['chains'][0]
        dtls['name'] = 'encrypted-datagrams'
        auth = dtls['hops'][0]['nodes'][0]['connector']['auth']
        dtls['hops'][0]['nodes'][0]['connector'] = dict(type='forward')
        cfg['chains'] = [dict(name='tunnel', hops=[dict(name='reliable-peer', nodes=[
            dict(name='peer', addr=endpoint('127.0.0.1', a),
                 connector=dict(type='relay', auth=auth),
                 dialer=dict(type='kcp', metadata=kcp))])]), dtls]
        cfg['services'].append(dict(name='encrypted-datagrams', addr=endpoint('127.0.0.1', a),
            listener=dict(type='udp', metadata=dict(keepalive=True, ttl='120s', readBufferSize=65535)),
            handler=dict(type='udp', chain='encrypted-datagrams'),
            forwarder=dict(nodes=[dict(name='reliable-peer', addr=endpoint('127.0.0.1', b))])))
    return cfg


def core_wrapped_bundle(d, role, directory):
    """Direct for reverse-only engines: engine listens abroad, Iran dials out; tuntunnel-core reverse rides on it."""
    iran, abroad = addresses(d)
    ap = d['adapter_port']
    forbidden = {d['port'], ap} | {m[k] for m in d['maps'] for k in ('entry', 'target')}
    cp = next_free_port(ap, forbidden)
    # engine in its native reverse orientation, endpoints swapped: listener on abroad, dialer on Iran
    inner = dict(d, direction='reverse', carrier='none', iran_ip=abroad, abroad_ip=iran, target='127.0.0.1',
                 entry_bind='127.0.0.1', maps=[dict(entry=ap, target=cp, network='tcp')])
    suffix = 'toml' if PROFILES[d['profile']]['engine'] in ('backhaul', 'rathole') else 'json'
    engine_item = dict(engine=PROFILES[d['profile']]['engine'], name=f'{role}.{suffix}', config=make_config(inner, role, directory))
    token = base64.b64encode(hashlib.sha256(('tuntunnel-core:' + d['secret']).encode()).digest()).decode()
    maps = [dict(entry=endpoint(d['entry_bind'], m['entry']), target=endpoint(d['target'], m['target'])) for m in d['maps']]
    pp_kw = {'proxy_protocol': d['proxy_protocol']} if d.get('proxy_protocol', 'off') != 'off' else {}
    if role == 'client':  # Iran: entries + core listener reached only through the engine
        core = dict(listen=endpoint('127.0.0.1', cp), connect=False, mode='reverse', token=token, maps=maps, **pp_kw)
    else:  # abroad: core dials the engine-exposed loopback port, serves targets
        core = dict(peer=endpoint('127.0.0.1', ap), connect=True, mode='reverse', token=token, maps=maps, **pp_kw)
    return [engine_item, dict(engine='tuntunnel-core', name='core.json', config=core)]


def config_bundle(d, role, directory):
    validate(d)
    p = PROFILES[d['profile']]
    engine = p['engine']
    if engine == 'native':
        return []
    if engine == 'split-xhttp':
        is_iran = side_for(d, role) == 'iran'
        iran_addr, abroad_addr = addresses(d)
        entry_port = d['maps'][0]['entry']
        target_port = d['maps'][0]['target']
        dl_port = int(d.get('download_port', entry_port))
        ap = int(d['adapter_port'])
        uplink = d.get('split_uplink', 'carrier' if d['carrier'] != 'none' else 'reality')
        cert, key = str(directory / 'cert.pem'), str(directory / 'key.pem')
        listen_bind = '::' if ':' in abroad_addr else '0.0.0.0'
        pp = d.get('proxy_protocol', 'off')
        if is_iran:
            items = []
            iran_listen_bind = d['entry_bind']
            iran_listen_port = entry_port
            if pp != 'off':
                forbidden = {int(d['port']), ap, entry_port, target_port, dl_port}
                iran_listen_port = next_free_port(21000, forbidden)
                iran_listen_bind = '127.0.0.1'
                items.append(dict(engine='tuntunnel-core', name='pp.json', config=dict(
                    mode='pp', proxy_protocol=pp,
                    maps=[dict(entry=endpoint(d['entry_bind'], entry_port),
                               target=endpoint('127.0.0.1', iran_listen_port), network='tcp')],
                )))
            core_cfg = dict(
                mode='split-xhttp-iran',
                listen=endpoint(iran_listen_bind, iran_listen_port),
                xhttp_path=d['xhttp_path'],
                cert=cert, key=key,
                max_streams=512, rotate_min_sec=90, rotate_max_sec=150,
                maps=[],
            )
            if uplink == 'reality':
                _, pub, sid = reality_keys(d['secret'])
                cam_dest = camouflage(d)
                cam_host = cam_dest.rsplit(':', 1)[0]
                uid = str(uuid.uuid5(uuid.NAMESPACE_DNS, d['secret']))
                xray_cfg = dict(
                    log=dict(loglevel='warning'),
                    inbounds=[dict(tag='in', listen='127.0.0.1', port=ap, protocol='dokodemo-door',
                                   settings=dict(address='127.0.0.1', port=ap, network='tcp'))],
                    outbounds=[dict(tag='out', protocol='vless',
                                    settings=dict(vnext=[dict(address=abroad_addr, port=int(d['port']),
                                                              users=[dict(id=uid, encryption='none')])]),
                                    streamSettings=dict(network='tcp', security='reality',
                                                        realitySettings=dict(fingerprint='chrome', serverName=cam_host,
                                                                             publicKey=pub, shortId=sid)))],
                )
                core_cfg['upload_target'] = f'http://127.0.0.1:{ap}'
                items.insert(0, dict(engine='xray', name='reality-in.json', config=xray_cfg))
            elif uplink == 'carrier':
                core_cfg['upload_target'] = f"http://{endpoint(abroad_addr, int(d['port']))}"
            else:
                core_cfg['upload_target'] = f"https://{endpoint(abroad_addr, int(d['port']))}"
                if d.get('certificate'):
                    der = base64.b64decode(''.join(ln for ln in d['certificate'].splitlines() if not ln.startswith('-----')))
                    core_cfg['pin'] = hashlib.sha256(der).hexdigest()
            items.append(dict(engine='tuntunnel-core', name='split-iran.json', config=core_cfg))
            return items
        items = []
        exit_cfg = dict(
            mode='split-xhttp-exit',
            download_listen=endpoint(listen_bind, dl_port),
            xhttp_path=d['xhttp_path'],
            local_target=f"http://{endpoint(d['target'], target_port)}",
            cert=cert, key=key,
            max_streams=512,
            maps=[],
        )
        if uplink == 'reality':
            priv, _, sid = reality_keys(d['secret'])
            cam_dest = camouflage(d)
            cam_host = cam_dest.rsplit(':', 1)[0]
            uid = str(uuid.uuid5(uuid.NAMESPACE_DNS, d['secret']))
            xray_cfg = dict(
                log=dict(loglevel='warning'),
                inbounds=[dict(tag='in', listen=listen_bind, port=int(d['port']), protocol='vless',
                               settings=dict(clients=[dict(id=uid)], decryption='none'),
                               streamSettings=dict(network='tcp', security='reality',
                                                   realitySettings=dict(dest=cam_dest, serverNames=[cam_host],
                                                                        privateKey=priv, shortIds=[sid])))],
                outbounds=[dict(tag='out', protocol='freedom')],
            )
            exit_cfg['listen'] = f'127.0.0.1:{ap}'
            items.append(dict(engine='xray', name='reality-out.json', config=xray_cfg))
        elif uplink == 'carrier':
            exit_cfg['listen'] = endpoint(abroad_addr, int(d['port']))
        else:
            exit_cfg['listen'] = endpoint(listen_bind, int(d['port']))
        items.append(dict(engine='tuntunnel-core', name='split-exit.json', config=exit_cfg))
        return items
    if engine == 'spoof':
        items = [dict(engine='spoof', name='spoof.json', config=make_config(d, role, directory))]
        pp = d.get('proxy_protocol', 'off')
        if pp != 'off' and side_for(d, role) == 'iran':
            _, abroad_addr = addresses(d)
            pp_maps = [dict(entry=endpoint(d['entry_bind'], m['entry']), target=endpoint(abroad_addr, m['target']), network=m['network']) for m in d['maps']]
            items.append(dict(engine='tuntunnel-core', name='pp.json', config=dict(mode='pp', proxy_protocol=pp, maps=pp_maps)))
        return items
    if engine in CORE_WRAPPED and direction_for(d) == 'direct':
        return core_wrapped_bundle(d, role, directory)
    pp = d.get('proxy_protocol', 'off')
    if pp != 'off' and engine != 'tuntunnel-core' and side_for(d, role) == 'iran':
        forbidden = {d['port'], d.get('adapter_port', d['port'] + 1)} | {m['entry'] for m in d['maps']} | {m['target'] for m in d['maps']}
        inner_maps, pp_maps = [], []
        base = 21000
        for m in d['maps']:
            internal = next_free_port(base, forbidden)
            forbidden.add(internal)
            base = internal
            inner_maps.append(dict(m, entry=internal))
            pp_maps.append(dict(entry=endpoint(d['entry_bind'], m['entry']), target=endpoint('127.0.0.1', internal), network=m['network']))
        inner_d = dict(d, entry_bind='127.0.0.1', maps=inner_maps, proxy_protocol='off')
        return config_bundle(inner_d, role, directory) + [
            dict(engine='tuntunnel-core', name='pp.json', config=dict(mode='pp', proxy_protocol=pp, maps=pp_maps))
        ]
    if not needs_adapter(d):
        suffix = 'toml' if engine in ('kariz', 'backhaul', 'rathole') else 'json'
        cfg = reliable_dtls_config(d, role, directory) if engine == 'gost' and p['transport'] == 'relay+dtls' else make_config(d, role, directory)
        return [dict(engine=engine, name=f'{role}.{suffix}', config=cfg,
                     **(dict(pin=GOST_DTLS_PIN) if engine == 'gost' and p['transport'].endswith('+dtls') else {}))]
    iran, abroad = addresses(d)
    ap = d.get('adapter_port', d['port'] + 1)
    if engine in ('sing-box', 'xray'):
        uid = str(uuid.uuid5(uuid.NAMESPACE_DNS, d['secret']))
        if role == 'server':
            inner = dict(d, direction='direct', iran_ip=iran, abroad_ip=abroad, target='127.0.0.1',
                         entry_bind='127.0.0.1', maps=[dict(entry=ap, target=ap, network='both')])
            outer_cfg = make_config(inner, 'server', directory)
            listen = '::' if ':' in iran else '0.0.0.0'
            portal_cfg = dict(
                log=dict(loglevel='warning'),
                inbounds=[dict(tag='portal-in', listen='127.0.0.1', port=ap, protocol='vless',
                               settings=dict(clients=[dict(id=uid, reverse=dict(tag='portal'))], decryption='none'))]
                         + [dict(tag='entry' + str(m['entry']), listen=d['entry_bind'], port=m['entry'],
                                 protocol='dokodemo-door', settings=dict(address=d['target'], port=m['target'],
                                 network='tcp,udp' if m['network'] == 'both' else m['network'])) for m in d['maps']],
                outbounds=[dict(tag='blocked', protocol='blackhole')],
                routing=dict(rules=[dict(type='field', inboundTag=['entry' + str(m['entry']) for m in d['maps']], outboundTag='portal')]),
            )
            return [dict(engine=engine, name='server.json', config=outer_cfg),
                    dict(engine='xray', name='adapter.json', config=portal_cfg)]
        inner = dict(d, direction='direct', iran_ip=abroad, abroad_ip=iran, target='127.0.0.1',
                     entry_bind='127.0.0.1', maps=[dict(entry=ap, target=ap, network='both')])
        outer_cfg = make_config(inner, 'client', directory)
        bridge_cfg = dict(
            log=dict(loglevel='warning'),
            outbounds=[dict(tag='bridge-out', protocol='vless',
                            settings=dict(address='127.0.0.1', port=ap, id=uid, encryption='none', reverse=dict(tag='bridge'))),
                       dict(tag='backend', protocol='freedom', settings=dict(finalRules=[dict(action='allow'), dict(action='block')])),
                       dict(tag='blocked', protocol='blackhole')],
            routing=dict(rules=[dict(type='field', inboundTag=['bridge'], ip=[d['target']],
                                     port=','.join(str(m['target']) for m in d['maps']), outboundTag='backend'),
                                dict(type='field', inboundTag=['bridge'], outboundTag='blocked')]),
        )
        return [dict(engine=engine, name='client.json', config=outer_cfg),
                dict(engine='xray', name='adapter.json', config=bridge_cfg)]
    return [dict(engine=engine, name=f'{role}.json', config=make_config(d, role, directory))]


def device(d):
    if d['carrier'] == 'gretap':
        return 'gt-' + hashlib.sha256(d['name'].encode()).hexdigest()[:12]
    if d['carrier'] == 'wg':
        return f"wg-{d['name'][:11]}"
    return f"{d['carrier']}-{d['name'][:9]}"


def link_commands(d, role):
    validate(d)
    if d['carrier'] == 'none':
        raise ValueError('No overlay configured.')
    dev = device(d)
    is_iran = side_for(d, role) == 'iran'
    local = d['iran_ip'] if is_iran else d['abroad_ip']
    remote = d['abroad_ip'] if is_iran else d['iran_ip']

    iran_addr, abroad_addr = addresses(d)
    addr = iran_addr if is_iran else abroad_addr
    prefix = ipaddress.ip_network(d['subnet'], strict=False).prefixlen
    if d['carrier'] == 'wg':
        keys = wg_keys(d['secret'])
        _, local_wg_udp, remote_wg_port = spoof_ports(d)
        key_path = ROOT / 'tunnels' / d['name'] / 'wg.key'
        if is_iran:
            wg_cmd = ['wg', 'set', dev, 'private-key', str(key_path), 'peer', keys['abroad_pub'],
                      'allowed-ips', f'{abroad_addr}/32', 'endpoint', f'127.0.0.1:{local_wg_udp}',
                      'persistent-keepalive', '25']
        else:
            wg_cmd = ['wg', 'set', dev, 'listen-port', str(remote_wg_port), 'private-key', str(key_path),
                      'peer', keys['iran_pub'], 'allowed-ips', f'{iran_addr}/32']
        return [['ip', 'link', 'add', dev, 'type', 'wireguard'], wg_cmd,
                ['ip', 'addr', 'replace', f'{addr}/{prefix}', 'dev', dev],
                ['ip', 'link', 'set', dev, 'mtu', str(int(d.get('mtu', 1280))), 'up']]
    if d['carrier'] == 'gre':
        create_cmd = ['ip', 'tunnel', 'add', dev, 'mode', 'gre', 'local', local, 'remote', remote, 'ttl', '255', 'key', str(d['link_id'])]
        mtu = 1472
    elif d['carrier'] == 'gretap':
        create_cmd = ['ip', 'link', 'add', dev, 'type', 'gretap', 'local', local, 'remote', remote, 'ttl', '255', 'key', str(d['link_id'])]
        mtu = 1458  # 1500 minus IPv4, keyed GRE and Ethernet headers
    elif d['carrier'] == 'ipip':
        create_cmd = ['ip', 'tunnel', 'add', dev, 'mode', 'ipip', 'local', local, 'remote', remote, 'ttl', '255']
        mtu = 1480
    else:
        create_cmd = ['ip', 'link', 'add', dev, 'type', 'vxlan', 'id', str(d['link_id']), 'local', local, 'remote', remote, 'dstport', str(d['vxlan_port']), 'nolearning']
        mtu = 1450
    return [create_cmd, ['ip', 'addr', 'replace', f'{addr}/{prefix}', 'dev', dev], ['ip', 'link', 'set', dev, 'mtu', str(int(d.get('mtu', mtu))), 'up']]


def _native_nat_cleanup(name, ipt):
    chain = 'TTN_' + hashlib.sha1(name.encode()).hexdigest()[:8].upper()
    tag = f'tt-{name}'
    for tbl, ch in (('nat', 'PREROUTING'), ('nat', 'POSTROUTING'), ('mangle', 'FORWARD')):
        out = subprocess.run([ipt, '-t', tbl, '-S', ch], capture_output=True, text=True, check=False).stdout or ''
        for ln in out.splitlines():
            if ln.startswith('-A '):
                rule = shlex.split(ln[3:])
                if '--comment' in rule and rule[rule.index('--comment') + 1] == tag:
                    run([ipt, '-t', tbl, '-D', *rule], check=False)
    run([ipt, '-t', 'nat', '-F', chain], check=False)
    run([ipt, '-t', 'nat', '-X', chain], check=False)
    return chain, tag


def link_action(d, role, up=True):
    eng = PROFILES.get(d.get('profile'), {}).get('engine')
    nat_eng = eng in ('native', 'spoof')
    if up:
        validate(d)
    if up and eng == 'spoof' and not shutil.which('wg'):
        raise RuntimeError('spoof-wg requires wireguard-tools (install: apt install -y wireguard-tools).')
    if up and nat_eng:
        if not shutil.which('iptables'):
            raise RuntimeError(f"{d.get('profile')} port mappings require iptables.")
        if Path('/proc/sys/net/ipv4/ip_forward').read_text().strip() != '1':
            raise RuntimeError(f"{d.get('profile')} port mappings require net.ipv4.ip_forward=1.")
    try:
        _link_action(d, role, up)
    except Exception:
        if up and nat_eng:
            _link_action(d, role, False)
        raise


def _link_action(d, role, up):
    dev = device(d)
    eng = PROFILES.get(d.get('profile'), {}).get('engine')
    nat_eng = eng in ('native', 'spoof')
    ipt = shutil.which('iptables')
    if ipt:
        run([ipt, '-t', 'mangle', '-D', 'POSTROUTING', '-p', 'tcp',
             '--tcp-flags', 'SYN,RST', 'SYN', '-o', dev, '-j', 'TCPMSS', '--clamp-mss-to-pmtu'], check=False)
        if nat_eng:
            chain, tag = _native_nat_cleanup(d['name'], ipt)
    run(['ip', 'link', 'del', dev], check=False)
    if up:
        if d['carrier'] == 'wg':
            keys = wg_keys(d['secret'])
            is_iran = side_for(d, role) == 'iran'
            key_path = ROOT / 'tunnels' / d['name'] / 'wg.key'
            write(key_path, (keys['iran_priv'] if is_iran else keys['abroad_priv']) + '\n', 0o600)
        create_cmd, *configure = link_commands(d, role)
        run(create_cmd)
        try:
            for cmd in configure:
                run(cmd)
        except Exception:
            run(['ip', 'link', 'del', dev], check=False)
            raise
        if ipt:
            run([ipt, '-t', 'mangle', '-A', 'POSTROUTING', '-p', 'tcp',
                 '--tcp-flags', 'SYN,RST', 'SYN', '-o', dev, '-j', 'TCPMSS', '--clamp-mss-to-pmtu'], check=False)
            if nat_eng:
                iran_addr, abroad_addr = addresses(d)
                is_iran = side_for(d, role) == 'iran'
                peer_addr = abroad_addr if is_iran else iran_addr
                skip_iran_dnat = eng == 'spoof' and d.get('proxy_protocol', 'off') != 'off'
                if not is_iran and ipaddress.ip_address(d['target']).is_loopback:
                    run(['sysctl', '-qw', f'net.ipv4.conf.{dev}.route_localnet=1'])
                run([ipt, '-t', 'nat', '-N', chain])
                backend_rules = set()
                for m in d['maps']:
                    for proto in (('tcp', 'udp') if m['network'] == 'both' else (m['network'],)):
                        if is_iran and not skip_iran_dnat:
                            pre = [ipt, '-t', 'nat', '-A', 'PREROUTING', '-p', proto, '--dport', str(m['entry']),
                                   '-m', 'addrtype', '--dst-type', 'LOCAL', '-m', 'comment', '--comment', tag, '-j', chain]
                            if d.get('entry_bind', '0.0.0.0') != '0.0.0.0':
                                pre[5:5] = ['-d', d['entry_bind']]
                            run(pre)
                            run([ipt, '-t', 'nat', '-A', chain, '-p', proto, '--dport', str(m['entry']),
                                 '-j', 'DNAT', '--to-destination', f"{peer_addr}:{m['target']}"])
                            run([ipt, '-t', 'nat', '-A', 'POSTROUTING', '-o', dev, '-p', proto,
                                 '-d', peer_addr, '--dport', str(m['target']),
                                 '-m', 'comment', '--comment', tag, '-j', 'MASQUERADE'])
                        elif not is_iran and (proto, m['target']) not in backend_rules:
                            backend_rules.add((proto, m['target']))
                            run([ipt, '-t', 'nat', '-A', 'PREROUTING', '-i', dev, '-s', iran_addr, '-d', abroad_addr, '-p', proto, '--dport', str(m['target']),
                                 '-m', 'comment', '--comment', tag, '-j', chain])
                            run([ipt, '-t', 'nat', '-A', chain, '-p', proto, '--dport', str(m['target']),
                                 '-j', 'DNAT', '--to-destination', f"{d['target']}:{m['target']}"])
                run([ipt, '-t', 'mangle', '-A', 'FORWARD', '-o', dev, '-p', 'tcp',
                     '--tcp-flags', 'SYN,RST', 'SYN', '-m', 'comment', '--comment', tag,
                     '-j', 'TCPMSS', '--clamp-mss-to-pmtu'], check=False)


def core_binary(require_cdn=False, require_udp=False, require_pp=False, require_split_xhttp=False):
    """tuntunnel-core: local build first, else the checksummed asset of this tuntunnel release."""
    arch = {'x86_64': 'amd64', 'aarch64': 'arm64'}.get(platform.machine())
    if not arch:
        raise RuntimeError('Unsupported CPU architecture.')
    flags = [flag for required, flag in ((require_cdn, '-cdn-support'), (require_udp, '-udp-support'),
                                         (require_pp, '-proxy-protocol-support'),
                                         (require_split_xhttp, '-split-xhttp-support')) if required]
    def supported(path):
        return path.is_file() and os.access(path, os.X_OK) and all(
            run([str(path), flag], check=False, timeout=5).returncode == 0 for flag in flags)
    suffix = ('-cdn' if require_cdn else '') + ('-udp' if require_udp else '') + ('-pp' if require_pp else '') + ('-split' if require_split_xhttp else '')
    target = BIN / f'tuntunnel-core-{VERSION}{suffix}'
    for cand in (_self_path().with_name(f'tuntunnel-core-linux-{arch}'),
                 _self_path().parent / '.tools' / 'tuntunnel-core', target):
        if supported(cand):
            if cand.resolve() != target.resolve():
                BIN.mkdir(parents=True, exist_ok=True)
                with tempfile.TemporaryDirectory(dir=BIN) as tmp:
                    pending = Path(tmp) / target.name
                    shutil.copy2(cand, pending)
                    os.replace(pending, target)
            return target
    asset = f'tuntunnel-core-linux-{arch}'
    blob = sums = None
    for ver in ((f'v{VERSION}',) if flags else (f'v{VERSION}', 'v2.7.1')):
        base = f'https://github.com/mahdiweb3/tuntunnel/releases/download/{ver}'
        try:
            with urllib.request.urlopen(f'{base}/{asset}', timeout=120) as resp:
                blob = resp.read()
            with urllib.request.urlopen(f'{base}/SHA256SUMS', timeout=30) as resp:
                sums = resp.read(1024 * 1024).decode(errors='ignore')
            break
        except Exception:
            blob = sums = None
    if blob is None or sums is None:
        raise RuntimeError('Failed to download tuntunnel-core binary.')
    digest = hashlib.sha256(blob).hexdigest()
    if not any(line.split() in ([digest, asset], [digest, '*' + asset]) for line in sums.splitlines()):
        raise RuntimeError('tuntunnel-core SHA-256 checksum mismatch.')
    BIN.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=BIN) as tmp:
        pending = Path(tmp) / target.name
        pending.write_bytes(blob)
        pending.chmod(0o755)
        if not supported(pending):
            raise RuntimeError('Release core lacks required capabilities: ' + ', '.join(flags))
        os.replace(pending, target)
    return target


def download_engine(engine, pin=None):
    if engine == 'tuntunnel-core':
        return core_binary()
    if engine not in RELEASES:
        raise ValueError('Unknown engine.')
    if engine == 'backpack' and Path('/usr/local/bin/backpack').exists():
        return Path('/usr/local/bin/backpack')
    if engine == 'kariz':
        for cand in [Path('/usr/local/bin/kariz'), BIN / 'kariz']:
            if cand.exists():
                return cand
    if engine == 'backhaul':
        for cand in [Path('/usr/local/bin/backhaul'), BIN / 'backhaul']:
            if cand.exists():
                return cand
    arch = {'x86_64': 'amd64', 'aarch64': 'arm64'}.get(platform.machine())
    if not arch:
        raise RuntimeError('Unsupported CPU architecture.')
    repo, tag = RELEASES[engine]
    tag = pin or tag
    target = BIN / f'{engine}-{tag}'
    if target.is_file() and os.access(target, os.X_OK):
        return target
    local_candidates = [
        _self_path().parent / '.tools' / engine,
        Path('/usr/local/bin') / engine,
    ]
    for cand in ([] if pin else local_candidates):
        if cand.is_file() and os.access(cand, os.X_OK):
            BIN.mkdir(parents=True, exist_ok=True)
            shutil.copy2(cand, target)
            target.chmod(0o755)
            return target
    version = tag.lstrip('v')
    if engine == 'sing-box':
        asset, member = f'sing-box-{version}-linux-{arch}.tar.gz', f'sing-box-{version}-linux-{arch}/sing-box'
    elif engine == 'xray':
        xarch = '64' if arch == 'amd64' else 'arm64-v8a'
        asset, member = f'Xray-linux-{xarch}.zip', 'xray'
    elif engine == 'backpack':
        asset, member = f'backpack_linux_{arch}.tar.gz', 'backpack'
    elif engine == 'kariz':
        cpu = 'x86_64' if arch == 'amd64' else 'aarch64'
        asset, member = f'kariz-{tag}-{cpu}-linux.tar.gz', 'kariz'
    elif engine == 'backhaul':
        asset, member = f'backhaul_linux_{arch}.tar.gz', 'backhaul'
    elif engine == 'gost':
        asset, member = f'gost_{version}_linux_{arch}.tar.gz', 'gost'
    elif engine == 'rathole':
        cpu = 'x86_64-unknown-linux-gnu' if arch == 'amd64' else 'aarch64-unknown-linux-musl'
        asset, member = f'rathole-{cpu}.zip', 'rathole'
    elif engine == 'spoof':
        asset, member = f'spoof-linux-{arch}', 'spoof'

    base = f'https://github.com/{repo}/releases/download/{tag}'
    BIN.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='te-dl-') as temp:
        temp_dir = Path(temp)
        pkg = temp_dir / asset
        with urllib.request.urlopen(f'{base}/{asset}', timeout=120) as resp:
            pkg.write_bytes(resp.read())
        for sums_name in (f'{asset}.sha256', 'checksums.txt', f'{asset}.dgst', 'SHA256SUMS'):
            try:
                with urllib.request.urlopen(f'{base}/{sums_name}', timeout=30) as resp:
                    text = resp.read().decode(errors='ignore')
                digest = hashlib.sha256(pkg.read_bytes()).hexdigest().lower()
                relevant = [line for line in text.splitlines() if asset in line] if sums_name in ('checksums.txt', 'SHA256SUMS') else text.splitlines()
                found = [m.group(0).lower() for line in relevant for m in re.finditer(r'\b[a-fA-F0-9]{64}\b', line)]
                if not found or digest not in found:
                    raise RuntimeError('Downloaded binary SHA-256 checksum mismatch.')
                break
            except urllib.error.URLError:
                continue
        staged = temp_dir / 'engine'
        if asset.endswith('.tar.gz'):
            with tarfile.open(pkg, 'r:gz') as tar:
                candidates = [m for m in tar.getmembers() if m.isfile() and (m.name == member or Path(m.name).name == Path(member).name)]
                if len(candidates) != 1:
                    raise RuntimeError('Release archive has no unique engine binary.')
                with tar.extractfile(candidates[0]) as source, staged.open('wb') as dest:
                    shutil.copyfileobj(source, dest)
        elif asset.endswith('.zip'):
            with zipfile.ZipFile(pkg) as zf:
                with zf.open(member) as source, staged.open('wb') as dest:
                    shutil.copyfileobj(source, dest)
        else:
            shutil.copy2(pkg, staged)
        if not staged.stat().st_size:
            raise RuntimeError('Release contains an empty engine binary.')
        staged.chmod(0o755)
        pending = target.with_suffix('.pending')
        try:
            shutil.copy2(staged, pending)
            os.replace(pending, target)
        finally:
            pending.unlink(missing_ok=True)
    return target


NATIVE_CHECK = ('sing-box', 'xray', 'kariz', 'tuntunnel-core')


def check_config(engine, binary, config):
    # ponytail: only sing-box/xray/kariz ship a config checker; the rest are proven by the startup/transfer tests
    if engine in NATIVE_CHECK:
        run(engine_argv(engine, binary, config, check=True))


def engine_argv(engine, binary, config, check=False):
    if engine == 'tuntunnel-core':
        return [binary, '-check' if check else '-config', config]
    if engine not in RELEASES:
        raise ValueError('Unknown engine.')
    if check and engine not in NATIVE_CHECK:
        raise RuntimeError(f'{engine} has no native config-check command; use an isolated startup/transfer test.')
    if engine == 'sing-box':
        return [binary, 'check' if check else 'run', '-c', config]
    if engine == 'spoof':
        return [binary, 'run', '-c', config]
    if engine == 'xray':
        return [binary, 'run', '-test', '-config', config] if check else [binary, 'run', '-config', config]
    if engine == 'backpack':
        cfg_p = Path(config)
        if cfg_p.exists():
            txt = cfg_p.read_text().lstrip()
            if txt.startswith('{'):
                c = json.loads(txt)
                sec = c.pop('role', 'server')
                lines = [f'[{sec}]'] + [f'{k} = {json.dumps(v)}' for k, v in c.items()]
                toml_p = cfg_p.with_suffix('.toml')
                toml_p.write_text('\n'.join(lines) + '\n')
                os.chmod(toml_p, 0o600)
                config = toml_p
        return [binary, '-v'] if check else [binary, '-c', config]
    if engine == 'kariz':
        cfg_p = Path(config)
        if cfg_p.exists():
            txt = cfg_p.read_text().lstrip()
            if txt.startswith('{'):
                c = json.loads(txt)
                lines = [f'role = {json.dumps(c["role"])}', f'mode = {json.dumps(c["mode"])}', f'profile = {json.dumps(c["profile"])}', '']
                lines.append('[tunnel]')
                # TOML: scalars before sub-tables, else they land inside [tunnel.x]
                items = sorted(c['tunnel'].items(), key=lambda kv: isinstance(kv[1], dict))
                for k, v in items:
                    if isinstance(v, dict):
                        lines.append(f'[tunnel.{k}]')
                        for k2, v2 in v.items():
                            lines.append(f'{k2} = {json.dumps(v2)}')
                    else:
                        lines.append(f'{k} = {json.dumps(v)}')
                if 'forwards' in c:
                    for fwd in c['forwards']:
                        lines.append('[[forward]]')
                        for k, v in fwd.items():
                            lines.append(f'{k} = {json.dumps(v)}')
                lines.append('[log]')
                lines.append(f'level = {json.dumps(c["log"]["level"])}')
                toml_p = cfg_p.with_suffix('.toml')
                toml_p.write_text('\n'.join(lines) + '\n')
                os.chmod(toml_p, 0o600)
                config = toml_p
        return [binary, 'check', '-c', config] if check else [binary, 'run', '-c', config]
    if engine == 'backhaul':
        cfg_p = Path(config)
        if cfg_p.exists():
            txt = cfg_p.read_text().lstrip()
            if txt.startswith('{'):
                c = json.loads(txt)
                sec = 'server' if 'server' in c else 'client'
                data = c[sec]
                lines = [f'[{sec}]']
                for k, v in data.items():
                    lines.append(f'{k} = {json.dumps(v)}')
                toml_p = cfg_p.with_suffix('.toml')
                toml_p.write_text('\n'.join(lines) + '\n')
                os.chmod(toml_p, 0o600)
                config = toml_p
        return [binary, '-v'] if check else [binary, '-c', config]
    if engine == 'rathole':
        cfg_p = Path(config)
        if cfg_p.read_text().lstrip().startswith('{'):
            c = json.loads(cfg_p.read_text())
            lines = []
            def table(values, path):
                lines.append('[' + '.'.join(path) + ']')
                lines.extend(f'{k} = {json.dumps(v)}' for k, v in values.items() if not isinstance(v, dict))
                for k, v in values.items():
                    if isinstance(v, dict):
                        table(v, path + [k])
            for k, v in c.items():
                table(v, [k])
            cfg_p = cfg_p.with_suffix('.toml')
            write(cfg_p, '\n'.join(lines) + '\n')
            config = cfg_p
        return [binary, config]

    return [binary, '-C', config]


def stage_bundle(d, role, directory):
    commands = []
    primary = None
    for item in config_bundle(d, role, directory):
        if item['engine'] == 'tuntunnel-core':
            binary = core_binary(require_cdn=bool(d.get('cdn')),
                                 require_udp=any(m.get('network') in ('udp', 'both') for m in item['config'].get('maps', [])),
                                 require_pp=item['config'].get('proxy_protocol', 'off') in ('v1', 'v2'),
                                 require_split_xhttp=item['config'].get('mode') in ('split-xhttp-iran', 'split-xhttp-exit'))
        else:
            binary = download_engine(item['engine'], pin=item.get('pin'))
        primary = primary or binary
        cfg = directory / item['name']
        write(cfg, json.dumps(item['config'], indent=2) if isinstance(item['config'], dict) else item['config'])
        argv = engine_argv(item['engine'], binary, cfg)
        check_config(item['engine'], binary, Path(argv[-1]))
        commands.append([str(x) for x in argv])
    if not commands:
        return None
    write(directory / 'bundle.json', json.dumps(commands))
    runner = globals().get('BUNDLE_RUNNER_SOURCE')
    if runner is None:
        for cand in (_self_path().with_name('bundle_runner.py'), SELF.with_name('bundle_runner.py')):
            if cand.exists():
                runner = cand.read_text()
                break
    if runner is None:
        raise FileNotFoundError('bundle_runner.py not bundled or found beside tuntunnel')
    write(directory / 'bundle_runner.py', runner)
    return primary


def root_required():
    if os.geteuid() != 0:
        raise RuntimeError('Root privileges are required for installation and service management.')


def prerequisites():
    missing = [tool for tool in ('ip', 'openssl', 'systemctl') if not shutil.which(tool)]
    if not missing:
        return
    if 'systemctl' in missing:
        raise RuntimeError('systemd is required for tunnel management.')
    root_required()
    packages = [('iproute2' if tool == 'ip' else tool) for tool in missing]
    if shutil.which('apt-get'):
        run(['apt-get', 'update'], timeout=180)
        run(['apt-get', 'install', '-y', *packages], timeout=300)
    elif shutil.which('dnf'):
        run(['dnf', 'install', '-y', *['iproute' if p == 'iproute2' else p for p in packages]], timeout=300)
    else:
        raise RuntimeError('Missing required tools: ' + ', '.join(missing))


def install_manager():
    source = os.environ.get('TE_SOURCE', '')
    if source and Path(source).is_file():
        SELF.parent.mkdir(parents=True, exist_ok=True)
        if Path(source).resolve() != SELF.resolve():
            shutil.copy2(source, SELF)
            SELF.chmod(0o755)
        for alias in (Path('/usr/local/bin/tunnel-extra'), Path('/usr/local/bin/tuntunnel')):
            if alias.is_symlink() or alias.exists():
                alias.unlink()
            alias.symlink_to(SELF)


def unit_name(name, link=False, adapter=False):
    if link:
        return f'tunnel-extra-link-{name}.service'
    if adapter:
        return f'tunnel-extra-adapter-{name}.service'
    return f'tunnel-extra-{name}.service'


def install(d, role, staged, binary):
    root_required()
    prerequisites()
    folder = ROOT / 'tunnels' / d['name']
    names = [unit_name(d['name'], adapter=True), unit_name(d['name']), unit_name(d['name'], link=True)]
    previous_units = {name: (UNITS / name).read_bytes() if (UNITS / name).exists() else None for name in names}
    active = {name: run(['systemctl', 'is-active', '--quiet', name], check=False).returncode == 0 for name in names}
    enabled = {name: run(['systemctl', 'is-enabled', '--quiet', name], check=False).returncode == 0 for name in names}
    with tempfile.TemporaryDirectory(prefix='te-rollback-') as tmp:
        saved = Path(tmp) / 'tunnel'
        if folder.exists():
            shutil.copytree(folder, saved)
        try:
            for name in names:
                if previous_units[name] is not None:
                    run(['systemctl', 'stop', name], check=False)
            _install(d, role, staged, binary)
            for name in names:
                if name not in {unit_name(d['name']),
                                unit_name(d['name'], adapter=True) if (folder / 'adapter.json').exists() and not (folder / 'bundle.json').exists() else '',
                                unit_name(d['name'], link=True) if d['carrier'] != 'none' else ''}:
                    run(['systemctl', 'disable', name], check=False)
                    (UNITS / name).unlink(missing_ok=True)
            run(['systemctl', 'daemon-reload'])
        except BaseException:
            for name in names:
                run(['systemctl', 'stop', name], check=False)
                run(['systemctl', 'disable', name], check=False)
            if d['carrier'] != 'none':
                link_action(d, role, up=False)
            if folder.exists():
                shutil.rmtree(folder)
            if saved.exists():
                shutil.copytree(saved, folder)
            for name, content in previous_units.items():
                path = UNITS / name
                if content is None:
                    path.unlink(missing_ok=True)
                else:
                    path.write_bytes(content)
            run(['systemctl', 'daemon-reload'], check=False)
            for name in names:
                if enabled[name]:
                    run(['systemctl', 'enable', name], check=False)
            for name in reversed(names):
                if active[name]:
                    run(['systemctl', 'start', name], check=False)
            raise


def _install(d, role, staged, binary):
    root_required()
    install_manager()
    folder = ROOT / 'tunnels' / d['name']
    if folder.exists():
        shutil.rmtree(folder)
    folder.parent.mkdir(parents=True, exist_ok=True)
    shutil.move(str(staged), str(folder))
    folder.chmod(0o700)
    for f in folder.glob('*.json'):
        txt = f.read_text()
        if str(staged) in txt:
            write(f, txt.replace(str(staged), str(folder)))
    for f in folder.glob('*.toml'):
        txt = f.read_text()
        if str(staged) in txt:
            write(f, txt.replace(str(staged), str(folder)))
    engine = PROFILES[d['profile']]['engine']
    units = []
    if engine == 'native':
        service = UNITS / unit_name(d['name'])
        write(service, f'''[Unit]
Description=Tunnel Extra {d['name']} ({d['profile']} {role})
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart={SELF} link-up {shlex.quote(d['name'])} --role {role}
ExecStop={SELF} link-down {shlex.quote(d['name'])} --role {role}

[Install]
WantedBy=multi-user.target
''', 0o644)
        units.append(service.name)
        run(['systemctl', 'daemon-reload'])
        for item in units:
            run(['systemctl', 'enable', '--now', item])
        for item in units:
            run(['systemctl', 'is-active', '--quiet', item])
        return
    if d['carrier'] != 'none':
        link_action(d, role, up=True)
        link_unit = UNITS / unit_name(d['name'], link=True)
        write(link_unit, f'''[Unit]
Description=Tunnel Extra Link {d['name']}
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart={SELF} link-up {shlex.quote(d['name'])} --role {role}
ExecStop={SELF} link-down {shlex.quote(d['name'])} --role {role}

[Install]
WantedBy=multi-user.target
''', 0o644)
        units.append(link_unit.name)
    after = 'network-online.target' + (f' {units[0]}' if units else '')
    requires = f'Requires={units[0]}\n' if units else ''
    bundled = (folder / 'bundle.json').exists()
    if bundled:
        py_bin = shutil.which('python3', path='/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin') or sys.executable
        command = ' '.join(shlex.quote(str(x)) for x in
                           (py_bin, folder / 'bundle_runner.py', folder / 'bundle.json'))
    else:
        command = ' '.join(shlex.quote(str(x)) for x in engine_argv(engine, binary, folder / f'{role}.json'))
    hardening = 'ProtectSystem=strict\nProtectHome=yes\nAmbientCapabilities=CAP_NET_BIND_SERVICE\nCapabilityBoundingSet=CAP_NET_BIND_SERVICE\n' if engine == 'split-xhttp' else ''
    service = UNITS / unit_name(d['name'])
    write(service, f'''[Unit]
Description=Tunnel Extra {d['name']} ({d['profile']} {role})
After={after}
Wants=network-online.target
{requires}[Service]
Type=simple
UMask=0077
WorkingDirectory={folder}
ExecStart={command}
Restart=always
RestartSec=2
LimitNOFILE=1048576
NoNewPrivileges=true
PrivateTmp=true
{hardening}
[Install]
WantedBy=multi-user.target
''', 0o644)
    units.append(service.name)
    if (folder / 'adapter.json').exists() and not bundled:
        abinary = download_engine('xray')
        acommand = ' '.join(shlex.quote(str(x)) for x in engine_argv('xray', abinary, folder / 'adapter.json'))
        aservice = UNITS / unit_name(d['name'], adapter=True)
        write(aservice, f'''[Unit]
Description=Tunnel Extra Reverse Adapter {d['name']}
After={service.name}
Requires={service.name}

[Service]
Type=simple
UMask=0077
WorkingDirectory={folder}
ExecStart={acommand}
Restart=always
RestartSec=2
LimitNOFILE=1048576
NoNewPrivileges=true
PrivateTmp=true

[Install]
WantedBy=multi-user.target
''', 0o644)
        units.append(aservice.name)
    run(['systemctl', 'daemon-reload'])
    for item in units:
        run(['systemctl', 'enable', '--now', item])
    for item in units:
        run(['systemctl', 'is-active', '--quiet', item])


def load(name):
    name_ok(name)
    path = ROOT / 'tunnels' / name / 'pair.json'
    if not path.exists():
        raise ValueError('Tunnel not found.')
    return json.loads(path.read_text())


def show(d, role):
    iran, abroad = addresses(d)
    direction = d.get('direction', 'direct')
    here_side = side_for(d, role)
    peer_side = 'abroad' if here_side == 'iran' else 'iran'
    peer_label = 'Kharej (Abroad Server)' if peer_side == 'abroad' else 'Iran Server'
    link = setup_link(d)
    print(f"\nTunnel: {d['name']} | Profile: {d['profile']} ({PROFILES[d['profile']]['engine']}) | Direction: {direction} | Role: {role}")
    pp_txt = f" | Proxy Protocol: {d['proxy_protocol']}" if d.get('proxy_protocol', 'off') != 'off' else ''
    print(f"Carrier: {d['carrier']} | Endpoints: {iran} <-> {abroad}:{d['port']}{pp_txt}")
    if PROFILES[d['profile']]['engine'] == 'spoof':
        print(f"Spoof: send={d.get('spoof_send', 'tcp')} recv={d.get('spoof_recv', 'udp')} src_port={d.get('spoof_port', 443)} | IPs: {len(d.get('spoof_ips', []))}")
    if PROFILES[d['profile']]['engine'] == 'split-xhttp':
        print(f"Split-XHTTP: path={d.get('xhttp_path')} | uplink={d.get('split_uplink', 'reality')} | download={d.get('download_address')}:{d.get('download_port')} (SNI: {d.get('download_tls_name') or d.get('download_address')})")
        print(f"Client link: tuntunnel share {d['name']} <CLIENT_UUID>")
    for m in d['maps']:
        print(f"Forward: {d['entry_bind']}:{m['entry']} -> {d['target']}:{m['target']} ({m['network']})")
    print(f'Service: {unit_name(d["name"])} (active)')
    if here_side == 'iran':
        print('\nForeign setup link (contains credentials; share privately):\n' + link)
    else:
        print('\nForeign configuration ready. No setup link here; paste the Iran link on this server.')


def confirm_install(yes):
    if yes:
        return
    answer = input('Install and start systemd service now? [y/N]: ').strip().lower()
    if answer not in ('y', 'yes'):
        raise RuntimeError('Cancelled by user.')


def share_split_xhttp(name, client_uuid):
    try:
        uid = str(uuid.UUID(str(client_uuid).strip()))
    except (ValueError, TypeError, AttributeError) as exc:
        raise ValueError('Client UUID must be a valid UUID (e.g. 550e8400-e29b-41d4-a716-446655440000).') from exc
    d = load(name)
    if PROFILES.get(d.get('profile'), {}).get('engine') != 'split-xhttp':
        raise ValueError(f"Tunnel '{name}' is not a split-xhttp tunnel.")
    entry_port = d['maps'][0]['entry']
    dl_addr = d.get('download_address') or d['abroad_ip']
    dl_port = int(d.get('download_port', entry_port))
    dl_sni = d.get('download_tls_name') or dl_addr
    xp = d['xhttp_path']
    extra = json.dumps({
        'downloadSettings': {
            'address': dl_addr,
            'port': dl_port,
            'network': 'xhttp',
            'security': 'tls',
            'tlsSettings': {'serverName': dl_sni},
            'xhttpSettings': {'path': xp, 'mode': 'stream-one'},
        }
    }, separators=(',', ':'))
    host = f"[{d['iran_ip']}]" if ':' in d['iran_ip'] else d['iran_ip']
    link = (f"vless://{uid}@{host}:{entry_port}?encryption=none&security=tls&type=xhttp"
            f"&mode=stream-one&path={quote(xp, safe='')}&extra={quote(extra, safe='')}#{quote(name + '-split-xhttp')}")
    print(link)
    return link


def create(args):
    if args.iran_ip == args.abroad_ip and not ipaddress.ip_address(args.iran_ip).is_loopback:
        raise ValueError('Iran IP and Foreign IP must not be identical.')
    if getattr(args, 'mode', None) and not getattr(args, 'profile', None):
        args.profile = args.mode
    if not getattr(args, 'profile', None):
        raise ValueError('--profile (or --mode) is required.')
    eng = CREATE_PROFILES[args.profile]['engine']
    direction = getattr(args, 'direction', None)
    eff_dir = direction or profile_direction(args.profile)
    net = 'tcp' if (eng in ('backhaul', 'split-xhttp') or (eng in CORE_WRAPPED and eff_dir == 'direct')) else args.network
    maps = parse_maps(args.maps, net)
    carrier = 'wg' if eng == 'spoof' else ('ipip' if eng == 'native' and args.carrier == 'none' else args.carrier)
    spoof_raw = getattr(args, 'spoof_ip_file', None) or getattr(args, 'spoof_ips', None)
    data = new_pair(args.name, args.profile, args.iran_ip, args.abroad_ip, args.tunnel_port, maps,
                    carrier=carrier, subnet=args.subnet, direction=direction,
                    proxy_protocol=getattr(args, 'proxy_protocol', 'off') or 'off',
                    spoof_ips=parse_spoof_ips(spoof_raw) if (eng == 'spoof' and spoof_raw) else None,
                    spoof_send=getattr(args, 'spoof_send', None) or 'tcp',
                    spoof_recv=getattr(args, 'spoof_recv', None) or 'udp',
                    spoof_port=getattr(args, 'spoof_port', None) or 443,
                    xhttp_path=getattr(args, 'xhttp_path', None),
                    download_address=getattr(args, 'download_address', None),
                    download_tls_name=getattr(args, 'download_tls_name', None),
                    download_port=getattr(args, 'download_port', None),
                    split_uplink=getattr(args, 'split_uplink', None))
    for field in ('entry_bind', 'target', 'server_name', 'camouflage', 'cdn', 'pool', 'mtu', 'link_id', 'vxlan_port',
                  'adapter_port', 'iran_private', 'abroad_private', 'proxy_protocol'):
        value = getattr(args, field, None)
        if value is not None:
            data[field] = value
    validate(data)
    if args.side != 'iran':
        raise ValueError('Create runs on the Iran server only. On the Foreign server run: tuntunnel join --code <Iran link>')
    role = args.role if args.role != 'auto' else ('server' if side_for(data, 'server') == args.side else 'client')
    if args.dry_run:
        print(setup_link(data))
        return
    confirm_install(args.yes)
    with tempfile.TemporaryDirectory(prefix='te-stage-') as temp:
        staged = Path(temp) / data['name']
        staged.mkdir(mode=0o700)
        make_certificate(staged)
        data['certificate'] = (staged / 'cert.pem').read_text()
        data['key'] = (staged / 'key.pem').read_text()
        write(staged / 'pair.json', json.dumps(dict(data, role=role), indent=2))
        install(data, role, staged, stage_bundle(data, role, staged))
    show(data, role)


def join(args):
    data = decode_code(args.code)
    if args.name:
        data['name'] = name_ok(args.name)
    role = args.role if args.role != 'auto' else ('server' if side_for(data, 'server') == args.side else 'client')
    if args.dry_run:
        print(json.dumps(dict(data, role=role), indent=2))
        return
    confirm_install(args.yes)
    with tempfile.TemporaryDirectory(prefix='te-stage-') as temp:
        staged = Path(temp) / data['name']
        staged.mkdir(mode=0o700)
        if role == 'server':
            if data.get('key'):
                write(staged / 'key.pem', data['key'])
                write(staged / 'cert.pem', data['certificate'])
            else:
                make_certificate(staged)
                data['certificate'] = (staged / 'cert.pem').read_text()
                data['key'] = (staged / 'key.pem').read_text()
        else:
            write(staged / 'cert.pem', data['certificate'])
            if data.get('key'):
                write(staged / 'key.pem', data['key'])
        write(staged / 'pair.json', json.dumps(dict(data, role=role), indent=2))
        install(data, role, staged, stage_bundle(data, role, staged))
    show(data, role)


def show_system_header():
    host = socket.gethostname()
    arch = {'x86_64': 'amd64', 'aarch64': 'arm64'}.get(platform.machine(), platform.machine())
    distro = 'linux'
    try:
        for line in Path('/etc/os-release').read_text().splitlines():
            if line.startswith('PRETTY_NAME='):
                distro = line.split('=', 1)[1].strip('"')
                break
    except Exception:
        pass
    pub_v4 = '-'
    priv_ips = []
    try:
        out = subprocess.run(['ip', '-4', '-o', 'addr', 'show'], capture_output=True, text=True, check=False).stdout or ''
        for m_ip in re.finditer(r'\d+:\s+(\S+)\s+inet\s+(\d+\.\d+\.\d+\.\d+)/\d+', out):
            ifname, ip_s = m_ip.group(1), m_ip.group(2)
            if ifname == 'lo' or ip_s.startswith('127.'):
                continue
            ip_obj = ipaddress.ip_address(ip_s)
            if ip_obj.is_private:
                priv_ips.append(f'{ip_s} ({ifname})')
            elif pub_v4 == '-':
                pub_v4 = ip_s
    except Exception:
        pass
    cores = []
    for c in ('backpack', 'sing-box', 'xray'):
        found = bool(shutil.which(c) or Path(f'/usr/local/bin/{c}').exists() or (BIN.exists() and any(BIN.glob(f'{c}*'))))
        cores.append(f'{C_GREEN}{c}:✓{C_RST}' if found else f'{C_YELLOW}{c}:✗{C_RST}')
    items = all_tunnels()
    active_cnt = sum(1 for d in items if subprocess.run(['systemctl', 'is-active', unit_name(d['name'])], capture_output=True, text=True, check=False).stdout.strip() == 'active')
    priv_str = ', '.join(priv_ips[:2]) if priv_ips else '-'
    print(f'\n{BANNER}')
    print(B_LINE)
    print(f'  {B_SOFT}Host     :{C_RST} {C_WHITE}{host}{C_RST}  {C_DIM}({distro} • linux/{arch}){C_RST}')
    print(f'  {B_SOFT}Network  :{C_RST} {B_BRIGHT}IPv4:{C_RST} {pub_v4} {B_MAIN}|{C_RST} {B_BRIGHT}Private:{C_RST} {priv_str}')
    print(f'  {B_SOFT}Status   :{C_RST} {B_BRIGHT}Cores:{C_RST} {" ".join(cores)} {B_MAIN}|{C_RST} {B_BRIGHT}Active Tunnels:{C_RST} {C_GREEN if active_cnt else C_WHITE}{active_cnt}/{len(items)}{C_RST}')
    print(B_LINE)


def prompt(label, default=None, validator=None, allow_back=True):
    suffix = f' {B_SOFT}[{default}]{C_RST}' if default not in (None, '') else ''
    while True:
        try:
            raw = input(f'  {B_BRIGHT}• {label}{C_RST}{suffix}{B_BRIGHT}:{C_RST} ').strip()
        except EOFError:
            if default not in (None, ''):
                raw = str(default)
            else:
                raise Back()
        if allow_back and raw.lower() in ('b', 'back', '0'):
            raise Back()
        if not raw and default not in (None, ''):
            raw = str(default)
        if not raw:
            print(f'  {C_RED}Invalid value: input cannot be empty. Type 0 or b to go back.{C_RST}')
            continue
        if validator:
            try:
                return validator(raw)
            except Exception as exc:
                print(f'  {C_RED}Invalid value: {exc}{C_RST}')
                continue
        return raw


def choose(title, options, default=None, allow_back=True, exit_label='Back', allow_link=False):
    print(f'\n{B_LINE}')
    print(f'  {B_BRIGHT}◆ {title}{C_RST}')
    print(B_LINE)
    for idx, (_, text) in enumerate(options, 1):
        print(f'  {B_BRIGHT}[{idx}]{C_RST} {B_CYAN}•{C_RST} {C_WHITE}{text}{C_RST}')
    if allow_back:
        print(f'\n  {C_RED}[0]{C_RST} {B_CYAN}•{C_RST} \033[38;5;252m{exit_label}{C_RST}')
    print(B_LINE)
    valid_keys = {str(i): k for i, (k, _) in enumerate(options, 1)}
    for k, _ in options:
        valid_keys[str(k).lower()] = k
    suffix = f' {B_SOFT}[{default}]{C_RST}' if default not in (None, '') else ''
    while True:
        try:
            raw = input(f'  {B_BRIGHT}Select an option{C_RST}{suffix}{B_BRIGHT}:{C_RST} ').strip()
        except EOFError:
            raise Back()
        if not raw and default not in (None, ''):
            raw = str(default)
        clean = raw.strip("'\"")
        if allow_link and clean.startswith(('tuntunnel://', 'TE1:')):
            return ('__link__', clean)
        low = raw.lower()
        if allow_back and low in ('0', 'b', 'back', 'exit', 'q', 'quit'):
            raise Back()
        if low in valid_keys:
            return valid_keys[low]
        print(f'  {C_RED}Invalid value. Please select a valid option number or 0 to go back.{C_RST}')


def valid_ip(val):
    return str(ipaddress.ip_address(val.strip()))


def valid_ipv4(val):
    ip = ipaddress.ip_address(val.strip())
    if ip.version != 4 or ip.is_unspecified or ip.is_multicast:
        raise ValueError('A valid unicast IPv4 address is required.')
    return str(ip)


def valid_subnet(val):
    net = ipaddress.ip_network(val.strip(), strict=False)
    if net.version != 4 or net.prefixlen > 30 or not net.is_private:
        raise ValueError('Private IPv4 /30 (or larger) subnet is required.')
    return str(net)


def valid_pool(val):
    n = int(val)
    if not 1 <= n <= 256:
        raise ValueError('Pool size must be between 1 and 256.')
    return n


def valid_link_id(val):
    n = int(val)
    if not 1 <= n <= 16777215:
        raise ValueError('Link ID / VNI must be between 1 and 16777215.')
    return n


BENCH_ZLIB_B64 = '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'


def find_best_tunnel_wizard():
    src = zlib.decompress(base64.b64decode(BENCH_ZLIB_B64)).decode()
    ns = {'__name__': '__bench__', '__file__': str(SELF)}
    exec(compile(src, 'tunnel_bench.py', 'exec'), ns)
    old_argv, old_subprocess = sys.argv[:], os.environ.get('TE_SUBPROCESS')
    os.environ['TE_SUBPROCESS'] = '1'
    try: sys.argv = ['tunnel-bench']; ns['main']()
    except (SystemExit, KeyboardInterrupt): pass
    finally:
        sys.argv = old_argv
        if old_subprocess is None:
            os.environ.pop('TE_SUBPROCESS', None)
        else:
            os.environ['TE_SUBPROCESS'] = old_subprocess


def parse_spoof_tester_output(text):
    rows = []
    for line in (text or '').splitlines():
        m = re.match(r'^\s*(\d+\.\d+\.\d+\.\d+)\s+(\d+)/(\d+)\s+([0-9.]+)%\s*$', line)
        if m:
            rows.append(dict(ip=m.group(1), recv=int(m.group(2)), sent=int(m.group(3)), loss=float(m.group(4))))
    rows.sort(key=lambda r: (r['loss'], -r['recv'], r['ip']))
    return rows


def recommend_spoof_route(results_by_proto):
    best_proto = None
    best_score = (-1, -1, -1.0)
    for proto in ('tcp', 'icmp'):
        rows = results_by_proto.get(proto) or []
        if not rows:
            continue
        zero_loss = sum(1 for r in rows if r['loss'] == 0.0)
        avg_loss = sum(r['loss'] for r in rows) / len(rows)
        # Prefer more 0%-loss IPs, then total passing IPs, then lower avg loss, then tcp over icmp.
        score = (zero_loss, len(rows), -avg_loss, 1 if proto == 'tcp' else 0)
        if score > best_score:
            best_score = score
            best_proto = proto
    if not best_proto:
        return dict(feasible=False, best_send=None, best_recv=None, best_ips=[],
                    summary='NOT FEASIBLE: 0 spoofed IPs passed on TCP or ICMP (ISP/host likely enforces BCP38/uRPF egress filtering).')
    rows = results_by_proto[best_proto]
    zero_ips = [r['ip'] for r in rows if r['loss'] == 0.0]
    best_ips = zero_ips or [r['ip'] for r in rows]
    return dict(
        feasible=True,
        best_send=best_proto,
        best_recv='udp',
        best_ips=best_ips,
        summary=f"FEASIBLE: best route send={best_proto}, recv=udp | {len(rows)} IPs passed ({len(zero_ips)} with 0% loss).",
    )


def _spoof_last_test_path():
    return ROOT / 'spoof-last-test.json'


def _recv_line(conn, timeout=30):
    conn.settimeout(timeout)
    buf = b''
    while not buf.endswith(b'\n') and len(buf) < 1048576:
        chunk = conn.recv(4096)
        if not chunk:
            break
        buf += chunk
    return json.loads(buf.decode('utf-8')) if buf else {}


def run_spoof_test(role, peer_ip=None, dst_port=8090, control_port=18090, token=None, ips=None, packet_count=10, max_loss=20.0, timeout=10):
    root_required()
    spoof_bin = str(download_engine('spoof'))
    if role == 'receiver':
        tok = token or secrets.token_urlsafe(12)
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(('0.0.0.0', int(control_port)))
        srv.listen(1)
        srv.settimeout(180)
        print(f'\n{B_LINE}\n  {B_BRIGHT}Spoof Feasibility Test — Foreign Server (Receiver){C_RST}\n{B_LINE}')
        print(f'  Listening for Iran sender on TCP :{control_port} (waiting up to 180s)...')
        print(f'  Run on Iran server:\n    tuntunnel spoof-test --role sender --peer-ip <THIS_SERVER_IP> --port {dst_port} --control-port {control_port} --token {tok}\n')
        try:
            conn, addr = srv.accept()
        finally:
            srv.close()
        with conn:
            req = _recv_line(conn, 30)
            if req.get('token') != tok:
                conn.sendall((json.dumps({'error': 'invalid token'}) + '\n').encode())
                raise RuntimeError('Spoof test token mismatch.')
            cand_ips = parse_spoof_ips(req.get('ips') or list(DEFAULT_SPOOF_IPS))
            p_port = int(req.get('dst_port', dst_port))
            p_cnt = int(req.get('packet_count', packet_count))
            p_loss = float(req.get('max_loss', max_loss))
            p_to = int(req.get('timeout', timeout))
            results = {}
            with tempfile.TemporaryDirectory(prefix='te-spooftest-') as tmp:
                src_file = Path(tmp) / 'sources.txt'
                src_file.write_text('\n'.join(cand_ips) + '\n')
                for proto in ('tcp', 'icmp'):
                    print(f'  Testing {proto.upper()} ({len(cand_ips)} IPs, {p_cnt} pkt/IP)...')
                    cmd = [spoof_bin, 'tester', '--mode', 'receiver', '--protocol', proto,
                           '--src-list', str(src_file), '--packet-count', str(p_cnt),
                           '--max-loss', str(p_loss), '--timeout', str(p_to)]
                    if proto == 'tcp':
                        cmd += ['--dst-port', str(p_port)]
                    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
                    time.sleep(0.5)
                    conn.sendall((json.dumps({'ready': proto}) + '\n').encode())
                    out, _ = proc.communicate(timeout=p_to + 20)
                    results[proto] = parse_spoof_tester_output(out)
            rec = recommend_spoof_route(results)
            conn.sendall((json.dumps({'results': results, 'recommendation': rec}) + '\n').encode())
            _print_spoof_test_report(results, rec)
            return rec
    else:
        if not peer_ip:
            raise ValueError('Sender mode requires --peer-ip (Foreign server IPv4).')
        valid_ipv4(peer_ip)
        cand_ips = parse_spoof_ips(ips or list(DEFAULT_SPOOF_IPS))
        print(f'\n{B_LINE}\n  {B_BRIGHT}Spoof Feasibility Test — Iran Server (Sender){C_RST}\n{B_LINE}')
        print(f'  Connecting to Foreign receiver {peer_ip}:{control_port} with {len(cand_ips)} candidate IPs...')
        with socket.create_connection((peer_ip, int(control_port)), timeout=20) as conn:
            conn.sendall((json.dumps(dict(token=token or '', ips=cand_ips, dst_port=int(dst_port),
                                          packet_count=int(packet_count), max_loss=float(max_loss),
                                          timeout=int(timeout))) + '\n').encode())
            with tempfile.TemporaryDirectory(prefix='te-spooftest-') as tmp:
                src_file = Path(tmp) / 'sources.txt'
                src_file.write_text('\n'.join(cand_ips) + '\n')
                for proto in ('tcp', 'icmp'):
                    msg = _recv_line(conn, int(timeout) + 30)
                    if msg.get('error'):
                        raise RuntimeError(msg['error'])
                    print(f'  Sending spoofed {proto.upper()} probes ({len(cand_ips)} IPs)...')
                    cmd = [spoof_bin, 'tester', '--mode', 'sender', '--protocol', proto,
                           '--dst-ip', peer_ip, '--src-list', str(src_file),
                           '--packet-count', str(packet_count), '--max-loss', str(max_loss)]
                    if proto == 'tcp':
                        cmd += ['--dst-port', str(dst_port)]
                    subprocess.run(cmd, capture_output=True, text=True, timeout=int(timeout) + 30)
            final = _recv_line(conn, int(timeout) + 30)
        results = final.get('results', {})
        rec = final.get('recommendation') or recommend_spoof_route(results)
        try:
            write(_spoof_last_test_path(), json.dumps(rec, indent=2))
        except OSError:
            pass
        _print_spoof_test_report(results, rec)
        return rec


def _print_spoof_test_report(results, rec):
    print(f'\n{B_LINE}\n  {B_BRIGHT}Spoof Feasibility & Best Route Report{C_RST}\n{B_LINE}')
    for proto in ('tcp', 'icmp'):
        rows = results.get(proto) or []
        zero = sum(1 for r in rows if r['loss'] == 0.0)
        print(f'  {proto.upper():4s}: {len(rows)} IPs passed ({zero} with 0% loss)')
        for r in rows[:10]:
            print(f"        {r['ip']:16s} {r['recv']}/{r['sent']}  loss={r['loss']:.1f}%")
        if len(rows) > 10:
            print(f'        ... +{len(rows) - 10} more')
    color = C_GREEN if rec['feasible'] else C_RED
    print(f"\n  {color}{rec['summary']}{C_RST}")
    if rec['feasible']:
        print(f"  Recommended route: send={rec['best_send']}, recv={rec['best_recv']}")
        print(f"  Recommended IPs ({len(rec['best_ips'])}): {', '.join(rec['best_ips'][:10])}" + (' ...' if len(rec['best_ips']) > 10 else ''))
    print(B_LINE)


def spoof_test_wizard():
    role = choose('Spoof Feasibility & Best Route/IP Test — Server Role', [
        ('sender', 'Iran Server (Sender — tests candidate spoof IPs toward Foreign)'),
        ('receiver', 'Foreign Server (Receiver — measures which spoofed IPs arrive)'),
    ], default='1')
    dst_port = prompt('Spoof test TCP port', '8090', validator=port)
    control_port = prompt('Pairing control TCP port', '18090', validator=port)
    if role == 'receiver':
        run_spoof_test('receiver', dst_port=dst_port, control_port=control_port)
        return
    peer_ip = prompt('Foreign Server public IPv4', validator=valid_ipv4)
    token = prompt('Pairing token (shown on Foreign server)')
    src_choice = choose('Candidate Spoof IP List', [
        ('default', f'Built-in curated Iranian pool ({len(DEFAULT_SPOOF_IPS)} IPs)'),
        ('custom', 'Enter custom IPv4 list (comma/space separated) or file path'),
    ], default='1')
    ips = list(DEFAULT_SPOOF_IPS)
    if src_choice == 'custom':
        ips = prompt('IPs or file path', validator=parse_spoof_ips)
    run_spoof_test('sender', peer_ip=peer_ip, dst_port=dst_port, control_port=control_port, token=token, ips=ips)


def _save_spoof_ips(name, ips):
    d = load(name)
    if PROFILES.get(d.get('profile'), {}).get('engine') != 'spoof':
        raise ValueError(f"Tunnel '{name}' is not a spoof-wg tunnel.")
    d['spoof_ips'] = parse_spoof_ips(ips)
    folder = ROOT / 'tunnels' / name
    write(folder / 'spoof-ips.txt', '\n'.join(d['spoof_ips']) + '\n')
    write(folder / 'pair.json', json.dumps(d, indent=2))
    if os.geteuid() == 0 and shutil.which('systemctl'):
        run(['systemctl', 'restart', unit_name(name)], check=False)
    print(f"Saved {len(d['spoof_ips'])} spoof IPs for '{name}'.")
    return d['spoof_ips']


def spoof_ips_cmd(name, action='list', raw_ips=None):
    d = load(name)
    if PROFILES.get(d.get('profile'), {}).get('engine') != 'spoof':
        raise ValueError(f"Tunnel '{name}' is not a spoof-wg tunnel.")
    cur = list(d.get('spoof_ips') or DEFAULT_SPOOF_IPS)
    if action == 'list':
        print(f"Spoof IPs for '{name}' ({len(cur)}):")
        for i, ip in enumerate(cur, 1):
            print(f'  {i:2d}. {ip}')
        return cur
    if action == 'add':
        added = parse_spoof_ips(raw_ips)
        return _save_spoof_ips(name, cur + added)
    if action == 'remove':
        rem = set(parse_spoof_ips(raw_ips))
        left = [ip for ip in cur if ip not in rem]
        return _save_spoof_ips(name, left)
    if action == 'set':
        return _save_spoof_ips(name, parse_spoof_ips(raw_ips))
    if action == 'reset':
        return _save_spoof_ips(name, list(DEFAULT_SPOOF_IPS))
    raise ValueError(f'Unknown spoof-ips action: {action}')


def manage_spoof_ips_wizard(tname):
    while True:
        d = load(tname)
        cur = list(d.get('spoof_ips') or DEFAULT_SPOOF_IPS)
        try:
            act = choose(f"Spoof IP List: {tname} ({len(cur)} IPs)", [
                ('list', 'View Current IP List'),
                ('add', 'Add IP(s)'),
                ('remove', 'Remove IP(s)'),
                ('set', 'Replace Full List (paste IPs or file path)'),
                ('last', 'Apply Last Spoof Test Recommended IPs'),
                ('reset', f'Reset to Default Pool ({len(DEFAULT_SPOOF_IPS)} IPs)'),
            ])
            if act == 'list':
                spoof_ips_cmd(tname, 'list')
            elif act == 'add':
                ips = prompt('IPs to add (comma/space separated or file path)', validator=parse_spoof_ips)
                spoof_ips_cmd(tname, 'add', ips)
            elif act == 'remove':
                spoof_ips_cmd(tname, 'list')
                ips = prompt('IPs to remove (comma/space separated)', validator=parse_spoof_ips)
                spoof_ips_cmd(tname, 'remove', ips)
            elif act == 'set':
                ips = prompt('New IP list (comma/space separated or file path)', validator=parse_spoof_ips)
                spoof_ips_cmd(tname, 'set', ips)
            elif act == 'last':
                p = _spoof_last_test_path()
                if not p.exists():
                    print(f'  {C_RED}No saved spoof test result found. Run Spoof Feasibility Test first.{C_RST}')
                else:
                    rec = json.loads(p.read_text())
                    if not rec.get('feasible') or not rec.get('best_ips'):
                        print(f'  {C_RED}Last spoof test had no passing IPs.{C_RST}')
                    else:
                        _save_spoof_ips(tname, rec['best_ips'])
            elif act == 'reset':
                spoof_ips_cmd(tname, 'reset')
        except Back:
            return
        except (RuntimeError, ValueError, OSError) as exc:
            print(f'  {C_RED}Error: {exc}{C_RST}')


def configure_tunnel_wizard():
    state = {}
    step = 0
    while step >= 0:
        try:
            if step == 0:
                res = choose('Server Location (Iran or Foreign — or paste tuntunnel:// setup link)', [
                    ('iran', 'Iran Server'),
                    ('abroad', 'Abroad / Foreign Server'),
                ], default='2', allow_link=True)
                if isinstance(res, tuple) and res[0] == '__link__':
                    join(argparse.Namespace(code=res[1], side='abroad', role='auto', name=None, dry_run=False, yes=False))
                    return
                state['side'] = res
                state['mode'] = 'create' if res == 'iran' else 'join'
                step = 1 if res == 'iran' else 4
            elif step == 1:
                res = choose('Tunnel Direction (Reverse or Direct — or paste tuntunnel:// setup link)', [
                    ('reverse', 'Reverse Tunnel (Foreign dials Iran)'),
                    ('direct', 'Direct Tunnel (Iran dials Foreign)'),
                ], default='1', allow_link=True)
                if isinstance(res, tuple) and res[0] == '__link__':
                    join(argparse.Namespace(code=res[1], side='abroad', role='auto', name=None, dry_run=False, yes=False))
                    return
                state['direction'] = res
                step = 2
            elif step == 2:
                opts = [(k, f"{k} ({v.get('label', v['engine'])})") for k, v in CREATE_PROFILES.items()
                        if state['direction'] != 'reverse' or v['engine'] not in ('native', 'spoof', 'split-xhttp')]
                res = choose('Select Transport Method (All Transports — or paste tuntunnel:// setup link)', opts, default=state.get('profile', '1'), allow_link=True)
                if isinstance(res, tuple) and res[0] == '__link__':
                    join(argparse.Namespace(code=res[1], side='abroad', role='auto', name=None, dry_run=False, yes=False))
                    return
                state['profile'] = res
                step = 4
            elif step == 4:
                if state['mode'] == 'join':
                    code = prompt('Setup Link (tuntunnel://... or TE1:...)', validator=lambda v: v if decode_code(v) else v)
                    name = prompt('Local tunnel name (leave default to keep link name)', 'keep')
                    join(argparse.Namespace(code=code, side=state['side'], role='auto',
                                            name=None if name == 'keep' else name, dry_run=False, yes=False))
                    return
                state['name'] = prompt('Tunnel name', state.get('name', 'main'), validator=name_ok)
                step = 5
            elif step == 5:
                state['iran_ip'] = prompt('Iran Server IP', state.get('iran_ip'), validator=valid_ip)
                step = 6
            elif step == 6:
                def check_abroad(v):
                    ip = valid_ip(v)
                    if ip == state.get('iran_ip'):
                        raise ValueError('Foreign IP must differ from Iran IP.')
                    return ip
                state['abroad_ip'] = prompt('Foreign Server IP', state.get('abroad_ip'), validator=check_abroad)
                step = 7
            elif step == 7:
                state['tunnel_port'] = prompt('Tunnel port', state.get('tunnel_port', 30443), validator=port)
                step = 8
            elif step == 8:
                eng = PROFILES[state['profile']]['engine']
                if eng in ('backhaul', 'split-xhttp') or (eng in CORE_WRAPPED and state['direction'] == 'direct'):
                    net = 'tcp'
                else:
                    net_default = state.get('network', 'tcp' if eng == 'tuntunnel-core' else 'both')
                    net = choose('Forwarded Protocol', [('tcp', 'TCP only'), ('both', 'TCP + UDP'), ('udp', 'UDP only')], default=net_default)
                raw_maps = prompt('Port mappings (entry=target, e.g. 443=443,2053=2053)', state.get('raw_maps', '443=443'),
                                  validator=lambda v: v if parse_maps(v, net) else v)
                state['raw_maps'] = raw_maps
                state['network'] = net
                step = 9
            elif step == 9:
                eng = PROFILES[state['profile']]['engine']
                if eng == 'native':
                    state['carrier'] = 'ipip'
                elif eng == 'spoof':
                    if ':' in state['iran_ip'] or ':' in state['abroad_ip']:
                        print(f'  {C_RED}spoof-wg requires IPv4 server addresses.{C_RST}')
                        step = 5
                        continue
                    state['carrier'] = 'wg'
                else:
                    carrier = choose('Private Overlay Carrier', [
                        ('none', 'None (Direct over server IPs)'),
                        ('gre', 'GRE Private Network'),
                        ('gretap', 'GRETAP Ethernet Network'),
                        ('vxlan', 'VXLAN Private Network'),
                        ('ipip', 'IPIP Private Network'),
                    ], default=state.get('carrier', 'none'))
                    if carrier != 'none' and (':' in state['iran_ip'] or ':' in state['abroad_ip']):
                        print(f'  {C_RED}Overlay carriers require IPv4 server addresses.{C_RST}')
                        continue
                    state['carrier'] = carrier
                step = 10
            elif step == 10:
                profile = PROFILES[state['profile']]
                subnet = state.get('subnet', '10.78.0.0/30' if profile['engine'] == 'spoof' else '10.203.88.0/30')
                link_id = state.get('link_id', '100')
                vxlan_port = state.get('vxlan_port', '4789')
                spoof_ips, spoof_send, spoof_recv, spoof_port = None, 'tcp', 'udp', 443
                if profile['engine'] == 'spoof':
                    rec = None
                    if prompt('Run Spoof Feasibility & Best IP/Route Test first? [Y/n]', 'y').lower() in ('y', 'yes'):
                        tok = prompt('Foreign receiver pairing token (start `tuntunnel spoof-test --role receiver` on Foreign first)')
                        cport = prompt('Pairing control TCP port', '18090', validator=port)
                        cand_mode = choose('Candidate IP List for Test', [
                            ('default', f'Built-in curated pool ({len(DEFAULT_SPOOF_IPS)} IPs)'),
                            ('custom', 'Custom IP list (comma/space separated or file path)'),
                        ], default='1')
                        cand_ips = list(DEFAULT_SPOOF_IPS) if cand_mode == 'default' else prompt('IPs or file path', validator=parse_spoof_ips)
                        rec = run_spoof_test('sender', peer_ip=state['abroad_ip'], dst_port=state['tunnel_port'],
                                             control_port=cport, token=tok, ips=cand_ips)
                        if not rec.get('feasible'):
                            if prompt('Spoofing appears blocked on this path. Continue anyway? [y/N]', 'n').lower() not in ('y', 'yes'):
                                return
                    elif _spoof_last_test_path().exists():
                        try:
                            saved_rec = json.loads(_spoof_last_test_path().read_text())
                            if saved_rec.get('feasible') and saved_rec.get('best_ips'):
                                rec = saved_rec
                        except Exception:
                            pass
                    def_send = (rec or {}).get('best_send') or state.get('spoof_send', 'tcp')
                    def_recv = (rec or {}).get('best_recv') or state.get('spoof_recv', 'udp')
                    spoof_send = choose('Spoof Send Transport (Iran -> Foreign)', [('tcp', 'TCP (recommended)'), ('icmp', 'ICMP'), ('udp', 'UDP')], default=def_send)
                    spoof_recv = choose('Spoof Return Transport (Foreign -> Iran)', [('udp', 'UDP (recommended)'), ('tcp', 'TCP'), ('icmp', 'ICMP')], default=def_recv)
                    ip_opts = []
                    if rec and rec.get('best_ips'):
                        ip_opts.append(('rec', f"Use tested recommended IPs ({len(rec['best_ips'])} IPs)"))
                    ip_opts += [
                        ('default', f'Use built-in curated pool ({len(DEFAULT_SPOOF_IPS)} IPs)'),
                        ('custom', 'Enter custom IPv4 list (comma/space separated) or file path'),
                    ]
                    ip_mode = choose('Spoof IP List', ip_opts, default='1')
                    if ip_mode == 'rec':
                        spoof_ips = rec['best_ips']
                    elif ip_mode == 'default':
                        spoof_ips = list(DEFAULT_SPOOF_IPS)
                    else:
                        spoof_ips = prompt('Spoof IPs or file path', validator=parse_spoof_ips)
                    spoof_port = prompt('Spoofed source port', state.get('spoof_port', '443'), validator=port)
                    subnet = prompt('WireGuard private /30 subnet', subnet, validator=valid_subnet)
                    state.update(subnet=subnet, spoof_send=spoof_send, spoof_recv=spoof_recv, spoof_port=spoof_port)
                elif state['carrier'] != 'none':
                    subnet = prompt('Private /30 subnet', subnet, validator=valid_subnet)
                    state['subnet'] = subnet
                    if state['carrier'] != 'ipip':
                        link_id = prompt('GRE key / VXLAN VNI', link_id, validator=valid_link_id)
                        state['link_id'] = link_id
                    if state['carrier'] == 'vxlan':
                        vxlan_port = prompt('VXLAN UDP port', vxlan_port, validator=port)
                        state['vxlan_port'] = vxlan_port
                cdn = None
                if state['carrier'] == 'none' and profile['engine'] == 'tuntunnel-core' and profile['transport'] in CORE_WS:
                    if prompt('Use a WebSocket CDN? [y/N]', 'y' if state.get('cdn') else 'n').lower() in ('y', 'yes'):
                        cdn = prompt('CDN URL (wss://host/path)', state.get('cdn'), validator=lambda value: cdn_url(value).geturl())
                state['cdn'] = cdn
                xhttp_path = download_address = download_tls_name = download_port = split_uplink = None
                if profile['engine'] == 'split-xhttp':
                    if state['carrier'] != 'none':
                        split_uplink = 'carrier'
                    else:
                        split_uplink = choose('Iran -> Foreign Uplink (Zero internal SNI)', [
                            ('reality', 'XTLS-Reality + uTLS Chrome (default, strongest anti-DPI)'),
                            ('h2tls', 'HTTP/2 TLS 1.3 pinned'),
                        ], default=state.get('split_uplink', 'reality'))
                    download_address = prompt('Direct download IP/domain (Foreign or CDN)', state.get('download_address', state['abroad_ip']))
                    download_tls_name = prompt('Download TLS SNI (optional, Enter for same as address)', state.get('download_tls_name', download_address))
                    first_entry = parse_maps(state['raw_maps'], state['network'])[0]['entry']
                    download_port = prompt('Direct download port on Foreign', str(state.get('download_port', first_entry)), validator=port)
                    state.update(split_uplink=split_uplink, download_address=download_address,
                                 download_tls_name=download_tls_name, download_port=download_port)
                pp = 'off'
                if profile['engine'] != 'native' and state['network'] != 'udp':
                    pp = choose('Proxy Protocol (optional, forward real client IP to backend)', [
                        ('off', 'Off (default)'),
                        ('v2', 'Proxy Protocol v2 (binary header — Kariz/BackPack/HAProxy/Xray)'),
                        ('v1', 'Proxy Protocol v1 (text header)'),
                    ], default=state.get('proxy_protocol', 'off'))
                state['proxy_protocol'] = pp
                create(argparse.Namespace(
                    name=state['name'], profile=state['profile'], direction=state['direction'],
                    iran_ip=state['iran_ip'], abroad_ip=state['abroad_ip'], tunnel_port=state['tunnel_port'],
                    maps=state['raw_maps'], network=state['network'], target='127.0.0.1', entry_bind='0.0.0.0',
                    pool=48, carrier=state['carrier'], subnet=subnet, link_id=link_id, vxlan_port=vxlan_port, cdn=cdn,
                    proxy_protocol=pp, spoof_ips=spoof_ips, spoof_ip_file=None,
                    spoof_send=spoof_send, spoof_recv=spoof_recv, spoof_port=spoof_port,
                    xhttp_path=xhttp_path, download_address=download_address,
                    download_tls_name=download_tls_name, download_port=download_port, split_uplink=split_uplink,
                    side=state['side'], role='auto', dry_run=False, yes=False
                ))
                return
        except Back:
            step = {1: 0, 4: 0 if state.get('mode') == 'join' else 2}.get(step, step - 1)


def saved_networks():
    records = []
    for path in sorted((ROOT / 'networks').glob('*.json')):
        data = json.loads(path.read_text())
        if name_ok(data['name']) != path.stem or data['carrier'] not in CARRIERS:
            raise ValueError(f'Invalid network record: {path.name}')
        records.append(data)
    return records


def list_networks():
    records = saved_networks()
    print('\nNetworks Created by TunTunnel (this host)')
    print(f'{"Name":<20} {"Type":<7} {"Interface":<16} {"Subnet":<19} Status')
    for data in records:
        status = run(['ip', 'link', 'show', 'dev', device(data)], check=False)
        print(f'{data["name"]:<20} {data["carrier"].upper():<7} {device(data):<16} {data["subnet"]:<19} {"Present" if status.returncode == 0 else "Missing"}')
    if not records:
        print('No saved networks. Networks created before tracking was added are not included.')
    return records


def delete_network():
    records = list_networks()
    if not records:
        return
    name = choose('Delete Network', [(d['name'], f"{d['name']} ({device(d)})") for d in records])
    data = next(d for d in records if d['name'] == name)
    if any(d.get('carrier') != 'none' and device(d) == device(data) for d in all_tunnels()):
        raise RuntimeError('Network is used by a configured tunnel. Remove that tunnel first.')
    if prompt(f'Delete {name} on this host only? [y/N]', 'n').lower() not in ('y', 'yes'):
        print('Deletion cancelled.')
        return
    root_required()
    if run(['ip', 'link', 'show', 'dev', device(data)], check=False).returncode == 0:
        run(['ip', 'link', 'del', 'dev', device(data)])
    (ROOT / 'networks' / f'{name}.json').unlink()
    print(f'Network {name} deleted on this host. Peer host is unchanged.')


def create_network_wizard():
    state = {}
    step = 0
    while step >= 0:
        try:
            if step == 0:
                state['carrier'] = choose('Private Network Management', [
                    ('gre', 'GRE Point-to-Point Tunnel'),
                    ('gretap', 'GRETAP Ethernet Tunnel'),
                    ('vxlan', 'VXLAN Overlay Network'),
                    ('ipip', 'IPIP Point-to-Point Tunnel'),
                    ('list', 'List Networks'),
                    ('delete', 'Delete Network'),
                ], default='1')
                if state['carrier'] == 'list':
                    try:
                        list_networks()
                    except (RuntimeError, ValueError) as exc:
                        print(f'  {C_RED}Error: {exc}{C_RST}')
                    continue
                if state['carrier'] == 'delete':
                    try:
                        delete_network()
                    except (Back, RuntimeError, ValueError) as exc:
                        if not isinstance(exc, Back):
                            print(f'  {C_RED}Error: {exc}{C_RST}')
                    continue
                step = 1
            elif step == 1:
                state['side'] = choose('Current Server Location', [
                    ('iran', 'Iran Server (1st host in subnet)'),
                    ('abroad', 'Foreign Server (2nd host in subnet)'),
                ], default=state.get('side', '1'))
                step = 2
            elif step == 2:
                state['name'] = prompt('Network name', state.get('name', 'net1'), validator=name_ok)
                step = 3
            elif step == 3:
                state['iran_ip'] = prompt('Iran public IPv4', state.get('iran_ip'), validator=valid_ipv4)
                step = 4
            elif step == 4:
                def check_abroad(v):
                    ip = valid_ipv4(v)
                    if ip == state.get('iran_ip'):
                        raise ValueError('Foreign IP must differ from Iran IP.')
                    return ip
                state['abroad_ip'] = prompt('Foreign public IPv4', state.get('abroad_ip'), validator=check_abroad)
                step = 5
            elif step == 5:
                state['subnet'] = prompt('Private IPv4 /30 subnet', state.get('subnet', '10.203.88.0/30'), validator=valid_subnet)
                step = 6
            elif step == 6:
                state['link_id'] = 100 if state['carrier'] == 'ipip' else prompt('Tunnel Key / VNI', state.get('link_id', '100'), validator=valid_link_id)
                step = 7
            elif step == 7:
                vxlan_port = 4789
                if state['carrier'] == 'vxlan':
                    vxlan_port = prompt('VXLAN UDP port', state.get('vxlan_port', '4789'), validator=port)
                    state['vxlan_port'] = vxlan_port
                data = new_pair(state['name'], 'tcp-tls', state['iran_ip'], state['abroad_ip'], 30443,
                                [{'entry': 443, 'target': 443, 'network': 'tcp'}], carrier=state['carrier'],
                                subnet=state['subnet'], link_id=state['link_id'], vxlan_port=vxlan_port)
                role = 'server' if side_for(data, 'server') == state['side'] else 'client'
                cmds = link_commands(data, role)
                print('\nGenerated network commands:')
                for c in cmds:
                    print('  ' + ' '.join(c))
                ans = prompt('Apply network interface on this host now? [y/N]', 'n')
                if ans.lower() in ('y', 'yes'):
                    try:
                        root_required()
                        record = ROOT / 'networks' / f"{data['name']}.json"
                        if record.exists() or run(['ip', 'link', 'show', 'dev', device(data)], check=False).returncode == 0:
                            print(f'  {C_RED}Network name or interface already exists. Choose another name.{C_RST}')
                            step = 2
                            continue
                        saved = {key: data[key] for key in ('name', 'carrier', 'iran_ip', 'abroad_ip', 'subnet', 'link_id', 'vxlan_port')}
                        link_action(data, role, up=True)
                        try:
                            write(record, json.dumps(saved, indent=2))
                        except OSError:
                            link_action(data, role, up=False)
                            raise
                        print(f"Network {device(data)} is up with address {addresses(data)[0 if state['side']=='iran' else 1]}.")
                    except (RuntimeError, ValueError, OSError) as exc:
                        print(f'  {C_RED}Error: {exc}{C_RST}')
                return
        except Back:
            step = 5 if (step == 7 and state.get('carrier') == 'ipip') else step - 1



def all_tunnels():
    tunnels_dir = ROOT / 'tunnels'
    if not tunnels_dir.exists():
        return []
    out = []
    for item in sorted(tunnels_dir.glob('*/pair.json')):
        try:
            out.append(json.loads(item.read_text()))
        except Exception:
            continue
    return out


def unit_props(unit):
    p = subprocess.run(
        ['systemctl', 'show', unit, '-p', 'ActiveState,SubState,ActiveEnterTimestamp,MainPID,MemoryCurrent,CPUUsageNSec,NRestarts'],
        capture_output=True, text=True, check=False
    )
    props = {}
    for line in (p.stdout or '').splitlines():
        if '=' in line:
            k, v = line.split('=', 1)
            props[k.strip()] = v.strip()
    return props


def status_table(name=None):
    items = [load(name)] if name else all_tunnels()
    if not items:
        print('No tunnels configured.')
        return
    print(f"{'NAME':14} {'PROFILE':17} {'DIR':8} {'ROLE':7} {'CARRIER':7} {'ENDPOINTS':31} {'STATE':12} {'RESTARTS'}")
    print('-' * 108)
    for d in items:
        unit = unit_name(d['name'])
        pr = unit_props(unit)
        state = f"{pr.get('ActiveState', 'unknown')}/{pr.get('SubState', '?')}"
        restarts = pr.get('NRestarts', '0')
        iran, abroad = addresses(d)
        ep = f"{iran}<->{abroad}:{d['port']}"
        print(f"{d['name'][:14]:14} {d['profile'][:17]:17} {d.get('direction', 'direct')[:8]:8} {d.get('role', '?')[:7]:7} {d['carrier'][:7]:7} {ep[:31]:31} {state[:12]:12} {restarts}")
    if name:
        p = run(['systemctl', 'status', '--no-pager', unit_name(name)], check=False)
        print('\n' + (p.stdout or p.stderr or '').strip())


def transport_protocol(d):
    p = PROFILES.get(d['profile'], {})
    if p.get('engine') == 'native':
        return 'ipip'
    if p.get('raw'):
        return 'raw'
    if p.get('udp') or p.get('transport') in ('hysteria2', 'kcp', 'quic', 'paqet'):
        return 'udp'
    return 'tcp'


def health_check(name=None, fix=False):
    items = [load(name)] if name else all_tunnels()
    if not items:
        print('No tunnels configured.')
        return True
    ss_out = subprocess.run(['ss', '-lntup'], capture_output=True, text=True, check=False).stdout or ''
    overall_ok = True
    for d in items:
        tname = d['name']
        role = d.get('role', 'server')
        unit = unit_name(tname)
        issues, fixes = [], []
        state = subprocess.run(['systemctl', 'is-active', unit], capture_output=True, text=True, check=False).stdout.strip()
        if state != 'active':
            issues.append(f'service {unit} is {state or "inactive"}')
            if fix and os.geteuid() == 0:
                run(['systemctl', 'restart', unit], check=False)
                fixes.append(f'restarted {unit}')
        if needs_adapter(d):
            au = unit_name(tname, adapter=True)
            if not (UNITS / au).exists():
                issues.append(f'adapter unit {au} is missing; reapply tunnel configuration')
            astate = subprocess.run(['systemctl', 'is-active', au], capture_output=True, text=True, check=False).stdout.strip()
            if astate != 'active':
                issues.append(f'adapter {au} is {astate or "inactive"}')
                if fix and os.geteuid() == 0:
                    run(['systemctl', 'restart', au], check=False)
                    fixes.append(f'restarted {au}')
        if d['carrier'] != 'none':
            dev = device(d)
            ip_link = subprocess.run(['ip', 'link', 'show', dev], capture_output=True, text=True, check=False)
            if ip_link.returncode != 0 or 'UP' not in (ip_link.stdout or ''):
                issues.append(f'carrier interface {dev} is down/missing')
                if fix and os.geteuid() == 0:
                    link_action(d, role, up=True)
                    fixes.append(f'rebuilt carrier {dev}')
        if role == 'server':
            proto = transport_protocol(d)
            if proto == 'tcp':
                if not any(ln.startswith('tcp') and (f":{d['port']} " in ln or f":{d['port']}\n" in ln) for ln in ss_out.splitlines()):
                    issues.append(f"tunnel port {d['port']} not listening")
            elif proto == 'udp':
                if not any(ln.startswith('udp') and (f":{d['port']} " in ln or f":{d['port']}\n" in ln) for ln in ss_out.splitlines()):
                    issues.append(f"tunnel port {d['port']} UDP not listening")
        iran, abroad = addresses(d)
        peer = abroad if side_for(d, role) == 'iran' else iran
        direction = d.get('direction', 'direct')
        dials_peer = (role == 'client')
        if dials_peer and transport_protocol(d) == 'tcp':
            try:
                with socket.create_connection((peer, d['port']), timeout=2.5):
                    pass
            except OSError as exc:
                issues.append(f"peer {peer}:{d['port']} TCP unreachable ({exc.__class__.__name__})")
        elif transport_protocol(d) == 'ipip':
            if subprocess.run(['ping', '-c1', '-W2', peer], capture_output=True, check=False).returncode != 0:
                issues.append(f'peer {peer} IPIP unreachable')
        invocation = subprocess.run(['systemctl', 'show', '-p', 'InvocationID', '--value', unit], capture_output=True, text=True, check=False).stdout.strip()
        logs = ''
        if invocation and invocation != '0' * 32:
            logs = subprocess.run(['journalctl', '-u', unit, f'_SYSTEMD_INVOCATION_ID={invocation}', '-n', '40', '--no-pager'], capture_output=True, text=True, check=False).stdout or ''
        err_lines = [ln for ln in logs.splitlines() if any(w in ln.lower() for w in ('fatal', 'panic', 'permission denied', 'address already in use'))]
        if err_lines:
            issues.append(f'recent log error: {err_lines[-1][-90:]}')
        status_str = 'HEALTHY' if not issues else 'ISSUES FOUND'
        if issues:
            overall_ok = False
        print(f"\n[{status_str}] Tunnel: {tname} ({d['profile']}, {direction}, {role})")
        if not issues:
            print(f"  - Service {unit}: active | Peer: {peer}:{d['port']}")
        for iss in issues:
            print(f"  - Problem: {iss}")
        for fx in fixes:
            print(f"  - Fixed: {fx}")
    if fix:
        print('\nRechecking after repairs:')
        return health_check(name, fix=False)
    return overall_ok

def link_test(name):
    d = load(name)
    role = d.get('role', 'server')
    iran, abroad = addresses(d)
    peer = abroad if side_for(d, role) == 'iran' else iran
    proto = transport_protocol(d)
    print(f"\n=== Link Test: {name} -> Peer {peer}:{d['port']} ===")
    p = subprocess.run(['ping', '-c', '4', '-W', '2', peer], capture_output=True, text=True, check=False)
    for ln in (p.stdout or p.stderr or '').splitlines():
        if any(k in ln for k in ('packets transmitted', 'rtt ', 'round-trip', '100% packet loss')):
            print('  ICMP:', ln.strip())
    if proto != 'tcp':
        print(f"  Protocol {proto.upper()} ({d['profile']}) peer connection not verified via TCP handshake.")
        return
    host = (iran if side_for(d, role) == 'iran' else abroad) if role == 'server' else peer
    label = f'local listener {endpoint(host, d["port"])}' if role == 'server' else f'peer {endpoint(host, d["port"])}'
    t0 = time.monotonic()
    try:
        with socket.create_connection((host, d['port']), timeout=3.0):
            dt = (time.monotonic() - t0) * 1000.0
            print(f"  TCP {label}: OPEN ({dt:.1f} ms)")
    except OSError as exc:
        print(f"  TCP {label}: UNREACHABLE/CLOSED ({exc})")


def tunnel_metrics(name=None):
    items = [load(name)] if name else all_tunnels()
    if not items:
        print('No tunnels configured.')
        return
    ss_est = subprocess.run(['ss', '-ntu', 'state', 'established'], capture_output=True, text=True, check=False).stdout or ''
    print(f"{'NAME':14} {'PROFILE':17} {'PID':8} {'MEM(MB)':9} {'CPU(s)':9} {'CONNS':7} {'RESTARTS':9} {'CARRIER RX/TX'}")
    print('-' * 98)
    for d in items:
        unit = unit_name(d['name'])
        pr = unit_props(unit)
        pid = pr.get('MainPID', '0')
        mem_b = int(pr.get('MemoryCurrent') or 0) if (pr.get('MemoryCurrent') or '').isdigit() else 0
        cpu_ns = int(pr.get('CPUUsageNSec') or 0) if (pr.get('CPUUsageNSec') or '').isdigit() else 0
        restarts = pr.get('NRestarts', '0')
        ports_set = {str(d['port'])} | {str(m['entry']) for m in d['maps']} | {str(m['target']) for m in d['maps']}
        conns = sum(1 for ln in ss_est.splitlines() if any(f':{pt} ' in ln or f':{pt}\t' in ln for pt in ports_set))
        carrier_io = '-'
        if d['carrier'] != 'none':
            dev = device(d)
            rx_p = Path(f'/sys/class/net/{dev}/statistics/rx_bytes')
            tx_p = Path(f'/sys/class/net/{dev}/statistics/tx_bytes')
            if rx_p.exists() and tx_p.exists():
                rx_m = int(rx_p.read_text().strip()) / 1048576.0
                tx_m = int(tx_p.read_text().strip()) / 1048576.0
                carrier_io = f'{rx_m:.1f}M/{tx_m:.1f}M'
        print(f"{d['name'][:14]:14} {d['profile'][:17]:17} {pid:8} {mem_b/1048576.0:9.1f} {cpu_ns/1e9:9.2f} {conns:<7d} {restarts:9} {carrier_io}")


def edit_tunnel(name, args=None):
    d = load(name)
    folder = ROOT / 'tunnels' / name
    role = d.get('role', 'server')
    here_side = side_for(d, role)
    cur_maps = ','.join(f"{m['entry']}={m['target']}" for m in d['maps'])
    cur_net = d['maps'][0].get('network', 'both') if d.get('maps') else 'both'
    if args is not None and any(getattr(args, k, None) is not None for k in ('profile', 'direction', 'tunnel_port', 'maps', 'network', 'pool', 'iran_ip', 'abroad_ip', 'target', 'entry_bind', 'proxy_protocol')):
        if getattr(args, 'profile', None):
            d['profile'] = args.profile
        if getattr(args, 'direction', None):
            d['direction'] = args.direction
        if getattr(args, 'iran_ip', None):
            d['iran_ip'] = valid_ip(args.iran_ip)
        if getattr(args, 'abroad_ip', None):
            d['abroad_ip'] = valid_ip(args.abroad_ip)
        if getattr(args, 'tunnel_port', None):
            d['port'] = port(args.tunnel_port, 'Tunnel port')
        if getattr(args, 'maps', None) or getattr(args, 'network', None):
            d['maps'] = parse_maps(getattr(args, 'maps', None) or cur_maps, getattr(args, 'network', None) or cur_net)
        if getattr(args, 'pool', None):
            d['pool'] = valid_pool(args.pool)
        if getattr(args, 'target', None):
            d['target'] = valid_ip(args.target)
        if getattr(args, 'entry_bind', None):
            d['entry_bind'] = valid_ip(args.entry_bind)
        if getattr(args, 'proxy_protocol', None) is not None:
            d['proxy_protocol'] = args.proxy_protocol
        used_ports = {d['port']} | {m['entry'] for m in d['maps']} | {m['target'] for m in d['maps']}
        if d.get('adapter_port') in used_ports:
            d['adapter_port'] = next_free_port(d['port'], used_ports)
    else:
        print(f"\n=== Edit Tunnel: {name} (Press Enter to keep current value, 0/b to cancel) ===")
        d['profile'] = choose('Select Transport Method', [(k, f"{k:18} ({v['engine']})") for k, v in PROFILES.items()], default=d['profile'])
        d['direction'] = choose('Tunnel Direction', [('reverse', 'Reverse Tunnel'), ('direct', 'Direct Tunnel')], default=d.get('direction', 'reverse'))
        d['iran_ip'] = prompt('Iran Server IP', d['iran_ip'], validator=valid_ip)
        d['abroad_ip'] = prompt('Foreign Server IP', d['abroad_ip'], validator=valid_ip)
        d['port'] = prompt('Tunnel Port', str(d['port']), validator=lambda v: port(v, 'Tunnel port'))
        net = choose('Forwarded Protocol', [('both', 'TCP + UDP'), ('tcp', 'TCP only'), ('udp', 'UDP only')], default=cur_net)
        maps_raw = prompt('Port Mappings (entry=target,comma-separated)', cur_maps, validator=lambda v: v if parse_maps(v, net) else v)
        d['maps'] = parse_maps(maps_raw, net)
        used_ports = {d['port']} | {m['entry'] for m in d['maps']} | {m['target'] for m in d['maps']}
        d['adapter_port'] = next_free_port(d['port'], used_ports)
        d['pool'] = prompt('Connection Pool (1-256)', str(d.get('pool', 48)), validator=valid_pool)
        if PROFILES[d['profile']]['engine'] != 'native' and net != 'udp':
            d['proxy_protocol'] = choose('Proxy Protocol', [('off', 'Off'), ('v2', 'Proxy Protocol v2'), ('v1', 'Proxy Protocol v1')], default=d.get('proxy_protocol', 'off'))
        else:
            d['proxy_protocol'] = 'off'
    role = 'server' if side_for(d, 'server') == here_side else 'client'
    d['role'] = role
    validate(d)
    if args is not None and getattr(args, 'dry_run', False):
        print(setup_link(d))
        return
    with tempfile.TemporaryDirectory(prefix='te-edit-') as tmp:
        staged = Path(tmp) / 'staged'
        staged.mkdir(mode=0o700)
        if (folder / 'cert.pem').exists() and (folder / 'key.pem').exists():
            shutil.copy2(folder / 'cert.pem', staged / 'cert.pem')
            shutil.copy2(folder / 'key.pem', staged / 'key.pem')
        else:
            make_certificate(staged)
            d['certificate'] = (staged / 'cert.pem').read_text()
        if (staged / 'key.pem').exists():
            d['key'] = (staged / 'key.pem').read_text()
        write(staged / 'pair.json', json.dumps(dict(d, role=role), indent=2))
        install(d, role, staged, stage_bundle(d, role, staged))
        show(d, role)

def restart_all():
    root_required()
    items = all_tunnels()
    if not items:
        print('No tunnels configured.')
        return
    for d in items:
        tname = d['name']
        if d['carrier'] != 'none':
            link_action(d, d.get('role', 'server'), up=True)
        run(['systemctl', 'restart', unit_name(tname)], check=False)
        if (UNITS / unit_name(tname, adapter=True)).exists():
            run(['systemctl', 'restart', unit_name(tname, adapter=True)], check=False)
        st = subprocess.run(['systemctl', 'is-active', unit_name(tname)], capture_output=True, text=True, check=False).stdout.strip()
        print(f"Restarted {tname}: {st}")


def auto_refresh(hours=None, off=False):
    root_required()
    svc = UNITS / 'tunnel-extra-refresh.service'
    tmr = UNITS / 'tunnel-extra-refresh.timer'
    if off or hours == 0:
        run(['systemctl', 'disable', '--now', tmr.name], check=False)
        tmr.unlink(missing_ok=True)
        svc.unlink(missing_ok=True)
        run(['systemctl', 'daemon-reload'], check=False)
        print('Auto-refresh timer disabled.')
        return
    if hours is None:
        state = subprocess.run(['systemctl', 'is-active', tmr.name], capture_output=True, text=True, check=False).stdout.strip()
        print(f'Auto-refresh timer state: {state or "inactive"}')
        return
    if not 1 <= int(hours) <= 168:
        raise ValueError('Auto-refresh hours must be between 1 and 168.')
    install_manager()
    write(svc, f"""[Unit]
Description=Tunnel Extra Auto-Refresh All Tunnels

[Service]
Type=oneshot
ExecStart={SELF} restart-all
""", 0o644)
    write(tmr, f"""[Unit]
Description=Tunnel Extra Periodic Tunnel Restart ({hours}h)

[Timer]
OnBootSec=15min
OnUnitActiveSec={int(hours)}h
Persistent=true

[Install]
WantedBy=timers.target
""", 0o644)
    run(['systemctl', 'daemon-reload'])
    run(['systemctl', 'enable', '--now', tmr.name])
    print(f'Auto-refresh enabled: every {int(hours)} hour(s).')


def select_tunnel_prompt(title='Select Tunnel'):
    items = all_tunnels()
    if not items:
        print('No tunnels configured yet.')
        raise Back()
    opts = []
    for d in items:
        st = subprocess.run(['systemctl', 'is-active', unit_name(d['name'])], capture_output=True, text=True, check=False).stdout.strip() or 'inactive'
        opts.append((d['name'], f"{d['name']:14} ({d['profile']}, {d.get('direction','direct')}, {d.get('role','?')} - {st})"))
    return choose(title, opts)


def single_tunnel_menu(tname):
    while True:
        try:
            d = load(tname)
            st = subprocess.run(['systemctl', 'is-active', unit_name(tname)], capture_output=True, text=True, check=False).stdout.strip() or 'inactive'
            opts = [
                ('edit', 'Edit (ports, transport, direction, IPs, pool)'),
            ]
            if PROFILES.get(d['profile'], {}).get('engine') == 'spoof':
                opts.append(('spoof_ips', f"Manage Spoof IP List ({len(d.get('spoof_ips', []))} IPs — View/Add/Remove/Replace)"))
            if PROFILES.get(d['profile'], {}).get('engine') == 'split-xhttp':
                opts.append(('share', 'Share Client Link (VLESS + XHTTP downloadSettings)'))
            opts += [
                ('start', 'Start service'),
                ('stop', 'Stop service'),
                ('restart', 'Restart service'),
                ('logs', 'Live / Recent Logs (last 80 lines)'),
                ('link', 'Setup Link (tuntunnel:// for peer server)'),
                ('health', 'Health Check & Auto-Fix'),
                ('test', 'Link Test (ICMP + TCP latency)'),
                ('delete', 'Delete tunnel permanently'),
            ]
            act = choose(f"Tunnel: {tname} [{d['profile']} | {d.get('direction','direct')} | {st}]", opts)
            if act == 'edit':
                edit_tunnel(tname)
            elif act == 'spoof_ips':
                manage_spoof_ips_wizard(tname)
            elif act == 'share':
                uid = prompt('Client UUID (from Xray / 3x-ui / Ovira)', str(uuid.uuid4()))
                share_split_xhttp(tname, uid)
            elif act in ('start', 'stop', 'restart'):
                manage(act, tname)
            elif act == 'logs':
                manage('logs', tname)
            elif act == 'link' and side_for(d, d.get('role', 'server')) != 'iran':
                print('\nSetup link is issued on the Iran server only.')
            elif act == 'link':
                print(f"\nSetup Link:\n  {setup_link(d)}\n\nOne-line apply on peer server:\n  sudo tuntunnel link apply '{setup_link(d)}'\n\nLegacy TE1 code:\n  {encode_code(d)}")
            elif act == 'health':
                health_check(tname, fix=True)
            elif act == 'test':
                link_test(tname)
            elif act == 'delete':
                ans = prompt(f"Delete tunnel '{tname}' permanently? [y/N]", 'n')
                if ans.lower() in ('y', 'yes'):
                    manage('remove', tname)
                    return
        except Back:
            return
        except (RuntimeError, ValueError, OSError) as exc:
            print(f'  {C_RED}Error: {exc}{C_RST}')


def manage_tunnels_wizard():
    while True:
        try:
            act = choose('Manage Tunnels', [
                ('tunnels', 'Manage Tunnels (Edit, Start/Stop, Logs, Setup Link, Delete)'),
                ('apply', 'Set Up From A Link (Paste tuntunnel:// or TE1: link)'),
                ('status', 'Status (Live tunnel table)'),
                ('health', 'Health Check (Diagnose problems & auto-fix)'),
                ('test', 'Link Test (Latency, loss & TCP port probe)'),
                ('metrics', 'Tunnel Metrics (Connections, memory, CPU & traffic)'),
                ('restart_all', 'Restart All (Every tunnel at once)'),
                ('autorefresh', 'Auto Refresh (Periodic restart every N hours)'),
            ], allow_link=True)
        except Back:
            return
        try:
            if isinstance(act, tuple) and act[0] == '__link__':
                join(argparse.Namespace(code=act[1], side='abroad', role='auto', name=None, dry_run=False, yes=False))
                continue
            if act == 'tunnels':
                tname = select_tunnel_prompt('Select A Tunnel')
                single_tunnel_menu(tname)
            elif act == 'apply':
                side = choose('This Server Side', [('abroad', 'Abroad / Foreign Server'), ('iran', 'Iran Server')], default='1')
                code = prompt('Paste tuntunnel:// or TE1: Setup Link', validator=lambda v: v if decode_code(v) else v)
                join(argparse.Namespace(code=code, side=side, role='auto', name=None, dry_run=False, yes=False))
            elif act == 'status':
                status_table()
            elif act == 'health':
                health_check(fix= (os.geteuid() == 0))
            elif act == 'test':
                tname = select_tunnel_prompt('Select Tunnel for Link Test')
                link_test(tname)
            elif act == 'metrics':
                tunnel_metrics()
            elif act == 'restart_all':
                restart_all()
            elif act == 'autorefresh':
                mode = choose('Auto Refresh Timer', [('enable', 'Enable periodic restart (every N hours)'), ('disable', 'Disable auto-refresh timer')])
                if mode == 'disable':
                    auto_refresh(off=True)
                else:
                    hrs = prompt('Restart interval in hours (1-168)', '4', validator=lambda v: int(v) if 1 <= int(v) <= 168 else (_ for _ in ()).throw(ValueError('Hours must be 1..168')))
                    auto_refresh(hours=hrs)
        except Back:
            continue
        except (RuntimeError, ValueError, OSError) as exc:
            print(f'  {C_RED}Error: {exc}{C_RST}')

def uninstall():
    root_required()
    items = all_tunnels()
    networks = saved_networks()
    units = sorted({p for pattern in ('tunnel-extra-*.service', 'tunnel-extra-*.timer')
                    for p in UNITS.glob(pattern)})
    print('\nUninstall TunTunnel (this host only)')
    print('Stops and removes TunTunnel services, tracked interfaces, configuration,')
    print('private engines and installed commands. Other tools and peer hosts are unchanged.')
    print('Untracked interfaces and shared binaries in /usr/local/bin are preserved.')
    print(f'Configured tunnels: {len(items)}; tracked networks: {len(networks)}; units: {len(units)}')
    if prompt('Type UNINSTALL to confirm', '').strip() != 'UNINSTALL':
        print('Uninstall cancelled.')
        return False
    backup_dir = Path('/var/backups/tuntunnel')
    backup_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    backup = backup_dir / ('tuntunnel-' + datetime.datetime.now().strftime('%Y%m%d-%H%M%S-%f') + '.tar.gz')
    # Backup must succeed before stopping services or deleting anything.
    with os.fdopen(os.open(backup, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), 'wb') as stream:
        with tarfile.open(fileobj=stream, mode='w:gz') as archive:
            for path in (ROOT, BIN.parent, SELF.parent, *units):
                if path.exists():
                    archive.add(path, arcname=str(path).lstrip('/'))
    print(f'Backup saved: {backup}')
    for unit in sorted(units, key=lambda p: (p.suffix != '.timer', p.name)):
        run(['systemctl', 'disable', '--now', unit.name])
    for data in items + networks:
        if data.get('carrier') in CARRIERS:
            interface = device(data)
            if run(['ip', 'link', 'show', 'dev', interface], check=False).returncode == 0:
                run(['ip', 'link', 'del', 'dev', interface])
    for unit in units:
        unit.unlink()
    run(['systemctl', 'daemon-reload'])
    for alias in (Path('/usr/local/bin/tuntunnel'), Path('/usr/local/bin/tunnel-extra')):
        if alias.is_symlink() and alias.resolve().parent == SELF.parent.resolve():
            alias.unlink()
    for path in (ROOT, BIN.parent, SELF.parent):
        if path.exists():
            shutil.rmtree(path)
    print(f'TunTunnel uninstalled. Backup retained: {backup}')
    return True


def release_version(value):
    if not re.fullmatch(r'v?(?:0|[1-9][0-9]{0,8})(?:\.(?:0|[1-9][0-9]{0,8})){2}', value):
        raise ValueError('Enter a version such as 2.8.1 or v2.8.1.')
    return value if value.startswith('v') else 'v' + value


def update(tag=None):
    root_required()
    latest = tag is None
    if latest:
        repo = 'https://api.github.com/repos/mahdiweb3/tuntunnel/releases/latest'
        with urllib.request.urlopen(repo, timeout=30) as response:
            tag = json.load(response)['tag_name']
    tag = release_version(tag)
    selected = tuple(map(int, tag[1:].split('.')))
    current = tuple(map(int, VERSION.split('.')))
    if selected == current or (latest and selected < current):
        print(f'TunTunnel v{VERSION} is already up to date (selected release: {tag}).')
        return False
    asset = f'tuntunnel-{tag}.zip'
    base = f'https://github.com/mahdiweb3/tuntunnel/releases/download/{tag}'
    with urllib.request.urlopen(f'{base}/SHA256SUMS', timeout=30) as response:
        checksums = response.read(1024 * 1024).decode()
    expected = next((line.split()[0].lower() for line in checksums.splitlines()
                     if len(line.split()) == 2 and line.split()[1].lstrip('*') == asset), None)
    if not expected or not re.fullmatch(r'[a-f0-9]{64}', expected):
        raise RuntimeError('Release archive checksum is missing.')
    with urllib.request.urlopen(f'{base}/{asset}', timeout=120) as response:
        archive = response.read(16 * 1024 * 1024 + 1)
    if len(archive) > 16 * 1024 * 1024 or hashlib.sha256(archive).hexdigest() != expected:
        raise RuntimeError('Release archive checksum mismatch.')
    with tempfile.TemporaryDirectory(prefix='tuntunnel-update-') as temp:
        package = Path(temp) / asset
        package.write_bytes(archive)
        with zipfile.ZipFile(package) as bundle:
            member = bundle.getinfo('tunnel-extra.sh')
            if member.file_size > 2 * 1024 * 1024:
                raise RuntimeError('Release script is too large.')
            script = bundle.read(member).decode('utf-8')
        marker = '__TUNNEL_' + 'EXTRA_PY__'
        opener = "<<'" + marker + "'\n"
        closer = '\n' + marker
        if not script.startswith('#!/usr/bin/env bash\n') or opener not in script or closer not in script:
            raise RuntimeError('Invalid release script.')
        code = script.split(opener, 1)[1].rsplit(closer, 1)[0]
        try:
            compile(code, 'tunnel-extra.sh', 'exec')
        except SyntaxError as exc:
            raise RuntimeError('Invalid release Python code.') from exc
        candidate = Path(temp) / 'tunnel-extra.sh'
        candidate.write_text(script)
        if run(['bash', '-n', candidate], check=False).returncode:
            raise RuntimeError('Invalid release shell code.')
        backup = ROOT / 'backups' / ('update-' + datetime.datetime.now().strftime('%Y%m%d-%H%M%S-') + uuid.uuid4().hex[:8])
        backup.mkdir(parents=True, mode=0o700)
        if SELF.exists():
            shutil.copy2(SELF, backup / 'tunnel-extra.sh')
        aliases = (Path('/usr/local/bin/tuntunnel'), Path('/usr/local/bin/tunnel-extra'))
        for alias in aliases:
            if alias.exists() and not alias.is_symlink():
                shutil.copy2(alias, backup / alias.name)
        SELF.parent.mkdir(parents=True, exist_ok=True)
        # ponytail: stage beside destination so replacement stays atomic across filesystems.
        with tempfile.NamedTemporaryFile(dir=SELF.parent, delete=False) as staged:
            staged.write(script.encode())
            stage = Path(staged.name)
        try:
            stage.chmod(0o755)
            os.replace(stage, SELF)
        finally:
            stage.unlink(missing_ok=True)
        for alias in aliases:
            alias.parent.mkdir(parents=True, exist_ok=True)
            pending = alias.with_name(alias.name + '.update-' + uuid.uuid4().hex[:8])
            try:
                pending.symlink_to(SELF)
                os.replace(pending, alias)
            finally:
                pending.unlink(missing_ok=True)
    print(f'Updated to {tag}. Backup: {backup}')
    print('Configuration preserved; running tunnels were not restarted.')
    return True


def update_menu():
    while True:
        try:
            mode = choose('Update TunTunnel', [('latest', 'Latest version'), ('manual', 'Manual version')])
        except (Back, KeyboardInterrupt):
            return
        try:
            tag = prompt('Version (e.g. 2.8.1)', validator=release_version) if mode == 'manual' else None
        except (Back, KeyboardInterrupt):
            continue
        try:
            if update(tag):
                sys.stdout.flush()
                sys.stderr.flush()
                os.execlp('bash', 'bash', str(SELF))
        except (OSError, RuntimeError, ValueError, KeyError, zipfile.BadZipFile) as exc:
            if isinstance(exc, urllib.error.HTTPError) and exc.code == 404:
                print(f'Release files not found for {tag or "latest"}.', file=sys.stderr)
            else:
                print(f'Update failed: {exc}', file=sys.stderr)
        except KeyboardInterrupt:
            print('Update cancelled.', file=sys.stderr)
        return


def wizard():
    while True:
        show_system_header()
        t_cnt = len(all_tunnels())
        try:
            choice = choose('Main Menu', [
                ('bench', f'Find Best Tunnel Method  {B_SOFT}(Auto-Benchmark All Transports){C_RST}'),
                ('config', 'Install / Configure Tunnel'),
                ('spoof_test', f'Spoof Tunnel Test  {B_SOFT}(Feasibility & Best Route/IP){C_RST}'),
                ('network', f'Create Private Network  {B_SOFT}(GRE / GRETAP / VXLAN / IPIP){C_RST}'),
                ('manage', f'Tunnel Management  {B_SOFT}({t_cnt} configured){C_RST}'),
                ('update', 'Update TunTunnel'),
                ('uninstall', 'Uninstall'),
            ], allow_back=True, exit_label='Exit', allow_link=True)
        except Back:
            print(f'  {B_BRIGHT}Exiting TunTunnel.{C_RST}')
            return
        try:
            if isinstance(choice, tuple) and choice[0] == '__link__':
                join(argparse.Namespace(code=choice[1], side='abroad', role='auto', name=None, dry_run=False, yes=False))
            elif choice == 'bench':
                find_best_tunnel_wizard()
            elif choice == 'config':
                configure_tunnel_wizard()
            elif choice == 'spoof_test':
                spoof_test_wizard()
            elif choice == 'network':
                create_network_wizard()
            elif choice == 'manage':
                manage_tunnels_wizard()
            elif choice == 'update':
                update_menu()
            elif choice == 'uninstall':
                if uninstall():
                    return
        except (RuntimeError, ValueError, OSError) as exc:
            print(f'  {C_RED}Error: {exc}{C_RST}')


def manage(action, name=None):
    if action == 'list':
        status_table()
        return
    if action == 'status' and not name:
        status_table()
        return
    if action == 'health':
        health_check(name, fix=(os.geteuid() == 0))
        return
    if action == 'metrics':
        tunnel_metrics(name)
        return
    if action == 'restart-all':
        restart_all()
        return
    d = load(name)
    if action == 'code':
        if side_for(d, d.get('role', 'server')) == 'iran':
            print(setup_link(d))
        else:
            print('Setup link is issued on the Iran server only.')
    elif action == 'status':
        status_table(d['name'])
    elif action == 'test':
        link_test(d['name'])
    elif action == 'logs':
        p = run(['journalctl', '-u', unit_name(d['name']), '-n', '80', '--no-pager'], check=False)
        print(p.stdout or p.stderr)
    elif action in ('start', 'restart', 'stop'):
        root_required()
        if action in ('start', 'restart') and d['carrier'] != 'none':
            link_action(d, d.get('role', 'server'), up=True)
        run(['systemctl', action, unit_name(d['name'])])
        if (UNITS / unit_name(d['name'], adapter=True)).exists():
            run(['systemctl', action, unit_name(d['name'], adapter=True)], check=False)
        print(f"Tunnel {d['name']} {action.rstrip('e')}ed.")
    elif action == 'remove':
        root_required()
        backup = ROOT / 'backups' / (d['name'] + '-' + datetime.datetime.now().strftime('%Y%m%d-%H%M%S-%f'))
        backup.parent.mkdir(parents=True, exist_ok=True)
        shutil.copytree(ROOT / 'tunnels' / d['name'], backup)
        for u in (unit_name(d['name'], adapter=True), unit_name(d['name']), unit_name(d['name'], link=True)):
            if (UNITS / u).exists():
                shutil.copy2(UNITS / u, backup / u)
            run(['systemctl', 'disable', '--now', u], check=False)
            (UNITS / u).unlink(missing_ok=True)
        if d['carrier'] != 'none':
            link_action(d, d.get('role', 'server'), up=False)
        shutil.rmtree(ROOT / 'tunnels' / d['name'], ignore_errors=True)
        run(['systemctl', 'daemon-reload'], check=False)
        print(f"Tunnel {d['name']} removed. Backup retained: {backup}")


def parser():
    ap = argparse.ArgumentParser(prog='tuntunnel', description='Unified Multi-Engine Tunnel & Overlay Network Manager')
    sub = ap.add_subparsers(dest='command')
    sub.add_parser('uninstall', help='Back up and uninstall TunTunnel on this host')
    c = sub.add_parser('create', help='Create tunnel pair and connection code')
    c.add_argument('--name', default='main')
    c.add_argument('--profile', choices=list(CREATE_PROFILES))
    c.add_argument('--mode', choices=list(CREATE_PROFILES), help='Alias for --profile (e.g. --mode split-xhttp)')
    c.add_argument('--direction', default=None, choices=['direct', 'reverse'])
    c.add_argument('--side', default='iran', choices=['iran', 'abroad'])
    c.add_argument('--role', default='auto', choices=['auto', 'server', 'client'])
    c.add_argument('--iran-ip', required=True)
    c.add_argument('--abroad-ip', required=True)
    c.add_argument('--tunnel-port', type=lambda v: port(v, 'Tunnel port'), default=30443)
    c.add_argument('--maps', required=True, help='entry=target,entry=target')
    c.add_argument('--network', default='both', choices=['tcp', 'udp', 'both'])
    c.add_argument('--target', default='127.0.0.1')
    c.add_argument('--entry-bind', default='0.0.0.0')
    c.add_argument('--camouflage', help='host:443 TLS1.3 site for ShadowTLS/REALITY handshake (default www.microsoft.com:443)')
    c.add_argument('--pool', type=int, default=48)
    c.add_argument('--cdn', help='Native WebSocket CDN URL: wss://host/path; local reverse proxy required')
    c.add_argument('--carrier', default='none', choices=('none', *CARRIERS))
    c.add_argument('--mtu', type=int, help='Maximum overlay interface MTU')
    c.add_argument('--subnet', default='10.203.88.0/30')
    c.add_argument('--link-id', type=int, default=100)
    c.add_argument('--vxlan-port', type=lambda v: port(v, 'VXLAN port'), default=4789)
    c.add_argument('--proxy-protocol', default='off', choices=['off', 'v1', 'v2'], help='Optional Proxy Protocol header (off, v1, v2)')
    c.add_argument('--spoof-ips', help='Comma/space-separated IPv4 spoof list for spoof-wg')
    c.add_argument('--spoof-ip-file', help='Path to file with one IPv4 per line for spoof-wg')
    c.add_argument('--spoof-send', default='tcp', choices=list(SPOOF_TRANSPORTS))
    c.add_argument('--spoof-recv', default='udp', choices=list(SPOOF_TRANSPORTS))
    c.add_argument('--spoof-port', type=lambda v: port(v, 'Spoof source port'), default=443)
    c.add_argument('--xhttp-path', help='Custom XHTTP path for split-xhttp (auto-generated if omitted)')
    c.add_argument('--download-address', help='Direct download IP/domain for split-xhttp')
    c.add_argument('--download-tls-name', help='Download TLS SNI/CDN hostname for split-xhttp')
    c.add_argument('--download-port', type=lambda v: port(v, 'Download port'), help='Direct download port on Foreign for split-xhttp')
    c.add_argument('--split-uplink', choices=list(SPLIT_UPLINKS), help='Uplink mode for split-xhttp: reality (default), h2tls, or carrier')
    c.add_argument('--dry-run', action='store_true')
    c.add_argument('-y', '--yes', action='store_true')
    j = sub.add_parser('join', help='Join peer server using tuntunnel:// or TE1 connection code')
    j.add_argument('--code', required=True)
    j.add_argument('--side', default='abroad', choices=['iran', 'abroad'])
    j.add_argument('--role', default='auto', choices=['auto', 'server', 'client'])
    j.add_argument('--name')
    j.add_argument('--dry-run', action='store_true')
    j.add_argument('-y', '--yes', action='store_true')
    lk = sub.add_parser('link', help='Apply tuntunnel:// setup link (BackPack style)')
    lk.add_argument('subaction', choices=['apply'])
    lk.add_argument('code')
    lk.add_argument('--name')
    lk.add_argument('--side', default='abroad', choices=['iran', 'abroad'])
    lk.add_argument('--dry-run', action='store_true')
    ed = sub.add_parser('edit', help='Edit existing tunnel configuration')
    ed.add_argument('name')
    ed.add_argument('--profile', choices=list(PROFILES))
    ed.add_argument('--direction', choices=['direct', 'reverse'])
    ed.add_argument('--iran-ip')
    ed.add_argument('--abroad-ip')
    ed.add_argument('--tunnel-port', type=lambda v: port(v, 'Tunnel port'))
    ed.add_argument('--maps')
    ed.add_argument('--network', choices=['tcp', 'udp', 'both'])
    ed.add_argument('--pool', type=int)
    ed.add_argument('--target')
    ed.add_argument('--entry-bind')
    ed.add_argument('--proxy-protocol', choices=['off', 'v1', 'v2'])
    ed.add_argument('--dry-run', action='store_true')
    ar = sub.add_parser('auto-refresh', help='Configure periodic restart timer')
    ar.add_argument('--hours', type=int)
    ar.add_argument('--off', action='store_true')
    st = sub.add_parser('spoof-test', help='Test spoof feasibility and recommend best route and IPs')
    st.add_argument('--role', choices=['sender', 'receiver'], required=True)
    st.add_argument('--peer-ip', help='Foreign server IPv4 (sender mode)')
    st.add_argument('--port', type=lambda v: port(v, 'Spoof test port'), default=8090)
    st.add_argument('--control-port', type=lambda v: port(v, 'Control port'), default=18090)
    st.add_argument('--token', help='Pairing token printed on receiver')
    st.add_argument('--ips', help='Comma/space-separated IPv4 list')
    st.add_argument('--ip-file', help='Path to IPv4 list file')
    st.add_argument('--packet-count', type=int, default=10)
    st.add_argument('--max-loss', type=float, default=20.0)
    st.add_argument('--timeout', type=int, default=10)
    si = sub.add_parser('spoof-ips', help='Manage spoof IP list for a spoof-wg tunnel')
    si.add_argument('name')
    si.add_argument('action', nargs='?', default='list', choices=['list', 'add', 'remove', 'set', 'reset'])
    si.add_argument('ips', nargs='*')
    sh = sub.add_parser('share', help='Print VLESS+XHTTP client link with downloadSettings for split-xhttp')
    sh.add_argument('arg1', help='Tunnel name or client UUID (when only one split-xhttp tunnel exists)')
    sh.add_argument('arg2', nargs='?', help='Client UUID')
    for name in ('list', 'restart-all', 'update'):
        sub.add_parser(name)
    for name in ('status', 'health', 'metrics'):
        p = sub.add_parser(name)
        p.add_argument('name', nargs='?')
    for name in ('logs', 'start', 'restart', 'stop', 'remove', 'code', 'test'):
        p = sub.add_parser(name)
        p.add_argument('name')
    for name in ('link-up', 'link-down'):
        p = sub.add_parser(name)
        p.add_argument('name')
        p.add_argument('--role', choices=['server', 'client'])
    return ap


def main():
    args = parser().parse_args()
    if args.command == 'create':
        create(args)
    elif args.command == 'join':
        join(args)
    elif args.command == 'link':
        join(argparse.Namespace(code=args.code, side=args.side, role='auto', name=args.name, dry_run=args.dry_run, yes=True))
    elif args.command == 'edit':
        edit_tunnel(args.name, args)
    elif args.command == 'auto-refresh':
        auto_refresh(hours=args.hours, off=args.off)
    elif args.command == 'spoof-test':
        run_spoof_test(args.role, peer_ip=args.peer_ip, dst_port=args.port, control_port=args.control_port,
                       token=args.token, ips=args.ip_file or args.ips, packet_count=args.packet_count,
                       max_loss=args.max_loss, timeout=args.timeout)
    elif args.command == 'spoof-ips':
        spoof_ips_cmd(args.name, args.action, ' '.join(args.ips) if args.ips else None)
    elif args.command == 'share':
        if args.arg2:
            share_split_xhttp(args.arg1, args.arg2)
        else:
            matches = [t['name'] for t in all_tunnels() if PROFILES.get(t.get('profile'), {}).get('engine') == 'split-xhttp']
            if len(matches) != 1:
                raise ValueError('Usage: tuntunnel share <tunnel_name> <client_uuid>')
            share_split_xhttp(matches[0], args.arg1)
    elif args.command in ('link-up', 'link-down'):
        root_required()
        data = load(args.name)
        role = args.role or data.get('role', 'server')
        if data['carrier'] != 'none':
            link_action(data, role, args.command == 'link-up')
    elif args.command == 'uninstall':
        uninstall()
    elif args.command == 'update':
        if sys.stdin.isatty():
            update_menu()
            wizard()
        else:
            update()
    elif args.command:
        manage(args.command, getattr(args, 'name', None))
    else:
        wizard()


if __name__ == '__main__':
    os.umask(0o077)
    try:
        os.fstat(3)
        os.dup2(3, 0)
        sys.stdin = os.fdopen(0, 'r', closefd=False)
    except OSError:
        pass
    try:
        main()
    except KeyboardInterrupt:
        print('\nCancelled.', file=sys.stderr)
        sys.exit(130)
    except (ValueError, RuntimeError, OSError, KeyError, subprocess.TimeoutExpired) as exc:
        print(str(exc) if isinstance(exc, (ValueError, RuntimeError)) else 'Execution error; check network, files, and service logs.', file=sys.stderr)
        sys.exit(1)
__TUNNEL_EXTRA_PY__
