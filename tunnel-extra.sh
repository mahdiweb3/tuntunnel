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
