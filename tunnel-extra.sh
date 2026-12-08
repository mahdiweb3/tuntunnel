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
from io import BytesIO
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

VERSION = '3.0.2.5'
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
       for t in ('tcp', 'tcpraw', 'tcpmux', 'ws', 'wss', 'wsmux', 'wssmux', 'httpmux', 'httpsmux', 'quantum')},
    **{'tt-reverse-' + t: dict(engine='tuntunnel-core', transport=t, direction='reverse')
       for t in ('tcp', 'tcpraw', 'tcpmux', 'ws', 'wss', 'wsmux', 'wssmux', 'httpmux', 'httpsmux', 'quantum')},
    'tt-pcap': dict(engine='kariz', transport='paqet', raw=True, notrack=True, direction='direct'),
    'tt-reverse-pcap': dict(engine='kariz', transport='paqet', raw=True, notrack=True, direction='reverse'),
    'tt-tun': dict(engine='tuntunnel-core', transport='tun', raw=True, direction='direct'),
    'tt-reverse-tun': dict(engine='tuntunnel-core', transport='tun', raw=True, direction='reverse'),
}
CREATE_PROFILES = {
    name: p for name, p in PROFILES.items()
    if not (p['engine'] in ('backhaul', 'backpack', 'kariz') and
            p['transport'] in ('tcp', 'tcpraw', 'tcpmux', 'ws', 'wsmux', 'wss', 'wssmux'))
}
GOST_DTLS_PIN = 'v3.2.6'  # gost 3.3.x DTLS dialer fails (pre-connected WriteTo); 3.2.6 verified
# reverse-only engines: direct mode = engine dialled Iran->abroad + tuntunnel-core reverse bridge on top
CORE_WRAPPED = ('backhaul', 'rathole', 'backpack')
# Same knobs/values the benchmark tests per objective (bench.py OBJECTIVES); `--tune` applies the winner's set.
TUNES = {
    'gaming': dict(mux=4, tick=10, window=512, fec=3, pad_max=0, quantum_size=4096, quantum_flush_ms=0),
    'ultra-speed': dict(mux=16, tick=20, window=4096, fec=0, pad_max=32, quantum_size=65536, quantum_flush_ms=2),
    'balance-speed': dict(mux=8, tick=30, window=2048, fec=3, pad_max=64, quantum_size=16384, quantum_flush_ms=1),
    'balance': dict(mux=2, tick=50, window=256, fec=0, pad_max=32, quantum_size=8192, quantum_flush_ms=1),
}


def tune(d):
    return TUNES.get(d.get('tune'), {})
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
    if not isinstance(d.get('name'), str) or name_ok(d['name']) != d['name']:
        raise ValueError('Connection name must use canonical lowercase syntax.')
    for key in ('iran_ip', 'abroad_ip', 'target', 'entry_bind'):
        ipaddress.ip_address(str(d.get(key, '')))
    port(d.get('port', 0), 'Tunnel port')
    port(d.get('adapter_port', d.get('port', 30443) + 1), 'Adapter port')
    port(d.get('vxlan_port', 4789), 'VXLAN port')
    if not 1 <= int(d.get('pool', 48)) <= 256:
        raise ValueError('Pool size must be between 1 and 256.')
    if d.get('tune') not in (None, *TUNES):
        raise ValueError('Tune must be one of: ' + ', '.join(TUNES))
    rh = d.get('restart_hours', 0)
    if type(rh) is not int or not 0 <= rh <= 168:
        raise ValueError('Auto-restart hours must be 0 (off) or between 1 and 168.')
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
        if rh:
            raise ValueError('Native IPIP has no daemon to restart.')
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
    if p.get('transport') == 'tun':
        if d.get('tun_encap', 'tcpraw') not in ('tcpraw', 'ipx-icmp'):
            raise ValueError('tun_encap must be tcpraw or ipx-icmp.')
        if d.get('tun_encap') == 'ipx-icmp' and (':' in d['iran_ip'] or ':' in d['abroad_ip']):
            raise ValueError('ipx-icmp requires IPv4 endpoints.')
        if d['iran_ip'] == d['abroad_ip'] or ipaddress.ip_address(d['iran_ip']).is_loopback or ipaddress.ip_address(d['abroad_ip']).is_loopback:
            raise ValueError('tt-tun requires two distinct non-loopback endpoints.')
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
            outbound['multiplex'] = dict(enabled=True, protocol=p['mux'], max_connections=tune(d).get('mux', d['pool']),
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
            stream['kcpSettings'] = dict(mtu=1350, tti=tune(d).get('tick', 20), uplinkCapacity=100, downlinkCapacity=100,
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
                           log_level='warn', nodelay=True, keepalive=60, mux_con=tune(d).get('mux', 8), mux_version=2, mux_framesize=32768,
                           mux_recievebuffer=16777216, mux_streambuffer=1048576)
            else:
                cfg = dict(role='server', transport=transport, token=d['secret'], bind_addr=endpoint(listen, d['port']),
                           skip_optz=True, log_level='warn', nodelay=True, keepalive=60,
                           mux_con=tune(d).get('mux', 8), mux_version=2, mux_framesize=32768, mux_recievebuffer=16777216, mux_streambuffer=1048576,
                           channel_size=2048, heartbeat=20, web_port=0)
        else:
            if role == 'server':
                cfg = dict(role='server', transport=transport, token=d['secret'], bind_addr=endpoint(listen, d['port']),
                           ports=mappings, accept_udp=has_udp, skip_optz=True, log_level='warn', nodelay=True, keepalive=60,
                           mux_con=tune(d).get('mux', 8), mux_version=2, mux_framesize=32768, mux_recievebuffer=16777216, mux_streambuffer=1048576,
                           channel_size=2048, heartbeat=20, web_port=0)
            else:
                cfg = dict(role='client', transport=transport, token=d['secret'], remote_addr=endpoint(remote, d['port']),
                           connection_pool=max(1, min(d['pool'], 32)), retry_interval=1, dial_timeout=5, skip_optz=True,
                           log_level='warn', nodelay=True, keepalive=60, mux_con=tune(d).get('mux', 8), mux_version=2, mux_framesize=32768,
                           mux_recievebuffer=16777216, mux_streambuffer=1048576)
            if transport == 'stealth':
                local_ip = abroad if direction == 'reverse' else iran
                cfg['local_addr'] = '127.0.0.1' if ipaddress.ip_address(remote).is_loopback else local_ip
        if transport in ('kcp', 'pck', 'xdi'):
            t = tune(d)
            fec = t.get('fec', 3)
            cfg.update(kcp_mtu=1200, kcp_interval=t.get('tick', 20), kcp_resend=2, kcp_nodelay=1, kcp_nocongestion=0,
                       kcp_sndwnd=t.get('window', 2048), kcp_rcvwnd=t.get('window', 2048), kcp_acknodelay=True,
                       kcp_datashards=10 if fec else 0, kcp_parityshards=fec)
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
        if tr == 'tun':
            hosts = ipaddress.ip_network(d.get('subnet', '10.203.88.0/30'), strict=False).hosts()
            iran_tun, abroad_tun = str(next(hosts)), str(next(hosts))
            is_iran = side_for(d, role) == 'iran'
            tcfg = dict(
                mode='tun', transport=d.get('tun_encap', 'tcpraw'), token=token,
                tun_name=f"tt-{d['name'][:11]}",
                tun_local=iran_tun if is_iran else abroad_tun,
                tun_remote=abroad_tun if is_iran else iran_tun,
                tun_mtu=int(d.get('mtu', 1420)),
                heartbeat_sec=15, idle_timeout_sec=90, maps=[],
            )
            if role == 'server':
                tcfg.update(listen=endpoint(listen, d['port']), connect=False)
            else:
                tcfg.update(peer=endpoint(remote, d['port']), connect=True)
            return tcfg
        t = tune(d)
        is_mux = ('mux' in tr) or (tr == 'quantum')
        pool = d.get('pool', 16) if is_mux else 0
        pp_kw = {'proxy_protocol': d['proxy_protocol']} if d.get('proxy_protocol', 'off') != 'off' else {}
        if d.get('cdn'):
            ws_path = cdn_url(d['cdn']).path
            if role == 'server':
                return dict(listen=endpoint('127.0.0.1', d['port']), connect=False, mode=direction,
                            transport='wsmux' if 'mux' in tr else 'ws', ws_path=ws_path,
                            pool=pool, token=token, maps=maps, **pp_kw)
            return dict(peer=endpoint(remote, d['port']), connect=True, mode=direction, transport=tr,
                        cdn=d['cdn'], ws_path=ws_path, pool=pool, token=token, maps=maps, **pp_kw)
        extra_kw = {}
        if tr in ('httpmux', 'httpsmux'):
            extra_kw.update(
                mimic_domain=d.get('mimic_domain', 'www.cloudflare.com'),
                mimic_path=d.get('mimic_path', '/cdn-cgi/trace'),
                mimic_cookie=d.get('mimic_cookie', ''),
                pad_min=8 if t.get('pad_max', 32) > 0 else 0,
                pad_max=t.get('pad_max', 32),
            )
        if tr == 'quantum':
            extra_kw.update(
                quantum_size=t.get('quantum_size', 16384),
                quantum_flush_ms=t.get('quantum_flush_ms', 1),
            )
        secure_tr = tr in ('wss', 'wssmux', 'httpsmux', 'quantum')
        if role == 'server':
            cfg = dict(listen=endpoint(listen, d['port']), connect=False, mode=direction, transport=tr, pool=pool, token=token, maps=maps, **pp_kw, **extra_kw)
            if secure_tr:
                cfg['cert'], cfg['key'] = cert, key
            return cfg
        cfg = dict(peer=endpoint(remote, d['port']), connect=True, mode=direction, transport=tr, pool=pool, token=token, maps=maps, **pp_kw, **extra_kw)
        if secure_tr:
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
    if engine == 'tuntunnel-core' and p['transport'] == 'tun':
        items = [dict(engine='tuntunnel-core', name=f'{role}.json', config=make_config(d, role, directory))]
        if pp != 'off' and side_for(d, role) == 'iran':
            hosts = ipaddress.ip_network(d.get('subnet', '10.203.88.0/30'), strict=False).hosts()
            next(hosts)
            abroad_tun = str(next(hosts))
            pp_maps = [dict(entry=endpoint(d['entry_bind'], m['entry']), target=endpoint(abroad_tun, m['target']), network=m['network']) for m in d['maps']]
            items.append(dict(engine='tuntunnel-core', name='pp.json', config=dict(mode='pp', proxy_protocol=pp, maps=pp_maps)))
        return items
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
    return [create_cmd, ['ip', 'addr', 'replace', f'{addr}/{prefix}', 'dev', dev],
            ['ip', 'link', 'set', dev, 'mtu', str(int(d.get('mtu', mtu))), 'txqueuelen', '10000', 'up']]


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


def core_binary(require_cdn=False, require_udp=False, require_pp=False, require_split_xhttp=False, require_extra=False):
    """tuntunnel-core: local build first, else the checksummed asset of this tuntunnel release."""
    arch = {'x86_64': 'amd64', 'aarch64': 'arm64'}.get(platform.machine())
    if not arch:
        raise RuntimeError('Unsupported CPU architecture.')
    flags = [flag for required, flag in ((require_cdn, '-cdn-support'), (require_udp, '-udp-support'),
                                         (require_pp, '-proxy-protocol-support'),
                                         (require_split_xhttp, '-split-xhttp-support'),
                                         (require_extra, '-extra-transports-support')) if required]
    def supported(path):
        return path.is_file() and os.access(path, os.X_OK) and all(
            run([str(path), flag], check=False, timeout=5).returncode == 0 for flag in flags)
    suffix = ('-cdn' if require_cdn else '') + ('-udp' if require_udp else '') + ('-pp' if require_pp else '') + ('-split' if require_split_xhttp else '') + ('-ext' if require_extra else '')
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
                                 require_split_xhttp=item['config'].get('mode') in ('split-xhttp-iran', 'split-xhttp-exit'),
                                 require_extra=item['config'].get('mode') == 'tun' or item['config'].get('transport') in ('httpmux', 'httpsmux', 'quantum', 'ipx-icmp'))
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
    if PROFILES[d['profile']].get('notrack'):
        pt = int(d['port'])
        tag = f"tt-{d['name']}"
        in_f, out_f = ('--dport', '--sport') if role == 'server' else ('--sport', '--dport')
        hardening += (
            f"ExecStartPre=-/sbin/iptables -t raw -A PREROUTING -p tcp {in_f} {pt} -m comment --comment {tag} -j NOTRACK\n"
            f"ExecStartPre=-/sbin/iptables -t raw -A OUTPUT -p tcp {out_f} {pt} -m comment --comment {tag} -j NOTRACK\n"
            f"ExecStopPost=-/sbin/iptables -t raw -D PREROUTING -p tcp {in_f} {pt} -m comment --comment {tag} -j NOTRACK\n"
            f"ExecStopPost=-/sbin/iptables -t raw -D OUTPUT -p tcp {out_f} {pt} -m comment --comment {tag} -j NOTRACK\n"
        )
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
{f"RuntimeMaxSec={int(d['restart_hours'])}h" + chr(10) if int(d.get('restart_hours') or 0) > 0 else ""}LimitNOFILE=1048576
# ponytail: soft GC target for Go engines (ignored by Rust ones); stops idle heap creep without hard OOM kills.
Environment=GOMEMLIMIT=384MiB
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
Environment=GOMEMLIMIT=256MiB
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


def show(d, role, status='active', *, include_link=True):
    iran, abroad = addresses(d)
    direction = d.get('direction', 'direct')
    here_side = side_for(d, role)
    print(f"\nTunnel: {d['name']} | Profile: {d['profile']} ({PROFILES[d['profile']]['engine']}) | Direction: {direction} | Role: {role}")
    pp_txt = f" | Proxy Protocol: {d['proxy_protocol']}" if d.get('proxy_protocol', 'off') != 'off' else ''
    rh_txt = f" | Auto-Restart: every {int(d['restart_hours'])}h" if int(d.get('restart_hours') or 0) > 0 else ''
    print(f"Servers: Iran {d['iran_ip']} <-> Abroad {d['abroad_ip']}")
    tune_txt = f" | Tune: {d['tune']}" if d.get('tune') else ''
    print(f"Carrier: {d['carrier']} | Endpoints: {iran} <-> {abroad}:{d['port']} | Pool: {d.get('pool', 48)}{tune_txt}{pp_txt}{rh_txt}")
    if PROFILES[d['profile']]['engine'] == 'spoof':
        print(f"Spoof: send={d.get('spoof_send', 'tcp')} recv={d.get('spoof_recv', 'udp')} src_port={d.get('spoof_port', 443)} | IPs: {len(d.get('spoof_ips', []))}")
    if PROFILES[d['profile']]['engine'] == 'split-xhttp':
        print(f"Split-XHTTP: path={d.get('xhttp_path')} | uplink={d.get('split_uplink', 'reality')} | download={d.get('download_address')}:{d.get('download_port')} (SNI: {d.get('download_tls_name') or d.get('download_address')})")
        print(f"Client link: tuntunnel share {d['name']} <CLIENT_UUID>")
    for m in d['maps']:
        print(f"Forward: {d['entry_bind']}:{m['entry']} -> {d['target']}:{m['target']} ({m['network']})")
    print(f'Service: {unit_name(d["name"])} ({status})')
    if not include_link:
        return
    if here_side == 'iran':
        print('\nForeign setup link (contains credentials; share privately):\n' + setup_link(d))
    else:
        print('\nForeign configuration ready. No setup link here; paste the Iran link on this server.')


def restart_interval(value):
    hours = int(value)
    if not 0 <= hours <= 168:
        raise ValueError('Enter 0 (off) or 1-168 hours.')
    return hours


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
    for field in ('entry_bind', 'target', 'server_name', 'camouflage', 'cdn', 'pool', 'tune', 'mtu', 'link_id', 'vxlan_port',
                  'adapter_port', 'iran_private', 'abroad_private', 'proxy_protocol',
                  'mimic_domain', 'mimic_path', 'mimic_cookie', 'tun_encap', 'restart_hours'):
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
    print(f"Network: {data['carrier']} | Servers: Iran {data['iran_ip']} <-> Abroad {data['abroad_ip']}")
    if data['carrier'] != 'none':
        print('Private endpoints: ' + ' <-> '.join(addresses(data)))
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


def prompt(label, default=None, validator=None, allow_back=True, *, zero_is_value=False):
    suffix = f' {B_SOFT}[{default}]{C_RST}' if default not in (None, '') else ''
    while True:
        try:
            raw = input(f'  {B_BRIGHT}• {label}{C_RST}{suffix}{B_BRIGHT}:{C_RST} ').strip()
        except EOFError:
            if default not in (None, ''):
                raw = str(default)
            else:
                raise Back()
        if allow_back and (raw.lower() in ('b', 'back') or (raw == '0' and not zero_is_value)):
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
        valid_keys.setdefault(str(k).lower(), k)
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


def saved_benchmarks(limit=3, directory=None):
    """Return up to `limit` newest saved benchmark text reports from ~/tuntunnel (/root/tuntunnel)."""
    rdir = Path(directory or os.environ.get('TT_REPORT_DIR') or (Path.home() / 'tuntunnel')).expanduser()
    if not rdir.is_dir():
        return []
    files = sorted(rdir.glob('benchmark-*.txt'), key=lambda p: (p.stat().st_mtime_ns, p.name), reverse=True)[:limit]
    out = []
    for p in files:
        try:
            lines = p.read_text(encoding='utf-8', errors='replace').splitlines()
        except OSError:
            continue
        meta = ''
        for ln in lines[:4]:
            if 'Profile:' in ln:
                meta = ln.strip('│ ').strip()
                break
        stamp = ''
        for ln in lines[:2]:
            if '·' in ln:
                stamp = ln.split('·', 1)[1].strip('│ ').strip()
                break
        label = f"{stamp} — {meta}" if (stamp and meta) else (meta or p.name)
        out.append((p, label[:90]))
    return out


def _run_benchmark_engine():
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


def parse_saved_setups(text, *, tested=False):
    """Extract up to 4 `tuntunnel create ...` setup entries from a saved benchmark text report."""
    out = []
    for ln in (text or '').splitlines():
        s = ln.strip()
        if tested:
            s = s.removeprefix('Tested: ')
        if s.startswith('tuntunnel create '):
            try:
                argv = shlex.split(s)[2:]
                allowed = {'--profile', '--iran-ip', '--abroad-ip', '--maps', '--tune', '--pool', '--direction'}
                if argv and argv[-1] == '-y':
                    argv.pop()
                if len(argv) % 2 or not set(argv[::2]) <= allowed:
                    continue
                ns = parser().parse_args(['create', *argv])
                if not ns.profile or not ns.iran_ip or not ns.abroad_ip:
                    continue
            except (ValueError, SystemExit):
                continue
            out.append((ns.profile, ns, s))
            if not tested and len(out) == 4:
                break
    return out


def configure_from_benchmark(text):
    """Let user pick and configure one of the top 4 benchmark transports right from the table view."""
    setups = parse_saved_setups(text)
    if not setups:
        try:
            input('Press Enter to return to benchmark menu...')
        except (EOFError, KeyboardInterrupt):
            pass
        return
    opts = [(str(i), f"Configure #{i}: {pid}  (tune={ns.tune or 'default'}, pool={ns.pool})")
            for i, (pid, ns, _) in enumerate(setups, 1)]
    opts.append(('back', 'Back to Benchmark Menu'))
    try:
        pick = choose('Quick-Setup Top Transport (Iran server)', opts)
    except Back:
        return
    if pick == 'back':
        return
    pid, ns, _ = setups[int(pick) - 1]
    default_name = re.sub(r'[^a-z0-9-]+', '-', pid.lower()).strip('-')[:18] or 'tunnel'
    try:
        ns.name = prompt('Tunnel name', default_name, validator=name_ok)
        ns.tunnel_port = port(prompt('Tunnel port', str(ns.tunnel_port or 30443), validator=lambda v: port(v, 'Tunnel port')), 'Tunnel port')
        ns.maps = prompt('Port mappings (entry=target, comma-separated)', ns.maps or '443=443',
                         validator=lambda v: v if parse_maps(v, ns.network or 'both') else v)
        if PROFILES[pid]['engine'] != 'native':
            ns.restart_hours = prompt('Auto-restart every N hours on both servers (0 = off, 1-168)', '0',
                                      validator=restart_interval, zero_is_value=True)
    except Back:
        return
    ns.side = 'iran'
    ns.yes = False
    create(ns)


def find_best_tunnel_wizard():
    while True:
        saved = saved_benchmarks(limit=3)
        if not saved:
            _run_benchmark_engine()
            after = saved_benchmarks(limit=3)
            if after:
                configure_from_benchmark(after[0][0].read_text(encoding='utf-8', errors='replace'))
            return
        options = [('new', 'Run New Benchmark')] + [(str(i), f'Saved #{i}: {lbl}') for i, (_, lbl) in enumerate(saved, 1)]
        try:
            pick = choose('Benchmark — New or View Saved Results (last 3)', options)
        except Back:
            return
        if pick == 'new':
            before = {p.name for p, _ in saved}
            _run_benchmark_engine()
            after = saved_benchmarks(limit=3)
            if after and after[0][0].name not in before:
                configure_from_benchmark(after[0][0].read_text(encoding='utf-8', errors='replace'))
            continue
        path = saved[int(pick) - 1][0]
        body = path.read_text(encoding='utf-8', errors='replace')
        print('\n' + body.split('\nONE-COMMAND SETUP', 1)[0].rstrip() + '\n')
        configure_from_benchmark(body)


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
                    carrier = choose(f"Private Overlay Carrier ({state['iran_ip']} <-> {state['abroad_ip']})", [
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
                restart_hours = 0
                if profile['engine'] != 'native':
                    restart_hours = prompt('Auto-restart every N hours on both servers (0 = off, 1-168)', str(state.get('restart_hours', 0)), validator=restart_interval, zero_is_value=True)
                state['restart_hours'] = restart_hours
                create(argparse.Namespace(
                    name=state['name'], profile=state['profile'], direction=state['direction'],
                    iran_ip=state['iran_ip'], abroad_ip=state['abroad_ip'], tunnel_port=state['tunnel_port'],
                    maps=state['raw_maps'], network=state['network'], target='127.0.0.1', entry_bind='0.0.0.0',
                    pool=48, carrier=state['carrier'], subnet=subnet, link_id=link_id, vxlan_port=vxlan_port, cdn=cdn,
                    proxy_protocol=pp, restart_hours=restart_hours, spoof_ips=spoof_ips, spoof_ip_file=None,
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


def network_data(rec):
    return new_pair(rec['name'], 'tcp-tls', rec['iran_ip'], rec['abroad_ip'], 30443,
                    [{'entry': 443, 'target': 443, 'network': 'tcp'}], carrier=rec['carrier'],
                    subnet=rec['subnet'], link_id=rec['link_id'], vxlan_port=rec.get('vxlan_port', 4789))


def network_unit(name):
    # ponytail: distinct prefix; a tunnel literally named "net-X" would share it, name_ok makes that rare
    return UNITS / f'tunnel-extra-net-{name}.service'


def net_link(name, up):
    rec = next((r for r in saved_networks() if r['name'] == name), None)
    if not rec or rec.get('side') not in ('iran', 'abroad'):
        raise ValueError('Network not found (or created by an older version without boot persistence).')
    data = network_data(rec)
    link_action(data, 'server' if side_for(data, 'server') == rec['side'] else 'client', up=up)


def list_networks():
    records = saved_networks()
    print('\nNetworks Created by TunTunnel (this host)')
    print(f'{"Name":<18} {"Type":<7} {"Interface":<14} {"Servers":<35} {"Subnet":<18} Status')
    for data in records:
        status = run(['ip', 'link', 'show', 'dev', device(data)], check=False)
        srv = f'{data.get("iran_ip", "?")} <-> {data.get("abroad_ip", "?")}'
        print(f'{data["name"]:<18} {data["carrier"].upper():<7} {device(data):<14} {srv:<35} {data["subnet"]:<18} {"Present" if status.returncode == 0 else "Missing"}')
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
    unit = network_unit(name)
    if unit.exists():
        run(['systemctl', 'disable', '--now', unit.name], check=False)
        unit.unlink()
        run(['systemctl', 'daemon-reload'], check=False)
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
                print(f"\nNetwork: {data['carrier']} | Servers: Iran {data['iran_ip']} <-> Abroad {data['abroad_ip']}")
                print('Private endpoints: ' + ' <-> '.join(addresses(data)))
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
                        saved['side'] = state['side']
                        link_action(data, role, up=True)
                        try:
                            write(record, json.dumps(saved, indent=2))
                            install_manager()
                            # survive reboot: interfaces are not persistent on their own
                            write(network_unit(data['name']), f'''[Unit]
Description=Tunnel Extra Network {data['name']}
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart={SELF} net-up {shlex.quote(data['name'])}
ExecStop={SELF} net-down {shlex.quote(data['name'])}

[Install]
WantedBy=multi-user.target
''', 0o644)
                            run(['systemctl', 'daemon-reload'])
                            run(['systemctl', 'enable', network_unit(data['name']).name])
                        except (OSError, RuntimeError):
                            network_unit(data['name']).unlink(missing_ok=True)
                            record.unlink(missing_ok=True)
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
    if args is not None and any(getattr(args, k, None) is not None for k in ('profile', 'direction', 'tunnel_port', 'maps', 'network', 'pool', 'tune', 'restart_hours', 'iran_ip', 'abroad_ip', 'target', 'entry_bind', 'proxy_protocol')):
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
        if getattr(args, 'tune', None):
            d['tune'] = args.tune
        if getattr(args, 'restart_hours', None) is not None:
            d['restart_hours'] = int(args.restart_hours)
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
        original = d.copy()
        while True:
            cur_maps = ','.join(f"{m['entry']}={m['target']}" for m in d['maps'])
            cur_net = d['maps'][0].get('network', 'both') if d['maps'] else 'both'
            non_native = PROFILES[d['profile']]['engine'] != 'native'
            e_opts = [
                ('ports', f"Forwarded Ports & Protocol ({cur_maps} | {cur_net})"),
                ('tport', f"Tunnel Port ({d['port']})"),
                ('profile', f"Transport Method ({d['profile']})"),
                ('direction', f"Direction ({d.get('direction', 'reverse')})"),
                ('ips', f"Server IPs ({d['iran_ip']} <-> {d['abroad_ip']})"),
                ('pool', f"Connection Pool ({d.get('pool', 48)})"),
            ]
            if non_native and cur_net != 'udp':
                e_opts.append(('pp', f"Proxy Protocol ({d.get('proxy_protocol', 'off')})"))
            if non_native:
                e_opts.append(('restart_hours', f"Auto-Restart ({int(d.get('restart_hours') or 0)}h; 0 = off)"))
            e_opts.append(('save', 'Save & Apply Changes' + (' *' if d != original else '')))
            try:
                field = choose(f"Edit Tunnel: {name}", e_opts, exit_label='Cancel')
            except Back:
                return
            try:
                if field == 'save':
                    if d == original:
                        print('No changes made.')
                        return
                    used = {d['port']} | {m[k] for m in d['maps'] for k in ('entry', 'target')}
                    candidate = dict(d, adapter_port=next_free_port(d['port'], used)) if d.get('adapter_port') in used else d
                    validate(candidate)
                    d = candidate
                    break
                elif field == 'ports':
                    net = choose('Forwarded Protocol', [('both', 'TCP + UDP'), ('tcp', 'TCP only'), ('udp', 'UDP only')], default=cur_net)
                    maps_raw = prompt('Port Mappings (entry=target, comma-separated)', cur_maps, validator=lambda v: v if parse_maps(v, net) else v)
                    d['maps'] = parse_maps(maps_raw, net)
                    if net == 'udp':
                        d['proxy_protocol'] = 'off'
                elif field == 'tport':
                    d['port'] = prompt('Tunnel Port', str(d['port']), validator=lambda v: port(v, 'Tunnel port'))
                elif field == 'profile':
                    d['profile'] = choose('Select Transport Method', [(k, f"{k:18} ({v['engine']})") for k, v in CREATE_PROFILES.items()], default=d['profile'])
                    if PROFILES[d['profile']]['engine'] == 'native':
                        d['proxy_protocol'] = 'off'
                elif field == 'direction':
                    d['direction'] = choose('Tunnel Direction', [('reverse', 'Reverse Tunnel'), ('direct', 'Direct Tunnel')], default=d.get('direction', 'reverse'))
                elif field == 'ips':
                    iran_ip = prompt('Iran Server IP', d['iran_ip'], validator=valid_ip)
                    abroad_ip = prompt('Foreign Server IP', d['abroad_ip'], validator=valid_ip)
                    d.update(iran_ip=iran_ip, abroad_ip=abroad_ip)
                elif field == 'pool':
                    d['pool'] = prompt('Connection Pool (1-256)', str(d.get('pool', 48)), validator=valid_pool)
                elif field == 'pp':
                    d['proxy_protocol'] = choose('Proxy Protocol', [('off', 'Off'), ('v2', 'Proxy Protocol v2'), ('v1', 'Proxy Protocol v1')], default=d.get('proxy_protocol', 'off'))
                elif field == 'restart_hours':
                    d['restart_hours'] = prompt('Auto-restart every N hours (0 = off, 1-168)', str(int(d.get('restart_hours') or 0)), validator=restart_interval, zero_is_value=True)
            except Back:
                continue
            except ValueError as exc:
                print(f'Invalid settings: {exc}')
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


def existing_overlay_ends(d, kind, expected):
    # ponytail: check the currently routed interface, not arbitrary matching /30s.
    iran = side_for(d, d.get('role', 'server')) == 'iran'
    local, remote = expected if iran else expected[::-1]
    try:
        route, = json.loads(run(['ip', '-j', 'route', 'get', str(remote), 'from', str(local)]).stdout)
        link, = json.loads(run(['ip', '-j', '-d', 'link', 'show', 'dev', route['dev']]).stdout)
        info = link['linkinfo']
        if info['info_kind'] != kind:
            return ()
        data = info['info_data']
        ends = tuple(ipaddress.ip_address(data[k]) for k in ('local', 'remote'))
    except (OSError, ValueError, RuntimeError, subprocess.TimeoutExpired, KeyError):
        return ()
    return ends if iran else ends[::-1]


def matching_benchmark_for_tunnel(d, directory=None, *, purpose=None):
    """Use only a benchmark of the same ordered server pair and data path."""
    def pair(values):
        return tuple(ipaddress.ip_address(v) for v in values)

    carrier = d.get('carrier', 'none')
    try:
        servers = pair((d['iran_ip'], d['abroad_ip']))
        expected = servers if carrier == 'none' else pair(addresses(d))
    except (ValueError, KeyError, TypeError):
        return None
    for p, _ in saved_benchmarks(limit=3, directory=directory):
        try:
            body = p.read_text(encoding='utf-8', errors='replace')
            info = re.search(r'^Network: (\S+) \| Servers: (.*?) \| Test IPs: (\S+) <-> (\S+)$', body, re.M)
            if info:
                kind, outer, *inner = info.groups()
                if pair(inner) != expected:
                    continue
                outer = pair(outer.split(' <-> '))
                if carrier != 'none':
                    if kind != carrier or outer != servers:
                        continue
                elif outer != servers and outer != existing_overlay_ends(d, kind, expected):
                    continue
            else:
                # Legacy reports have no outer endpoints; only accept global direct IPs.
                path = re.search(r'Path:\s*([^\s|]+)\s*<->\s*([^\s|]+)', body)
                if carrier != 'none' or not all(ip.is_global for ip in servers) or not path or pair(path.groups()) != servers:
                    continue
            setups = [item for item in parse_saved_setups(body, tested=purpose is not None)
                      if pair((item[1].iran_ip, item[1].abroad_ip)) == expected]
        except (OSError, ValueError):
            continue
        if purpose == 'optimize':
            setups = [item for item in setups if item[0] == d['profile']
                      and (item[1].direction or profile_direction(item[0])) == direction_for(d)]
        elif purpose == 'switch':
            setups = compatible_transports(d, setups)[:4]
        if setups:
            return p, setups
    return None


def optimize_tunnel_wizard(tname, matched=None):
    """Apply optimal tested parameters (--tune + pool) to an existing tunnel without changing its transport."""
    d = load(tname)
    if PROFILES[d['profile']]['engine'] == 'native':
        print('Native IPIP has no tune or connection pool to optimize.')
        return
    tested = next((ns for pid, ns, _ in matched[1]
                   if pid == d['profile'] and (ns.direction or profile_direction(pid)) == direction_for(d)), None) if matched else None
    default_tune = (tested.tune if tested else None) or d.get('tune') or 'balance-speed'
    goal = choose(f"Optimize '{tname}' ({d['profile']}) — Select Profile", [
        (key, key.replace('-', ' ').title() + (' [benchmark-tested]' if tested and tested.tune == key else ' [preset]'))
        for key in TUNES
    ], default=default_tune)
    measured = tested and tested.tune == goal
    best_pool = tested.pool if measured else d.get('pool', 48)
    print('Benchmark-tested on this path.' if measured else 'Preset only; no matching measurements for this goal.')
    if (goal, best_pool) == (d.get('tune'), d.get('pool', 48)):
        print('Tunnel already uses these settings.')
        return
    if not confirm_tunnel_change(d, f"Apply tune={goal}, pool={best_pool} to '{tname}'"):
        return
    edit_tunnel(tname, argparse.Namespace(tune=goal, pool=best_pool, dry_run=False))


def confirm_tunnel_change(d, message):
    if side_for(d, d.get('role', 'server')) != 'iran':
        print('Run this action on Iran, then apply its updated setup link on Abroad.')
        return False
    return prompt(f'{message}? Restarts local tunnel; apply the new link promptly on Abroad. [y/N]', 'n').lower() in ('y', 'yes')


def compatible_transports(d, setups):
    allowed = []
    for pid, ns, cmd in setups:
        if pid not in PROFILES:
            continue
        candidate = dict(d, profile=pid, direction=ns.direction or profile_direction(pid), tune=ns.tune, pool=ns.pool)
        try:
            validate(candidate)
        except ValueError:
            continue
        allowed.append((pid, ns, cmd))
    return allowed


def switch_best_transport_wizard(tname, matched):
    """Switch existing tunnel to a top-ranked transport from a benchmark verified on the same two servers."""
    d = load(tname)
    path, setups = matched
    opts = [(str(i), f"#{i}: {pid}  (tune={ns.tune or 'balance-speed'}, pool={ns.pool})"
             + (' [current]' if pid == d['profile'] else ''))
            for i, (pid, ns, _) in enumerate(setups, 1)]
    pick = choose(f"Switch '{tname}' — Best Transports from {path.name}", opts)
    pid, ns, _ = setups[int(pick) - 1]
    if pid == d['profile'] and (ns.direction or profile_direction(pid)) == direction_for(d) and ns.tune == d.get('tune') and ns.pool == d.get('pool'):
        print(f"Tunnel '{tname}' already uses {pid} with the same parameters.")
        return
    new_dir = ns.direction or profile_direction(pid)
    if not compatible_transports(d, [(pid, ns, '')]):
        print('This transport is incompatible with the current tunnel settings.')
        return
    if not confirm_tunnel_change(d, f"Switch '{tname}' from {d['profile']} to {pid} ({new_dir}, tune={ns.tune}, pool={ns.pool})"):
        return
    edit_tunnel(tname, argparse.Namespace(profile=pid, direction=new_dir, tune=ns.tune, pool=ns.pool, dry_run=False))


def single_tunnel_menu(tname):
    while True:
        try:
            d = load(tname)
            st = subprocess.run(['systemctl', 'is-active', unit_name(tname)], capture_output=True, text=True, check=False).stdout.strip() or 'inactive'
            matched = matching_benchmark_for_tunnel(d, purpose='switch')
            opts = [
                ('edit', 'Edit Tunnel (Ports, Transport, IPs, Pool)'),
                ('info', 'View Tunnel Info'),
                ('optimize', 'Optimize Tunnel (apply best parameters)'),
            ]
            if matched:
                best_pid = matched[1][0][0]
                opts.append(('switch_best', f"Switch to Best Transport ({best_pid} — from benchmark)"))
            if PROFILES.get(d['profile'], {}).get('engine') == 'spoof':
                opts.append(('spoof_ips', f"Manage Spoof IP List ({len(d.get('spoof_ips', []))} IPs)"))
            if PROFILES.get(d['profile'], {}).get('engine') == 'split-xhttp':
                opts.append(('share', 'Share Client Link (VLESS + XHTTP)'))
            opts += [
                ('start', 'Start Service'),
                ('stop', 'Stop Service'),
                ('restart', 'Restart Service'),
            ]
            if PROFILES[d['profile']]['engine'] != 'native':
                opts.append(('auto_restart', f"Auto-Restart ({d.get('restart_hours', 0)}h; 0 = off)"))
            opts += [
                ('logs', 'Logs (last 80 lines)'),
                ('delete', 'Delete Tunnel'),
            ]
            act = choose(f"Tunnel: {tname} [{d['profile']} | {d.get('direction','direct')} | {st}]", opts)
            if act == 'info':
                show(d, d.get('role', 'server'), status=st, include_link=False)
            elif act == 'edit':
                edit_tunnel(tname)
            elif act == 'optimize':
                optimize_tunnel_wizard(tname, matched=matching_benchmark_for_tunnel(d, purpose='optimize'))
            elif act == 'switch_best' and matched:
                switch_best_transport_wizard(tname, matched)
            elif act == 'spoof_ips':
                manage_spoof_ips_wizard(tname)
            elif act == 'share':
                uid = prompt('Client UUID (from Xray / 3x-ui / Ovira)', str(uuid.uuid4()))
                share_split_xhttp(tname, uid)
            elif act == 'auto_restart':
                cur_rh = int(d.get('restart_hours') or 0)
                new_rh = prompt('Auto-restart every N hours (0 = off, 1-168)', str(cur_rh),
                                validator=restart_interval, zero_is_value=True)
                edit_tunnel(tname, argparse.Namespace(restart_hours=new_rh, dry_run=False))
            elif act in ('start', 'stop', 'restart', 'logs'):
                manage(act, tname)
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
                ('tunnels', 'Manage Tunnels (Info, Edit, Optimize, Service)'),
                ('optimize', 'Optimize Tunnel (Apply best parameters)'),
                ('status', 'Status (Live tunnel table)'),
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
            elif act == 'optimize':
                tname = select_tunnel_prompt('Select Tunnel to Optimize')
                optimize_tunnel_wizard(tname, matched=matching_benchmark_for_tunnel(load(tname), purpose='optimize'))
            elif act == 'status':
                status_table()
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
    if not isinstance(value, str) or not re.fullmatch(r'v?(?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*))*', value):
        raise ValueError('Enter numeric version parts separated by dots, optionally prefixed with v.')
    return value if value.startswith('v') else 'v' + value


def version_key(value):
    # Compare canonical decimal parts numerically without Python's int digit limit.
    return tuple((len(part), part) for part in value.removeprefix('v').split('.'))


def latest_release_version(timeout):
    repo = 'https://api.github.com/repos/mahdiweb3/tuntunnel/releases/latest'
    with urllib.request.urlopen(repo, timeout=timeout) as response:
        release = json.load(response)
        if release.get('prerelease') or release.get('draft'):
            raise RuntimeError('GitHub has not selected a stable release yet.')
        return release_version(release['tag_name'])


def latest_beta_version(timeout):
    base = 'https://api.github.com/repos/mahdiweb3/tuntunnel/releases'
    tags = []
    page = 1
    while True:
        with urllib.request.urlopen(f'{base}?per_page=100&page={page}', timeout=timeout) as response:
            releases = json.load(response)
            links = getattr(response, 'headers', {}).get('Link', '')
        for release in releases:
            if release.get('prerelease') and not release.get('draft'):
                try:
                    tags.append(release_version(release.get('tag_name')))
                except ValueError:
                    continue
        if not releases or 'rel="next"' not in links:
            break
        page += 1
    if not tags:
        raise RuntimeError('No published numeric beta release found.')
    return max(tags, key=version_key)


def update(tag=None, *, beta=False):
    root_required()
    latest = tag is None
    tag = (latest_beta_version(30) if beta else latest_release_version(30)) if latest else release_version(tag)
    selected, current = version_key(tag), version_key(VERSION)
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
        with zipfile.ZipFile(BytesIO(archive)) as bundle:
            # Older release ZIPs use a single versioned top-level directory.
            names = [name for name in bundle.namelist() if name in
                     ('tunnel-extra.sh', f'tuntunnel-{tag[1:]}/tunnel-extra.sh')]
            if len(names) != 1:
                raise RuntimeError('Release archive must contain exactly one installer script.')
            member = bundle.getinfo(names[0])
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
        if f'VERSION = {tag[1:]!r}' not in code.splitlines():
            raise RuntimeError(f'Release script version does not match {tag}.')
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
            mode = choose('Update TunTunnel', [('latest', 'Latest stable version'), ('beta', 'Latest beta version'), ('manual', 'Manual version')])
        except (Back, KeyboardInterrupt):
            return
        try:
            tag = prompt('Version (e.g. 2.8.1)', validator=release_version) if mode == 'manual' else None
        except (Back, KeyboardInterrupt):
            continue
        try:
            if update(tag, beta=mode == 'beta'):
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
    update_label = 'Update TunTunnel'
    try:
        latest = latest_release_version(2)
        if version_key(latest) > version_key(VERSION):
            update_label += f' {B_SOFT}(New version available: {latest}; installed: v{VERSION}){C_RST}'
    except (OSError, RuntimeError, ValueError, KeyError, TypeError):
        pass  # Update discovery is optional; the menu still works offline.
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
                ('update', update_label),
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
        except Back:
            continue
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
    ap.add_argument('--version', action='version', version=f'TunTunnel {VERSION}')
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
    c.add_argument('--tune', choices=list(TUNES), help='Apply benchmark-tested parameter set (printed by the benchmark)')
    c.add_argument('--restart-hours', type=int, default=0, help='Auto-restart interval in hours applied on both servers (0 = off, 1-168)')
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
    c.add_argument('--mimic-domain', help='Fake HTTP Host header for tt-httpmux/tt-httpsmux (default www.cloudflare.com)')
    c.add_argument('--mimic-path', help='Fake HTTP request path for tt-httpmux/tt-httpsmux (default /cdn-cgi/trace)')
    c.add_argument('--mimic-cookie', help='Optional HTTP Cookie header for tt-httpmux/tt-httpsmux')
    c.add_argument('--tun-encap', choices=['tcpraw', 'ipx-icmp'], help='Encapsulation for tt-tun: tcpraw (default) or ipx-icmp')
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
    ed.add_argument('--tune', choices=list(TUNES))
    ed.add_argument('--restart-hours', type=int, help='Auto-restart interval in hours (0 = off, 1-168)')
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
    for name in ('list', 'restart-all'):
        sub.add_parser(name)
    sub.add_parser('update').add_argument('--beta', action='store_true', help='Install latest published numeric beta')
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
    for name in ('net-up', 'net-down'):
        sub.add_parser(name).add_argument('name')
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
    elif args.command in ('net-up', 'net-down'):
        root_required()
        net_link(name_ok(args.name), args.command == 'net-up')
    elif args.command == 'uninstall':
        uninstall()
    elif args.command == 'update':
        if args.beta:
            update(beta=True)
        elif sys.stdin.isatty():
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
