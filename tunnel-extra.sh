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

VERSION = '3.0.2.1'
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


def show(d, role):
    iran, abroad = addresses(d)
    direction = d.get('direction', 'direct')
    here_side = side_for(d, role)
    peer_side = 'abroad' if here_side == 'iran' else 'iran'
    peer_label = 'Kharej (Abroad Server)' if peer_side == 'abroad' else 'Iran Server'
    link = setup_link(d)
    print(f"\nTunnel: {d['name']} | Profile: {d['profile']} ({PROFILES[d['profile']]['engine']}) | Direction: {direction} | Role: {role}")
    pp_txt = f" | Proxy Protocol: {d['proxy_protocol']}" if d.get('proxy_protocol', 'off') != 'off' else ''
    rh_txt = f" | Auto-Restart: every {int(d['restart_hours'])}h" if int(d.get('restart_hours') or 0) > 0 else ''
    print(f"Servers: Iran {d['iran_ip']} <-> Abroad {d['abroad_ip']}")
    print(f"Carrier: {d['carrier']} | Endpoints: {iran} <-> {abroad}:{d['port']}{pp_txt}{rh_txt}")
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
                                      validator=restart_interval)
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
                    restart_hours = prompt('Auto-restart every N hours on both servers (0 = off, 1-168)', str(state.get('restart_hours', 0)), validator=restart_interval)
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
                ('edit', 'Edit (ports, transport, direction, IPs, pool)'),
                ('optimize', 'Optimize Tunnel (apply best parameters)'),
            ]
            if matched:
                best_pid = matched[1][0][0]
                opts.append(('switch_best', f"Switch to Best Transport ({best_pid} — from benchmark)"))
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
            if PROFILES[d['profile']]['engine'] != 'native':
                opts.insert(5, ('auto_restart', f"Auto-Restart Schedule ({d.get('restart_hours', 0)}h; 0 = off)"))
            act = choose(f"Tunnel: {tname} [{d['profile']} | {d.get('direction','direct')} | {st}]", opts)
            if act == 'edit':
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
                                validator=restart_interval)
                edit_tunnel(tname, argparse.Namespace(restart_hours=new_rh, dry_run=False))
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
                ('tunnels', 'Manage Tunnels (Edit, Optimize, Switch Transport, Service)'),
                ('optimize', 'Optimize Tunnel (Apply best parameters)'),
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
            elif act == 'optimize':
                tname = select_tunnel_prompt('Select Tunnel to Optimize')
                optimize_tunnel_wizard(tname, matched=matching_benchmark_for_tunnel(load(tname), purpose='optimize'))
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
