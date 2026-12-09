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

VERSION = '3.1.0.1'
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
    if p['engine'] == 'backhaul' and direction_for(d) != 'direct' and any(m['network'] != 'tcp' for m in d['maps']):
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
    maps = [dict(entry=endpoint(d['entry_bind'], m['entry']), target=endpoint(d['target'], m['target']), network=m['network']) for m in d['maps']]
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
    net = 'tcp' if (eng == 'split-xhttp' or (eng == 'backhaul' and eff_dir != 'direct')) else args.network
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
                if eng == 'split-xhttp' or (eng == 'backhaul' and state['direction'] != 'direct'):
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
