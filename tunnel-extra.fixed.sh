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

VERSION = '3.0.1.1'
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


BENCH_ZLIB_B64 = 'eNrsvdt240aWIPqur0Cxuw0iRVKkbplmmlWdF9lWZ1qplpRV7qI5XCAJSrBIAgZAXazSrH6aH5hZq9c66zycNT9x3s+n1JecfYkIRAABkpLtrpmerm6nQCAuO3bs2LfYsePvfrezTJOdUbjYCRY3TnyfXUWLva1arXa0GCf3cRZMGs4onIRJMM7CaOHPnI/hYnnnZMvFIpg5o2Axvpr7yfVr55TqOmk2mYUjJ1rM7ltbZ8sFPI0D+McJ/PGVkwbJTZC0nOPEXziTMI1n/n3q+PA9aC7TwLkO7l87/iiJ/IkTLLIgSZ0wc/zFxEmWi9TJrgInC9KstXUSOefn3zaccJFm/myWNpwpwHgLjzvpfTrOZk4wCTN4HSfRZEmwOwnU9BN8GSUO9BxCB3eZM/LTYBYughYOeyucx1GSQVn55CeXsZ+k6jcWP9yXvy6DLPbTVP688tMrGL78Gcb+ZALdqu8/ptFCPs/97Eo+R6pEDG+1FtLwEpCufgXjJMhUWegruFM/ovF1kJm/GN3qXZo3lPlZmGbhOG9rOQJUjTVY06tlFuY17tWHLJjH03CmMJJdJYE/CReX6kU4D7a23p46Pce9yrI47e7sXIbZ1XLUGkfznTfzcPHdN99d7Lz1x9en8J+7df5WL5tCW81RdNdK/csgWQRZK0ou3a3vzyoa/P7i4/nO94l/3xxHSeBuffhzRcGjZOovmt+f+fc7H/wk/NndOv2moug0SpPZTuwvLiMgDndra+ub84uKspdR8zJKsx38x916+21Fse+WaXjnz2jYV/5y5m6dVRVNgAqiWdCEcctnd+uiqv+5fzUJb4PR3g4sS16ZWHr4x6Oz8+NPJ1hrt/Wq1YZRnJ59+vr449E5vOtvOfC/v3N6vZ7TaTnffILx3ex1nfe02J06rdHxLIR16DR/77zhVckk5WEtqj8Jx1k9nPRcHHwzCWBBN7NZ6jZg/V7CquIP8DOD5lIkj55Lpba5lGItPZcf4R1xnqjnEkhnWNiBGQYg95w6Q9d1js+av3/z1oPSy2TWg7nxGpXw3G4Czu0ToPlTMDqnBfZceDYD6DkQbSOmngXV9TjeACouZYNqOYl7F8kysML34d3pzuf3p8+D7KdlON4ANFHsybD98+fjd88D7DKJNwFMFNtwKi/PTp8JztXuBsBQoQ1B+fbi4nRndzUwldDEV9kG4HCpDeE5/fZiA2CYpe1qLO0sAJ4F6kVdMLGcqxGTY57m/AHUoEkvAzKpZm/UznMZnKheHhtDV+B04nXXefO2+fvjs/UkwLA9i9ltBJnG9Z4N27MY39OgYw74TAifyQRzCCs5jQ6r4obPhPLZDPGJcDJnfCaQz2aOG003c8lngvYsRrkRWJJjrgRsBWTPZJobwUbccz1gzD73Ws4ZK54a+9S55VdNx+CmFp4ptdjMWFRSnzXGlVWvKDkiAQ6AdetcvKtePGffFudewrGIQmpxJSSy0EawnGBh5+SDs3tw0PnSeXflw/+fRrN75+3HNx+OdtNnQGkKFzu21ksWCeEqZlgNw+1aEMDcYBtzU0DI4N5AhhBQGiHua4T4TNNEjorhfBY5lrSSEjXa1ZJqFAtgnkuTlQBtQJLPBPU5hFkJ5gozZS0gz6bOSmhKxLkCMgLtRV8BNxLmfNN1tp04CabhHTxkOYSygAFipgOmnnjc4n8CyKkrHQbOQ9ZaxnGQ1L1Hp/6gaj1K+N5+64kGpujiIli0fhwYY73uQmG1Tr2GUxdoaeJ7gSFPbyejemJN4J/58g6faBrgX/WTnrxBGUXX6GypxA99fTZyyJGzFjMf/rwpZiQGEDFSKhsYewpqUkJHzsxethyCt+uc+Fl4Ezhvw4Wf3CvGdrTIkvve8RlytaO7MOsB7ZX5GaOzoASWseg+ySBmPAqwVpnEgMqGDR5TdbaA8xTXgQHNGudBFUCx/1OQrQZJFrEBlfi3q4A6xarE/leBpc39q4q5V9qVmnxQrdZNfoUlsBERrDICjCFKyFaaAVXYt1tUm5DFk+FbZ06tA/F5hJKDuYZSJJgaxawCVCOZL1vOufCFO28mN/5iHEycL5zvwhRd5M6FhC8tk0kG016Q2NKtXhDZT2ESCpoLJImbA+ft2zNnhwlEOC7EUM7fFnFOEEGTvzFEG0JzdZ9mQRL6uxuBpEo/Ha5vZdVNIbuZBWkKtOnPwux+LWR5uVV6joLmjx+Pzs8BkrOjNx+PL/6lEoj0yp9Et0A/zZu9tTCowptCcU4VEBE3e875yXHzPI6iaTXljONNSPkkWmgTcJFEP4KVsJM71GQlr3rUIL6re4KPXGSTXrFc3nllj/f++i6pzCZ9UsENOr3aXd8pldmkUyq4Qaem789OSKQ2lXrI1fKNemmKKdp4BjfodsPZxL25ZXyZ+JPgqWSk19WgkesV/Uqf+evm4KBrbSMZIHxwJRSQk20TetqoFxyhrRfhM1vfz0+byjSdXZdZc86RiR/nHGIHxZneu75D2m45uMW8gRwu2K7MoIvu0Dtoy8rJmxvsFjFVbEsu7kTokNP3jSSL+/6sZEqLXu7EbKyHR5Z8MkDf08Sex9AKPq2HLcWivzJkfw6SqPn+IyhhacgOIwKo+T2D9DmeRf5Equ7OTejLMTSc99Htgr8K8yzX7S9K/mWCpUCcZcjvCmuAKCrHUHEJlFGETRa2Ucq9GPyMuqhmoRVdrKXWAsugXqzsotzBHDT+5vjKh/9f2QUbBuMwvgqSnssVdtvNOJrdd/baB9a1/cfvQHly5mARACDs+4Iqp1qVapD8IH0CPFC62dl91bwcz9dD8ubonAp/8+47HQadv3RajoyHkfT2zk+SEGOgpHave51i6Q1zy96mGINqKh0qapFUOpsICMOlMjGW7ttTz+L+uM29HRYwpz6Qn2ELWiF1Y3qxmUGuYP0aGl/hhQV4K+G63gCmp3guFExrvBYEk04AuxoBSJNxDQVsOPUr5zYH50l+LdPhV1LXQcL6s+xqLWbzciX8nfMn6dA+idPrduV8CuoqrOFVFLYBNeGq3T04XNspN/jv1On1hqNkml1Nn2s7C8fzzXq7m4Srh3f87rv13QFJFxxa9t5EoRWDMzW7qiW313JOMcLPOU0ijGi0+FEoArCwZbSB9cnN8srfkauZOJQASbKB02+KSOAeb9PnmzDWzrXNDdN8WAfJr2PIWGHSrZonQlVQUDaya6wwsNps69Uglf2W8kZjSOoM1H9yWpQpZkHFmmEc6jTDb03wRJHyquEYa9Hf8WkzXDSPgXREz8en8ONoMfbjdDnzUSBJsFVwaLBo3YbXYRxMQh+DZ3fw187x6TBcDI9P3bLiDSNp3l7qCBUeGZ1X56U2E8+MoAsOFd92/gQlv1n6ycSpn/pJ6n84/3aH2+SY1dIotBBXawW3sJwPWtiZ6O9dlABRvQcMjP0MzLV3yzSL5vRaKfRfSEHrWQTs1M2y5kOWPGpYUfG1HGlsyNlkcx2rACV0oqladnUBLA5dPidFAQ3YXymqzU26BscRa4/y9U9LH4Y4V1K9gA/pMn82XpTX/OmIqXCa/60wk+s7GWgAfrzZBkK+ShYRfB5fi18rSUe5TBR6Tt+9OVWxB9vOyaeLszfvPqwgnjLMavfj14TdMr2bA189wWXogdw2oz+XS+awPxHTH/eci88nAObx6ffPwu+vAulGeDVBXYXNwdbfOXG0uM/8cNZ1LoFB0pw6k2AWZAEbIhhxoI5o8HkJZzwDLSd1gKtHy8SJbhcODPRFPobU8WHZXoWTSbB47aSgbFxcDN8enbz7dvjpj0dnH9+c9jpOFjmjBP1m2VUwd1DDa23Jz07PSQLk+DGoY/XE/S91GT3xFxVnwWj5yyj+i7Li/kJU+xdjW89r1mHN/4XX/V+YEfzlNv0LrXj4F5/w0ft719sKYURpK1jchEm0aF0GWd0tQu56zu96jttxuzQH+kmKmKMKkPOo19AiYlTWbs39bHxVj/tuOHEH3mBr69Pbfzp6d3H8R2riQcixfFL2mvupg+bR5L6Jx3UCx59mASB9HmaAxPESkD1dzrQzWHhGCo/eOP91946acy/9OeDZ7TJdLvw5EOA3/A6oK0jHSRgzfX2Mbh3QJaCp+4bzY5hBTw06d4UW7CxCXqkzbPm/NEsCf572Og08mxQtJmlvDyg4WuJTh1XEfaDxEHhFp91wbsPFJLrtHXR2G840GENhW6uxPxnO/bseVBBMd5iGPwe9/faXh/mr6WyZXg2h87ZYfO5yBoTYTOMgmJhj/owfHP5QGPh3/l04X87xEFO0vLyKl5l9pOZwD/Px7hfHix9pwLv5gBlyHHG7unU57L3dwrgPDw72bAPflQMf+TP0SduG/pY/2Qd/nvmjWbDZ2PPR768Y/Csx9r187Lvt/VerZrsw+sP9wug7h3uv9i2j7xRGbx23hc5hDSVBCvwLsLIsaiKlwe6uoOxdMdgDbbAHq+e5co5fdb7crRjkI1gik2DqjK+iKA2G0ehHlAo3Qd1jThQDM83qU/eHxcPb4cfjk6NH1zM+OA58uDi++Hj0+Nd/+2/OOTB5UH6F0PiMh+ykAQzlzs4vzPrcJr9BNhciRrIMGTjwu2CxnAcJcI56zs9aN/5sGaR1r+F0BIwV4PQfwseB6BTfvnn37ujk4vGv//o/5csf2nt7/c7rL1/OH0Sv/RrOcG3Q/arTedTqHp98/emxnpfS5r02ePTWDe32KsSwRBC8OcQ0DuDO4QLWhgm5QKK/cCLqwunvD7oSGtdrAf2Ecd3Do6buvqtaBKnAjQLqcoR1DVpJgmyZLLhcqWIrTCfBOJz7M2gcGXTH+QoBzOr02cNfs2ChzYZnbX0WppleqJ830ewM7HN2dHb2+I6I0On89V//+34rxylTqDjtClM/CxfXqeg5iW5TlJIDRUL4FTFApXLw8JMv37MQxhbBaJ1GsJD7g8JQACc+F5uCUJvdg4RGkUv6PyhbqLLS30O3UJHUpwiE5ULDMP4PuwNQ/b47i8b+zB2U+uvLvgZgMsrmaSIEKOk4igPXo684DrfcNfWyDd//AR24WAi0gilSdaFDxFzLBwNoMamzahn3sDKwGAKip4GDZ6FBak/9cdAzm1zFdWmKMRiyJ8DnX0BBGAFJY+kZAwOUSvfBCkEB/KCXTyLUS+idqO3Ms6X2GX6tbXI68y9TCQn9YIJYU+0aT3TlPeGTIKaHR4/f4e8hlkPg4qv7NISJ3wE9MFsCAXgi3FOsGpwQQevLFGVnHd5IMldF+i6PdkAK4/tPfzphCkHifHBBycqkM8id+JMpqHsgmh+dL5CvYoOlUcr1BcR2GyXXwzG0Fk6gixSLy3UWLTNzmcE3XAxYpKszEoRDA9/hoib5IuSXswhka4GAS+tGrBl11r0VxkPxWCdkhLE7aNHebh0o3uu3B14RGiwPnG04i6IY9XyFLvUBZm5Ia9KEBsYsFwgORZ8I+ARoe/fp7Gh48enTR9KyEZYu/PHjrAnDhWd4A0I9C3ZpNhZT7RW+uQeDX39jJzdo77rY1s/36Lgw3j4Wq8MnWLF7CNK8q37R3M2ZjUlABXACogb3mPfilZuGaVyk6Uy2LX8+q/HHraOTb0BSKkTWdce87nyV26bKjSDPMGlx+nlAvKRrAG2ZBEPgPUnw0zJMQ6RsEMjjqx5nIWjRjwZaOIsg6eXJClrwBuxaMLnR/y4WwlzEZcBiyKJoxn4hfIBRa/QgaI+aruN3j5cOvBct5LSW+LgJdcYG1lGSREndPdXBBYUwzcAWkxkpggk+hRMw2y4x6gCEYgpqAswEsHxEQuvHKFzURUcml4ElvLXFugme3ScVaO/V64PXe3tzrF53//o//tV1XjgHrzxsjQq05+6WUE5Upc5rrvYlfWPlymxx/4A+oe5kfuh0XtKXTx8KFV7R6z+9OTsxP+zuMgSgJBRa+vKQPpyd531jUanUBuPr4SKaFKcfX0m3Sdqre2Juf1oGyT20k0ZJFkzqyDHzKfWcvxAPFbUEVjGlBiog2GILOMis7tKcwyyggEx71KZWtrWMkbnWH2C62LQHGiPrHlaLn2WJAM7FMJcE5jgVAgUAn4PaS5TFyjHBQdwsfuQegFZNWKA+UFV2LzRTQRFDdA8RBecbsmXaZXCRcWeCeGV12bXZgnxbWV1QICkb9LVH//ISg/8aBnw9/Uej2Hev8Luw2ivn3F8swMwCNYa9YKxNaMs7RTHHLhEY10oC0ia1ITCfZn2XXqDKhD+W6JApob5hwSSW1svIFgolXcVGEMfGfEqxVqih8RnFAfDXzB+BhdYrkl3mJ4Jt4wtBN6icCsStMbmoVcPsItPpmBkXOebYNESQU1BLkDemuXHjbBdlTZGd8WC3i8MU6zHnkEpbyVkuVc0HoK8TrjacBHGqlq5eS9MqZA+t4C5D3aBcTOuxNAmWTuXUFvtVpL22a6NkEhDZBpNVbEmyuJxgvULtX41RaX0YzEqXpDkXWT3LkvBzKHUGs6lwPcOFnACCiPic5cK/AT0ZddbVIhTav/JTfezh4sZlUxkYA84OrBD61oIvDWJ1/NmlrlwcofxcoAl40xelBhL3apiGCFdkIMVctJiGyXwI/QwlTWEmK8Ih86p0eBtmV0NanSn6WNDBgPm3/GUWDe+BIL72Z6lkghpXYjJ54Dd2T7RwO9NUi3apoKgDr2N2AMlJrMeeIAFitCRH6gRaw2G8bia4PQ4U02pK9BrDHTzLkaVtFSKbeqsc4YZmts7x4y/uhxqda14KfbhpxusEkfEk/up6hn9D6qHkf9E1l22nxIeoB1Nk8VpCXbXomYjLfoYcOsfuXHvAlrpfddqPThdLfPrw+Nf/+787x5J4DSfc7uu9l/P6Q1x0pcn/wTQGFl9Hjl1pqEk6omF4vxxq1EUB7n9zToDrKNhxA0ywEMI7LLa1PkDJyYj/akuLed+wwexPG5JYI7iIh+lyPvdJNy3LQ2qwJHi4G2XqimWe49DmksT/Zcm9DdGp8lRarVSDSt9Hzn20BNskCQLckBM8CbfkgBUb8r/+oA/v0VPohCH8wen/y85Cc3yWelae0NYMXe/1As3cjYM4c44+fU1svzwqwU6J85V8cTBismPJcqV/SMC5HfwnurZ5/UZJ4F9XNrRgnQr/bdtqG8udye7/+n+c8+swjpF7kDwUmKS4HGd0j1sMqKRG4Tho2RfOynGWHLCns8CHKaLsiM69U4cxkwcH4F9EXqELTqUITD0jwlyATlKH9ddAPSEVrJl/5NwNMeJySgWShTPyYX8NYwsvF9qbj+Qhpd9ewyH9nN1QySRISLOp9/X+B8Di+nfU553Z212/Ta4yvTS8GpB+YgwBeYyouIpNCxAMp1dZecdRWNX3DVbbs2wY4EBW6qc/SC5+iu82pTsRxCSX7q2fLJAKoR0hgoA7QnOPJkkAKnB/gJHoOb/vObt5h/oGdHq/GDsjPKMcwjQZSUBn98AanQDkN9BgHCCBY2KYZRzDF0BHruGTsmQIQDFdE9B9GFVD64xpei5Qkixt1ZNLOrjsKpBbVBa5qlloohsSrVDWsu5lgyAB0mS8Fu5CH7IK6J9qIN2Vfmvr3sRamqzoVuBs7o+vAA3s2i3gU31b3ehGoBGXPdxH6WkCAOgdEjndi5nDifPWjQKaWg9UXCYREIPl3hrYXA/+89Y3qS85oRed39PBL9S0H3ll3KPszFdb/FjN4ddLolWsYTUOKAVtAXHSCsoXmt0SUnirtob0ImVA9K8l62jlwt3Mh+d5dlY/tCnkU5iV2XCtx09aT9slPdyzNfWbOgTtdnaDvFZYR4dDb0/47wa6kCuZ1hXm9dRVZorzXEubObQ/QcWif01QXzecmxUg31TsK4vlpYOEzZL6qVTLh1rDqTEc1KtXrcYLZQpFrzS/QWlaLOOVJrdgfqjdJ8EcZhJVmFwh28SMzfFeYtB5kxpRSrCUvHRLZp2oZzes8kZprJvwMB3JXBnTOUcJ8TLAziqsU3lPZ26r2ZRiS6RjK3CL5rOcOp4qipMbhom/GIrtTqlSsSKYRLcNhz5rW5/iW4iCIC9n23pknwZH/4ClxgaLMVvqozZRAJi/nGVD/sZBRVlP9epZ+qhGTbF3ORiloCe8e4skpgZKtGAbEAYaiBYpT7oZoKAjQ743tHVoVvUP+gl+4GgGVVGPC9A1BJid4ravnLBp7UHh5nHnQQdCtDN4rKFWnIC4EW6tnI09AR3rhlotNUkKWresrRvWtNyDbB3qun+DUSQyjkFEf3DsSXH+tM9r5x+DvMQ7Dbjf2YErunH/iDFEwolLefpAEYGlxOsaZRxthkuSRZwoj6RI/C+oyDUdqgIgnQ+o/aRJHCEjCWOQmqBTmAEZKOuADAfdB/z26JJ92yXFBvgFWZRTF0vIAlJm+PNoiUEYAcdF9cBQHCdRGk0zDFDu7u/vyeVwFaUZemxF/zDnHKuVxH6Shbj669Cjp28LQWGy2uERa+MzsMj6uAUyNoZpqrN1PkYwsQBHku248vcqtOeQq11pqoKwmVDgG4woCy+B1j0JkAopI2TiD4xAPdiwS77QYJlhlDhM2mVgTiTjSrUukE2hDyAgUuCy9Uk0bjgiittwegPU8I0JOsCOdX5UAgqK9kUxEXEClIKWgmqCgn4epKN7OcXUdMCWh2TsDmXMPYthPi1G5CL4NtiNN1AcWhGhM8s51BkHIcg4VJy4wYZRQH8PHYueMUCg0BC+KxTeUioBwyIdhwiHbsJzGInzlbPX6rSd+ucRHjlwdndb7X1PrsYX5hihm3n6mu7XkG+mM+YI+E4Ewzqo6mgdAYxg/famOEMcLY7XfmANsBkiqgk0fIsnvrB9FImzJapOWUvTIBGH/ZQ5AevIEg3cK4dAqXUjvlHXehyXeoOqkGdoxdCHqZikwRjNg7l/V0/7rpizRHjXXRHv69J6aOeAQTP0qmO0NbrPyFW8nNvagq9kDLQ9s52inwORQJvuVKGHjeLFK1k6hMkcMkT01nnhvMIMMDACrzAmIiJqBJYansiYQ/2eAEygR4ClFbAOUyyXmfKQ5BRXmh5hLurUX1xAIioTqmqW2u2kPPF91eqAXBjPmGxsFwFCJxc8A/uiR7Nx79egB2r9V6AHbKeSHvC54TyZKjAim87SjG9Ex2YtUwxo7oCEzgLVgT83kAX4mafEAl5YA8ICjLsw44IcOohdgYxor5IPgiexDAiQb4GcSEM64CqpRj+HwOCRZEDFBcTpkILM0Zr0DL8uEV6RYYNoh4JdjRv+vsfs0J+xzUrqXZofsTL9J7SVAi1U8W1bRDWpTpJLkW9ZRL/O8TgNYFx4r+3zQSSx43SCw9xOyAoLRIOoyBpT27pAlU3gZGC6wtUKQcWCF0hF4x4hMZpNJCIJ1V3GH+5vKAyuwkmagRJtRweukxUoUYNHSAv42XSSfosJkmRJO+M3fDACYCF3mdQvVBkxT1iI/CN9C1ETw7tBiYvwIazliKz5KE57tN4IEFSSNEYPAsDC3cshq8RMFK/uaTxCMadGvuyoTzWScmt8WAzPquQNqXcY7I2nxxCRY4BPKwOvM/naBuU4XvaUrIEfQ4wDDX+mfTVVTyhRrEPCmK+H18F9ndXIhqNOyvQKJ6RydZKLSrr3s2UqYp8jPXBfzEG93RAKG7FWrNl3xb6osNKofRQl4QLZ/zIm/FGgWN+dRLcL8dsT8V104g7FhUSKPwHxmWSAmi8PCIFEqCBI8lcqkEaNjw4byMN+W6XtjXyIXGa4nMTD8v5ocZT6u07DaQoYsbI+pzAJnTaSTFMeICzNpV41pw0hYCgEn6xSQp5nH51xts8GHn0iNCukIzswsJ7DWNGLOkpmsMucBoUqQHzhMhzB7Gg2syiXEGr86+FcL/AkVKd0gmAUUmZPhBpe2LoXn4weBwYeVzbK8OZSdzi+qZgUHXG82Jjsw59BEVguQCtRh0eZhOVROUFil1FE2p7mBKEL/dj/IRYen6gBuhwoFQYX2sOkCxX7rphT1QC1yQ0oGcRtTLjUhDf1l5QIAKnA9R51rQc9e9SJOq+mVB0xmq5NhGzxybAkJFakn2yaRVFSOOlkZBhPzL2K1J/Hs0ATIOuGpdpSgiQxBQ2TOQmbgaUb+SSUtrSvWsxLzwN/IcJr+YLAFr6pi6qedjROIkCG9WhV4jSbBDeqEkgrahY3KPAv+1x0MsutAsKhbFJwGDwKLtpqOKDEmdHyJBnFmu8ZcE9CgJxHilSAjk/FDKpLEqXYThap1dNDfQnnCUdW3wXlWxB7wzEWUw8NihxRliZpuAwPSgwePTRD3P6gjVK1DKdcieXmciHR01Cnlmbry4OKSmmMWvGqek7TeQokJUFmNCxYBLWL8Qj0m8mC0ijZwmMMgzZZacaqdeSVuNUQj2QIloXSiJ/yKwZMtoWFqUgV72Iw8nXqGeuUV1V0bWsibzpvRykgBh/E82FPbuF3egs4UDqKYjYgx7/BSHRHsx1KwVPFYHMmFyRJ7gI3PHc5IPkIc0hEIY8CsmD+xnjaZ7qcca6JKR5LKjJnYgRazgzyPqvrYciNlw+IdIrYFQ49cYOMuBCu8kg4DhzTvtGBvYZD67bdajf0dUy/Ye3r/M3enk7UbUl5oJdpP7Io82c9/oHavp/CwAA1niEhbdJRTITQSq2SRhLmJtJEyYytTYUEn0b8DedETgeQoAxqEiMi0mSkibbID+/Pyo2sEgWeMa9VsqjhsOpFPBwdSAIJpa6AJn6BiCw19wyWKNFTbkuRno5FKxUqxVkylXyp41lMESiBHytQayNW2VbFeV7DbCAky9FqhiaNtdX2yq1WN2qYpnq7hn2zqmmFDsXDDHygAxDXLCpwv4wJCgqmYsuksKfCR11NQZd7tkribrWuzhXZhblKaLJirVOFdBOvr0o6llmZctn0NrYrFN6xGkonBrtsTLDoYsjKX7tWIaKxFqkciGuI8n0p8bchIL7vISSKR7u5g7UEGMpmIUOIrZZg0wrk8K0yoVYJZt7akqHpNDxjOUjNWYIpLGWjTK41K2BtxewKMq4rMD91NdmMry2rzLlIqkuwwDQdNHJc4U/SHU2n9I3niWCTevHDhm1661hvQWW3wZoXMdrXX3M8lPN7dCoKgOnXM1sTUKPusVUyCNbZESQ9hSdqRTOr7YrNGsntjPqzDI0NuvkVLQ9dxMrZ0OUrOpjUfBgf8naMWLnU8BcY/EFKb5IWJccc1ZRWsdDSOTovh4vlDMetzOgMF0au9Lud3ULCBQHyU3pMZC451xzyZn3aWKvSyDbmr+JvlS7NbPe1jFUUI+CwCXTQ6Z4YzC+Hie6UFFUzMxthplKXB4qyy8BSQ/FlzzLmdrsUqUNBgyMQC2R+8SVzKmGqyKmuXTTnquEzpZcAsJzSLlklm+KzytJehchRlF1pe2aOxIZ+yvEyrccNcRnnEENy+KJOeuSDRRgSkcFMUu4/oC88CgZ/TWDGQQLQXwdQDB9BG5vDk9/Q05DFUTTrYXaxSk8/55oBcixwCUwd/TXHLQTjq4iPl4gczvRCgKafO8fkJBge0u129CAiNVJha3R2X7aAK7U6IrZwueDI3jzZUl+BK849+iH7DesmXjxkMHV4qyA0geM9o/wrA9AXKw9vMx9SbBHBvArkNgHcdvVsuuLydJUYl0+RcgCz0J8otYce8wo9QRmVDVLTQDQjz4mLvgbt1kWdT2F7PUdceTzBNNTdAqcfg5EKM9mgMyj4xABAjRDjl4eUkrIQP3c9pkmEPy0grh6l0Efqw2X/Bb6lvJq9Bcw7/ST6abfb9GMRIeugO+L5YzQJelM/zehXupjcAsnsHhzSz2R8I36ax+JwKAiCpMwvprPw8io7FmY39QYWjalaDcdzOlI1re0s02SHxr4DU7yDk+A0Pzq4uUJY6u7sPKi5f+w+8Jp73HlA+sUgN4Grxz/guvoaFnDvAZ8evwB88E94ePziARt7dGv26MNpzWl+DeyQ43u2oT3st9iF63zxw6KihdooCSeXQe/vf/cDEK8fw5yEoMv/UPt7/vBDzdn9/Q4YyTsL0KxfO7d+mFV9dZ2j748vqrvi9oM7aKGzv+c6F0dn3znHJ9U1qtGsboCH8foTUAEBw0g/j/9YRjBOQ+/BRXKxuDpUuAIvQgqjcgHv0PajC5B5W+U0XUg3CeY2XtscFjJPmwGWQ3ICuZK3T2s4ogdu+lGbwFkwzXKKSZA8gRJYnMEnkCr4is6NI+8yIR1vRKt6b3Ih24j0Oghif4asnVZdls1w0aRfoCL5djmdBsm5zJF5sCGxylWi2GC+Sv6QBmMwr7kv/n6Ch4dEzl7KtdoieL8Y+2Lt+Gqt/Mei9gdBMY+EvPV0n0/jHypoWOgtxMwaTCe5hPgJKfOLNUyR5UILhF+KwYggRVAueDIuE4UXwU48NglQzKbOz0ESOd9dfN7hNlVsQ1kLL66lrpUJT2vBXTB2qogbc6OXkWRhycwfkNQeJj8RugrHQ2EihyjeqU/mPtlYXzm57H803wkNARetRUWo1awLds24in2b3aoeH3K4mXLs+LAtvgWenwqn93aclBMM/NoT8lB3/0BG1U/9TpdtdCBLQVubTdDfcH7+xtNjW9yaPmlciSuuPl6hW3L+uN9IubwessoHMoofXjh7Xr+7uz94KksQIgWl6tTt98XPweCHBR4spC5q5ozUgP9T/ib9k5wd+OgWT4DlxFE+BKa6396k/5wYrUAYhFmChAmCxLqbRDP08taoMSiJajD+FjiCNyKdDL6kyB2yxkpt6skp+kxlAxKPPMUEHFBnzRiNZd3icMSE1h7E5D6u7m0WXSKSAGD0Otfw8DxWgMUvcVpQavjyQHP4IGH/XUaPB+conrdmW5e/3ui9Fbz2/3BKN6eaWcP/xnS+AXEX1vZvNuR/L+K2Lu3czYD3wXRtdEAE98NCDKIFiiW0jgYzgUSWMzQPJjODGNyXwYtDhP/KT69m4aiVXvm7B4f1NJ21To++G5J3K4uG74/O6Lku3V2e17oK7ibhZZBmdeuEWUFLFyFCUrZYcO7CxZC7J2DhpwmslOE0cum506X4GWdxXSW5ZaLXX0d2S7Gbjz8bpskNcyGGs6XaRQq7jwONuITBQFtqZDbrB7i4NRgkt8aj/UWt5eS0wFsLCwQVJyECXjs8H3+53DsMvvN/nEZhGHVeHe28PHuz97Lzp/23/7z4chz8+V/e7h/Oj9PPPVMTjJcjbODDPy3Sf5le/Pxu++Aguz477UwOrmfTt8vF6Z9ny/d3V6cf/3h2c/h5e/zjbaEBRt62FXstghmXDhlyCK2fBUNJ2fi7TNqMv20rAlWDvMSHAP0sHOcNLkdme9piDEYpXVZXwKAC3wK9qoPzRh428qhUAmyBd4MmchjLDsmVyOXFGV+P086u4hStuLNbk2+HeF7+NkomTHF2TrcS39wHygxMc1HJBUB9BymDR2gjwcR8yqQqWJn7ZLtYE5hi4AAGyS+RHLxKmpH3lbFWzc8FKvFPOA7wsHaQTAe6XFC4MvssaiMrpJ7AZU6rqhG7TGLAaSqqARfzswngvOSKkOsqivcUbUkXXSX8YcWnoM9QpspyV5dFpSFX92UfcbVmZrH+/5Ps/pPsfmuyW6sRyavSVqlEKuH9ZjrR3Kd8grQlOM33E4Vbvqe9EJ75Sse8FgK0wWJRiRS0zVtxNWeVyj11bSq9Be/2yuMrH5unK5CgPF4Vhaq08PjDm8P2DwvMwzLzUWdAvxPIt8BPslHgZ1Sjqmm+jq7nPPyYRovWZDmP07pErPdoUPZmK/JvgJ0IWh/zgTdMGwuDwZAjfG44+69oFNaKRYwVMYqxKvdD6QaHlx0DH/kydtPrMB5GcfazaquoCtEZm8KN4NV2FGgoQ2E76RODr3A4+JnVQ/0rvDHHumJRWlafuHq3FOo3df9O+iM1dosnoLQPKnjh0V21uukqjLyHcTSfk0lTN0lAH1Xcr6lPtQGNXhCGXoreVc20ZXrA+B0WTd915GAnIpjJ4ZgG8cAxDP0avKoNABb8hIogm227/GKaYGo1Xsh7uy8PX1XAjGVBpwwByBHt3yH9Hb58+XK3c8gtcYRH/hG4wsHLQ4NEeRo05sl0yJeei8vW6VJyr3h7DU3MNs0MlB7OsyWtq2wJ48IX2qpQ48Zb3mjgWCAJUs4jslvthXC48RzxHa6L8QMLtOcZc21+y3EDeod8mxx1uaYLDjKoqIsFgDCL87+myYmf+emV8PU9dNq00EXj02BcG4jIO9FB7Cdhdp9XMIqajFYXbIqdoghuOIG37fbc7cLbEYdtBvBkkWnPiXApy0NNHKJ6JSkEkKFLR31NKiAVAEoSVPPkdfLIH2OiMBHE8gBLAIPoVdbkKgZgFaBFAQlm7VAwoIrVvk2M6lfhzcUEnrZlaooLuls5HOe7uJ5NNGuSuTBNpqC2TlRZZFcBTZgwlEQDF1IaUHXL8FAe4KWts+xKeYc8azdW8Y5/Hyvks236JyHAiWkd+bTNgbHa7FKyQoipO5x0FTUXXBWaKtKEWkkUjhgsMPJqIvIeg7oiBUXP7bT2XA7mC6d0KTtliOypQD/+iQRltK9IYLP2xVTzLaBl98fKG07LsPner8JtwsUIQ9/lINCtCMAl0Y94sMnJ/EsJKvziLYCexlv4zZCvU+cIyqpBYLbxtNcX9/ewO6nHOsSggejs5VPm6SdVNoePK/e0JSUeN4HPMYHKQeJZxrwTQbY/VJw3SNNevugkykU+IfWB0V4+21BKm/zbjWvTsR1Wjc1Uq9XKA1q7uofpT0J/t+B2E0QFKxOGRSeM5Dxqr7Tamiul1EeGDNhsnq9Lcl/5k+nLV1++bI4PRq+a++PJl03ff3XQDF5ND/ZHe3t709GBa4NLngUTSMcOGgZ9LtWdUkVK9Yp3/HGDcRTXXVnWrShk7bWip4aTq2Oo6wJlzHruaJQYO6ElZIF2SkkUTHzxWhX8UkseKHY18jco8CypBL3SXgHncCpsG9Vl910Vuuq1gL+Bjlf3vJZ1u4gd73S6Sr84r95X1wKi0gycF/828UbMhO4BfH90Rm+gfrSkC6ea8Ff/uu5yUUUS8TLrUX6Z1jSJ5lfBXd3da+8G7d12p93ea7cP2oftvd3R4cFh0N7fBT1mt+3ipSgCD5t1M/bjDNPyA5DYH8sISu5Oz3gXxQRP5TX3druDQnDkmPc5Z2B4THwUR11n5KfB4X5rmcxSfxoMR4f7As8oo1qTgHHeSviGC1BfCxnZaAGVpg9e26dO2+zrdzuHg99wNd7MAlLBbMtRCgqLuNVlK5G77fgAHQCzVAZNdQJIuA74o2C3MnVmzmlVakhv7cW1aoOqJ7AoXmHakitoYggj6gO+B573q7EUhTrFU56NrGVFzSnoYkFCyZF7oOHDeglsZ8hX4DrfaVOYoTc6YgAvOlpMPle8AsPQDFSpknM455NCz0c+cZXBaowvE38SyJ+2mwayhG85YrG1QzqbW90BSUZsyt4SYpxa6tuUwMHqdi+TeFzRrnAxD/lqZYTUBqiSzLppoItn432WrB+mRGAZKv3ODvTsON9eXJx+5uKvnT9+PDo/p7WHCQCmiX85x6tj8EjsT0vM9w3G4gSYQKtMnc/lOM/kOmUzabMFuKKeubr1tMfGtCqNuO/6s5gPa+d6m/ayT1Ox02l1XCNSUIh4i+9TUcJ8OcvCeBbcUUOlJWvnPGurNfDetiwag9oS96l/YN5znxx3wrZMe8IhIz5vJEjFpQSLoTxs1eFm5U8603uozmJ5XtHSSRtqEOTtEa8Bur58P6jWeEFMTKLb8gY7C4ur+FdRsPLNdiHnc/lekNkkqS06FknpXBEwhX9qGlM8JIwuSEuWxzzIrqJJz91t7+42RzMQkXtNP0ibnd1Xzcsx6lpKbZUPVdOo6KUsFQrjlxOFs1OCM5spKMcY9LupWepIY3xvNZ3pHIAtdeaiZVPgaXrDVbxOa+Cc80M6uMUraBJk0TJR04EiMh1Yl2OOqzTd0F5UrUs0rpggbTG7vI+yaiybzNlmIG44Z3b7dhPFB6+o4mM1TIcDLYf0WcAz4ogwQHH1XIbpozH7NHx2U0fdC89JSBvOAgNRHN+5DBZB4s8cOp3SKnt3CbxZdMlw0sZIz8VtEZdyXPK09hTTqkCAIoCevlTUQV7Cudg9dr1KFkuJ7xmQZAlCTDQmOu9JRQVZeBgPx+Ek6fXpzCne+L0DzEB3OdEH9jbt7O2u6LVqLpEC+iOLe73h+CJZj7jzXg1fG+TmvVWOUfVCp3RwBHxvjNaLxQ+8akK3qozPtZNHcQbuNnrd0XgQvI73IHQ2t6Ed6sh7gJSfh5tSr6kx6+bGehJUTw2dogTqJBN7phc4w1TxpC3TFXnd5x+xWBXf4C+zqw3Ebr0AzmqHh0UOz/04Z9l8wru064QEgOHhvdLOU8VMiNspenQW3hWZkDgzOqJQO8VDIaIrN7DQ3T9McfOWNgCgLVYisSggEO+B4ljDn5Y+YGIut0jaW8YRJNw5eLRty6O2KnZY8NG2OR/PUdklDVFc9IL5OXyss7frlY87SV18HoKGNZxEcz+ENXx7e9saz6LlBPSvJECVC0UdFSE/urszniya48twB5rAC3S2VggZ6B/afEX0OaekKDzohiNg68VzWwS3RFK3GmpRhLbLevqo9Q+Y0PZw79X+KiYny09ny/QKk4zYGpMfsUHPqxJOzGtWbFWRlxK1eZmxgJSXPGdhBZRq5YG9LlIlCHoT+RZ6uA4btEp6+E/DefGCsFXFdvFQ7maAit2Zfzc4K0NRdMpvaOvIFqHSd3H/hxLoit/oEUW7S21Rmef4aRJzLib4jysOV884T+uMUr/KmH4jbYhMmjhbtFLgQpk40trE/7lFl5U0RuOQbdECswRg7McFqvl/FYtGvxJ5JQyopNPby+s+5J5wZnYN5RtvsgtFuFK093fss3FcfnjkC60BsCyRl6GApgglHc3RzllrACrmq5ibwdUW/nUeio9K8JZpf0mGjZ3IxnvyQdzf/JTCApacgn4tq1QcD/iF/n5Blc90tW+ZJw3+3fcLeKNgQpT6LGc+YCb34t+s8OHfrPHg/2re+5SuAaEpPA8yvDU7zZ05dI/cpqQiGdMJ3WHZR7rbVO0XjvEP7BAmP7n0BR+jZkxO8pztrwJZy4rAlG9zV0sXtOpwOcr7I9ezjXdLZnFn8xHT5ZI9UUqB1ciBCsfBieZL4BRKgkVQy8wj6tx8sQWhp0g/BMkuF+9kLzqOYD6vSSiIvzf5XTk57yqdD0EqgDdldIKu88fKCAlps2ivKOmEEkj0C7ejCrNn7UqbOWtkhFOCZT1xrQa2Z5V7OrAY99HA69KGJFCkeHjGJFUBi7sQXVIMVra2ogEhy55AeY/9LDE4AA5TEo14xDFvlU82cH4iJo1s2YP/QDZmofLiYiwi6ihLQOji+p0f+2OUUcDaObt56a1tVPm2t+CrhWwq6Nu9BUoOzHe2ptIgUA4h3kvoaWY2iWpd9wXahBEatDm2vIPfIsb++8S/d1NntAxnWZNibRaTC04ZSSE5qbhK8DXeKYQGMWbbCiZ4uQ9oX1fBLA4S3T0kfWyoX/BWgqOvXOJD7ErLVR6hXNzMsfiWdGDKaQqls1JZ1aoL1Uc+v1gTrW5KMyVy+0uVBoZ78fEcXWFgVaWg8S7AaonAnuSLt8jJ1rLQDLcpx0AtSpkSxlfkChSrZEtziAxTgXE5ENYNlV+qEI6xbmDFVvsuyNfyIJ+dm2yVXy+61DxBeAuKdTEXHUFrwq4MJ2m+zyIeNuCNEhO9Imrkxokk+V6a2h14Jcej7mkkdxWK1dxtPE1gNZLxrfpeFRWVBCJZYNn5wb64M81PuWK80pXnz2bRLV6yLX0kYBQ0lhM0DMKYnZkDgVeG3cPUpZs5wcTSLvtPmdFMw2CGW3xa47nj8sKCNlu/glFVORufT2Wr/IvCsajN4iS6BsE2j5qTKErcpxAa9Wj6HNnVaJmTjTFfJMLyUihF0ikWnQe4baKomuO4wYTZok85Js3pYCxPsaGEfwbeYCP3dGEJjlPJ6CpOl2zpG+2YUTRGVQknMoO2JmHkgOYOzyhvkIG8do4+fe1glq+U78UkkXS7ABsmnE2cS8BPnO5gKoW0tfX205uz98PPx3ixVK1Wo2yak8S/HZJGMRxFfjKpw0SQDn27QBJaBCJfJSVH40e8VFhPWRnO+TZWTtufkVWNadrD1Icfdb66MUrBjLkJk2jBMgPThYkrJCbL+Uide8HqWJ4gMNO+k65Qn7o/JD+09/b6D1Tk8Q39+Kc8FTYCXbz9G98htwE9FlriojdhGo4oxUR/oPW+4nr123CCPqKrgI6/9XBMMJZhFiRzuose/XqIvxZ2tIjqXukO80/ndFXh6mZfgZK1u59fgpPDiZMw4DHeBDIRp5F1F+97RvSJxn7fc14WomxwubIKRZcJ+wkK/4bzYhRNMClolGURemuxJTMRZjgPM3F/ZUdB23RemoaLhHYbwF3ZV79LLQ5kn6VoGUzvjQU95/fceTkqRXQmMwjjJfTnQBSonD1QFUxNJZt5ZOz8f/8vp3PnG8tA5wvwDlp/CrNIl8nSZqB2V5B2557orpRvAW+FhiL9rsANTSigpsPbTTrREXWgx7ZusAEEUrTubeHS5MU4XIbsdseUXHW5fBuO+uptFdcvlFdfQTkqfHUHwGLefHN0coFT7Lou8Jt/lO3+45ZYyWBT3YVZQ7g1GtI/0XDwkAIIvBSd5Bm/imc++V7IkwWjQbXjCm/Rw3TEl7Aq4C9lO2hoGbdlR7nnB77ep7RNgviCh2Aei6dwHtCVR0BHMLHAhZMZOktEaFHD+TkUJX8mgODtMtjivlv8py5+nR9/c3xyIQHDn8Pjb068ysLIoxrSzfNi2EUYW4iaemd/Dxa3SG0gcNE6hb91CXhrfj3B5zrnvewZSRKaNagN3GN8BcZlHZtpOO3oZbvtbRHfTviE3uPWPACyTOWzny5Ba0ftmd/QfaozUNeHxODRlRagly5/j3Za/v7oBMZ/NLz49An0f3RyqEOFDe1sBrpG0BxqyPxoDZGEt5GnXWlox409Tsu8TNEhifvx8o6HcYyn3tqvnYT8pG11XxnljcC77rGwxqrRTBPDJyGB373iTYNxFw1LEKfLoJpTk6KWFufG3UFq2/mHyQ6Souv8AxgwcTjxWpQvPsObM9BNh06EuuvRhkq/IxKPF3PjwNjwfB+ufe6s3+kM0MGpv9lFzXMH5QRQDuatrrvn74bvPn4YXrz7UAgERSRt9/Tqu9jgi2LtU1i+w/PjPx+5JelSF+Klod2K23COF5Pgjp69LkVX6IwHxtHArsXFHsCxGeuMzh8j9M/qhEfRblhCj3ODmYGSXfwHbzbDjd4WU9yaac2nlMHZKk0mDB6Vm/iyTlOlr11cnZpfu4XJTOvimFJvX1wuLRBzylzmYxRdL2OBF83tfMG1ju5isFQmnqkCrILhw/HHj6VpKHem4V2D1dt6WhebNK8QXZwnTp0+C/zFMq6rm8dW8b0il5Srl0QhMyZ1p2HXmePVIlFszDyWRhKi8hoN5bXsFIP1YtrQkqNRNTaeGZM6NkGdzpnQdqrL3gHOfGHYixY4bhFO3tYIae8KC1AwA1kx8Aevw8TGBizrkHoPSpAf0R+wfwsAT2MLDCQNvBWKLF5JCksZLy8BcZZmaX0ae4RODJC6CfBnleqa989yvpXMwcYJhBQD/EdJMKQ7hVIRdMrqBDR9iYZMUhdUKGgSceMnlzf56HfbMhc+oAqYh7oPE51DOj/Hav32wGtxIiIwJQDF6tZp/Iq6455xzyrV6XT3KBSln5uTLhh/7qAr+6RiewMzcL1QV86kpeb+QPW1J/MDzGXWbL1ttleuCeiCrAKmvzOeAbJ3wKom39Hi2pPz5XVL2AHzSnoTcmOr4bw/env85mT49dmnk4ujk/e92iJa0KFPny4HqOVMWmOIp7gFJ6aFd8B6+tfj0yN6D9Ncfo9yVAbp4dbucBHcDlP4njuCAbge/Adm7+2kh4TDQIh8Ui6QRJOuxsgSXtiewdv6tFpQuGsMFK1WvgYwxr2s+XJBewNKIIi/BietlADFS+bPlgusz9fM17B5nC/RpMAgubJm2kIr8IxfONsFDtMCoqtTmSeuDEHD+wUa1rjRgMFrsUjmE0ugvek+WBOUSZiO0XMgKL98byq20dMbVETFzgYmJPiv39xvt9vdgWANU3STZlE003WS/Mwaqd87Dp6gd+EvltnKuZtPlznKwzpotbS+H3764HWV6wWpSxzlEdsAwR2oeuMQXS2gzNJ1X2DMLVKKqcP76eHfFI86zkEHjTHPfX0nirMdodtTvAilSzZjypq7rZetOxF5wC33yg6Ri+Hb45Ph++Oz3JUhCgv/iRiR5NwU/8ElWIB4lkFWF1YKmJBj9Re6edCgrG7aGGrwBq2AJiY9r2nCRQnrfinB+wO2/Vgb2ISPnB4LzHGu/cUZnmQt6vE1K9JrxjoTVfMVVIjLxyv9sGEybZo3e63d1qGr8CEvHqHRCrY9dXk8L9xiyloefwoWbTCpy44vZ9GoLvrx8htySCSWPRlrkULUKrUPPkUt5O/tVTi+0hiNTDxDpfDyOnpQt0/x0hJreDgJ4tQw2ugZfU0cWLRQdppU1rVF6Rm3srI1J7sXsYJoXQLRkcGKPKiLnIgiSneR33CkNb+lJ3gnoz+6+aO6URuvMFvIk9mqbRNQxBlx7dwIqrvLxfUC3aJgjaPjIExDdTGTAN/ApuvHWROWpasu6zY/T+Lry+YkGOnhAxZR4Z4KZqV3K3FPh6NA2qSO6GxHtvoay8tSelX08XLI+qdzVzKt3F+8XCBKHJjTAGy+xRgZlOBws3vauhQoUyDghfK8texgko/LQBzRYucY8ljSXCU2MNaGNi2bzUXUFI00kwAlIt6WQFPKb+nesr6cov5iUJglTds9bGsxT9hv30UhgTqVBaeyCEsNly+Nzd9hSJAQQbc+nUFTcasUKBcuiNsVaxihAxpzk34E/FJyBAgnJRdCVXOXWLUw39us+B0v0mKCUQasL70Eg4HZgVsvuh767fyy9xyFXdEQWk6wpn0YUF1DuG6h4zLXJCb+dF/TW/RThUmd2CTezZqfEyPGxs2p4xvYt+gUPZ4GrqpphiIG8CbehiJAPG1A1yKphqfqUWY00Uik86pduF3uV6QTHKifgHZ5w6QBSGLu7b5oFde4OUbFBnBJoOcMubRoyuNfiGPPQuy/xUBol5R7by0pRkMQ60Rc/SUBAhqIvVxyAXsEuY1qFF64Co+peBZ/6Kdg9rna0ndP31x8y2dOWctIg5gVDeoPln9Rx6EKDZpbT1h4I3JPsuh8EAq/D0p+psFHdJrIKUmjF6736JWg+fh++PH47dmbs38ZVgJG/VkAK9bVYZyHacqXqz1NJop63Y0FQwoM3L8BTo4hGHw5IALCkIvWPEPGPyy6Rt8F8B5NWc+HMExxj1s90oXfmvtAOwuMVRQJobYkRWGeN38+Odynm0TIA1Sv3b06HMKbhvwkIlhqfjI3C/rYhChJ30TJuRLr2IWQ6iB7sTUyrLGw69kx+HmRLuOYCMfhkTHtZ8EYIzoZfyKE/06OQcDFP/MxaXA3b175NRk+gvcbFwwN/VM177SuEgoJ4JroKM5pk39UrBRewLMhBpeiLNvKL3sS3vsaEEGNAtC7OzuXYXa1HKEJvPNmHi6+++a7ix3MHnoK/+0kwSzwwRTfkRx556bTetU62JFNoUW3vBs+IIIeW2C9ty5/ruX73DW5SVDV5Tnw9uQEVBlZ0N5lp9PaV0Wa/LtJXTcru8Y9iapuv7/4eL6DMVxkqtj63D1odVp7bS4kerrjrn4OY70f2vOo6ugomfqL5vdn/v0OXTVj7YowSs00+UfzweW14urEJ+hciDuxRtxHhs6CALRHquC6jJr4ma7pscG014L/o69Delw3z7ml9+wOwZ6SHcLjug7FxlJVd+JzM0ou5bOt13broNVWhSXWm0L5F/N+uViun4dCnfkSrZAiqcgtsCqov1um4R3YwjJ7rx3kQ7H+sMTa9RdH0bSqu1M/Sf0P59/uUKkm28f2yem02s1RkPmALS6sLz7R4aPQHMGCDLLxFXmV68CFGs4kzUB8VLuXQaIBpzL3aVtn/JdbEPkgeg+1z2B/NN9gTAsMK/c51B69QoxEdlVsEX6SmxJ+a5ribttzfLyWLY27CCmHjQzprALqUjHt9tU966VxWF56DPjCd3iBm4V1PAnACRB/7+A1cSsc9KItOke1bs9TdzhUnosUBYvusPI+KInrNKV7aKaF9owpLtwc4t8jYeSSjtooJGexZOKe+YATdrqastns2REkKEDTlBxL1kKiNbLacvwZIR8qI6y7h+mp5Q24RZcMOuxIm7iRxTQTwzhz9I956K1mkDQsThoS/TgQxK5lAc79q0l4G4z2cv+fZfk9QA+PO/ZcllY0FzbAtdVIwGwzXhtyGr3uyrg0K9FsutREh+75t292Dw7PP3937hr7NmrlrU6PsJyntN2OFKdWZKe9u++8cPBPRboL41ycn/nkF6Qx8w4+r/EVdejojOVYG7RVfQ2OZQrQDaV7BIjS+ly7wdOBSUjkC/eFK2dp4BluCIUJ8+jCavTZtOHCioP5aeL9O3SSCTpBY2TuZ3hsoLLpfOWhHltZbASovrZ+LXJCJAZ4Vz0YjX9AuRXZHHmOhUkrLCFT4a5aJ/peThmHEoBSkQnTiTQBtM0FMwjX2HGlPRk2sUFAluGS4+Con3b08uCgulASgFk2DritQmxLYaPpOXgqcQEpiIQVJgwOmyv1s3ClstHFdlZpm2u9rFqNYumPUSKJ2iG3EWphfDMxw8jbgdptrVRA8vRWdvnz6tKsZeUVyNmhne8P5iORaERuF6zeJzDGYdt6LzBxA7CGHHmF1SuliDMFERpMyjdnSP9PupzSTc4AIOGjTC7E50XwXOvPYYynvJTzCtfuz/alwwgp7hH8TFuNFIjgGduRYIufRqAH087NIt+R1PA62KrgtehdFd1RqHDHjhRp/o9SDI3G86gSDRXsTgiPn1nwiB5wv9Q81D+rwCeSVAU+RQBjS+yfU12Mm+sShQFSs6cgNUNngPgkTnK3wpSoxjM3kU0sE5L/l0I1qtWYlSEj4DWMC228gPjiLTxaS3JCKiW+WGFYXNfzRu4Pdy+nRx+/rnIoiaGFqRDxDpRF9uQn98Vltjnfx1eGBUK6xmt+bxUEG0lRqr4Jn7cMVDBSt+xtpJMjd2M8s4ETq8tkKXSK/mVr5xt7J5fhcBaNMYpFxfe2PsILmFH4RPH9FDjKfsxJmMaow9QxrPxaKEnoFfZnHI+mdv9jcu6h5KgZG6h5qIlWarnIC6Fb/8WL62IZ2vXLSz3c6QO744Hd4cCuyXtXo/HVQAMceI+FpsIJLJwwu6/pW/RQKViGchnkhYVDNi+7xlWrdaPt7+bVjV1fhpUCk3Djri8PJpUbEY7jcjvSo1wedrEpPCfBa6lmBvzmeLzuUwO1QSmtRCmHD0Z6o8UVJ7RdrscGxJ7BGRrOoZa0hwSTDKfQw99iT9sgNyGPlxbIhTZw3ee4rkGVGlUMqija+A1dfVi5cS0yKOl8AmPpaV+ioGzpwMhSaurki62iLEQMIp4EUksZR2Cs8MMdeKWI7A04rT6izfjsaFJwvL+GV9UO99VO98lT/e2EGNZPJ0I1fV3N9g2uP6lg+AV+/1rnS5O0xJaA/3E6IY3qBK+TrHHLtNiZlxbTqysuWjrohYcZeE+xoco1BAfDuDBMB5z/vNF/4kEaS/ovZTcaw8DwXm0QvyqwfReNZ33/s+yM5D0cg0lYYq/Ojk4/nV1w+BXusBpcpXUVzZF97GgLuJixIck3hHgDM5XBjnZq1U7OJegac4aJaWFOBZORrApXJL6SjDv1b4AUif8QxJwXYO4n103eHm5ld5lr1Y2gqxYegiKXQD3RavbfNP/sN39uN79sDZuD7R+ojQbDYnFLSBjtfRdSCwU+Ti32nS5H0OsPd53RD/0+9PV68IKSt7iKwnhwNLk0OMtM5zq3PHKD6REmFwEiFZgJ2TMwHT2cGZnGAQ8OkxDBU77uMps2X2GOhWAGEpgzX5GWPrXkZZ7HRTKatkx+u9aLNxVnGAkXXkWR8SxKqzxfAITyDCRsNk/tMFR6CWQzm2iP6lgR788TifM2fD7fL5jMKFFIT5yViruwfjS/+Ry1z+ECz421RKSiEQ9XCqiLZhMUn9R/f687KA8DSqwdghm5blWkLfrxtPYuWkL/FPUFZOiosQLQlLbceYB2HmsWNbmaEYqg96ESIjU9qgSD7if5SVQzul9g3xrk73XXu+nt0f5WwrCfADA3SghWeeSyxJygnrfWUSYjhoudVB410HArACipqjfAciNDSUONiLbMK9X1fg039KA2BR/ik4g4rK2Jf204hmI3yBMjiu2D1EyXaPRIfZWDYgnc/p2F1oGFYbiRLACQNG8ojuGu18ujAEQUQ7MpQFAlRI/iu/xqSYUuYYc+evWkX+PoohpHHNFPkL9Q0XBW97u7WtLNySRJGVpCba35I/4zgX/E4Xp4QuGtd09R5PZK+MlSgwJI097DtEvXZqFDLK0XGpg2alRMVm/UMrR0EZLZDBrLh8cEMeXpae5j/cOaNqVk1gCKAwPIRZAtUgIxzSw2i55QACpqcBKOtN4bAgFaEXqhF9mqTPULMNGfhg5m/pg3Ykxag6mtR//aW5fE0JMPqHhNerq1WjKTUbjp9h2d7dhRhp2ZzZ61pN9RGYudgEvan4UTEgJU3zjsp2nYFlOlhlo3IA7U7Fip3YftdjljYR5WrbkEwIDMjd26OQjjtGi/2dmlEwtFo5HuWrehwmIwSlSg260CGW4RGfoNbL1C1jyXe4eHZnBHKRcbmD+PMuldi3yT9IZ+inSURRqgpHpug/EDpZEV0xu66qDrbl/380sPBgMzqHF1PGMeyqjP6JNnia401UJ1/Xk4u+/xYfPWm6+HwJ0vDrF8rVsj3wwtXHGvpFnMTBWOKTmci3en5Cj4/P4Ug65T1HPH8CKc0GkS/yYKUYd0ovF4GYcgvPnqxQhMbtBJA9BYQeK0DAEwpOhSjLKu77WLgnscS9D5T53HAwS8nNg/yYP1rfNP7z4M339z9uY7b70yAB3hDsekXhf4aLRplVCekzEldMJmSZZjCDL1X6jBF+coCxZ/bi7GDW8i9ij0Xe6oqPzazl8tIgdTEFG/tdLaJZ6vkUUPublJBug9lYSADL+kYlRKEsBOraFaaNRQAaQXnB6sNhgU4RGB2UNRQAdsJanqMFYQKxk/BcqwEQUqvmkhF21LJNGlSRWj+dIeE5MWaKI9KLFLHlw6JCeQNsY5pbcUJl044RNmhA+Nf8kTJ4I3pi7QHLJ0ztnCuQP05AJ56yrlYBbFvdyDfISqIMo42Uovb24cL3tG4z34T9/sw2PNfYAbfUdzbbNyiiwgBotyvEx6c5C2QsoW1vHtFTBoMh2gnDoSTce9Wx2L0i3P3+djTMt6GTUFJcmhhTlG8hc0oooa0KxZg15Qd9qIwbAmzPGFNAqJF/RUF3nLeexgKPugffMpTliwWl32/9U3cQnl5AIGxFOJZU75COjsOZ5wn+Ohb/PCHeHimHfNI4jxcpiCdoAJptqEgmEc+NesQfTaBj70c+zmICkSW4W72HU+vSfEPPQ2F5PVhAdJfC4qfgUw5mKKijwkGF9FNf3eb7pErlaryTQqnGCF/4iMUul9ukXnSZ1zelHXv4rZhXkGMcffBW0KjXW4VpqiQ47PklYzKcrUNkyCZZrfUaAIgklpyLgV7xngIxiuCe5bQJqIH/yWLpmS4OK65Gun6oDWqbbA8KcKX6KUXzRrdW2nDXXE3qiWs39evLgTSk7br/Z2C/d6Xy0X1z2j5SQY39T3dpuqktXfRhWNJBc6DNs9+l4F+mICeOTGt4jliwmta1PQoFzp8jemHWkgFpn1U/Gu+NuiP0PQR9ABU+dsQyU6FhttNWboIgkp3bWi7RpRNgPQhhbje/T/YNe9PqfICcZLsrZAgI5rDTryWxneI7UKVPLgWdxUD3wKuSZfYpG/Li6NosRhGG0GhwzAlKfIu7YD2oRfDipFdZ2+btfAKruseY3a7ahGGIWfheOkvdLZeYABEULjoqPOUKkhTjrzo/VovHkgvnzqvRfrYxL7bgpRNa+4TexPSAAi9bdguUVZtAjHdW/7wNQUca7SXr9wypay5YCduwNqGox/xdfDmjewyMFit19JgKxOKrCDIqB0T24NIV/vVu1gb9fQsY6HP0YBErNIdwgsrWaNCMOQPVwkSXSrTtWpA3bA0/BXo3Po9ZB6coTyYXi90t6g16u139Qqr7fHCzUQnxTAQYgl7w4+5bHFWApaVWWMFESGe6XTHVQ466T6jRkSyno+oj6dBUFcb7fauxtFBQBOGYuF1AbWzvQ1GMU1sZxyM/n1ChUAPcPL1PCAyogBRQQULNAw08CIM4fFPXWcLsPWVmtGgTMoD8TIFyRWkhx347BdYjWC1en7cVE06fVBXcVgrGWCisSm6v1aS7RgMAr4xhHMWa3xsuj3TYsWovc61aVecXh7BTmVlTjEekvStCGIhRf5tP6/v3O+Bgxd4Xgm6DUH8YTZSG9geZD2g9mhKf5U3NEls8U2+PYKTCrg4Pn4GFdIVexjTySha1FSYeEf2tsFYkyVJJVh0kigMeg4ugZQ1gSojPcVPq6OrxbKAWsEevFm3oy3tSKoWCoJtDaF7VyvSWwgusg4ntSqHPPQQ1GVME6awvff9QRUpX5uk2hx6Wi9WbpBepeO/3qRYJqZ9wIPRqz26MuVst3r2D0CqXX/y+BmHbviPU97CGAjX43yoRRWw8moSuYqen844IRFCjnOkRAx/bcTkVsHSJZ3xSj8LokuUat1zk7fpegeQtdBq6iMCJffawd3wst2qir+YzTinLRUbsJpV2Guggne/dMfqF85u7FoVTQozJZemJ88Th/3UvlR98Appc+lFlxd6eNEYqTgQWX8a8SB6Mm9hJoCYzGMZ8DUKKhXGss42FaIN6Rmdc+2AZJDJzVOAV8YI0hh7Mqcz/ALyXfId83gbUHAMvFq0dxu81Zeb+szsGBDZ040nQJ3ygkBPX4ycEXMRpOWppgS28Izx1YRP0+J0NRkg6kJmgAuM7Da8ScwK72EJAB3sN2DEvnPctAkdi7dD1tGb9Kq7VUZ/YSGos1vVK2y+qmQIER3ULH6UM6XNXe1WHA1lAnrNVm/PVMpFirDa5whC+XrGjPZzjCDqFuKhPc4hybAzldimHKVKF+Cig9TWNST1722mRQmwkwPQuugwodAY9QTJen2iIv2iOvpGxEi35orYgOqrinMuUmR3sq8xU5v9nYlzzHR2BDzQf8WeTAw/DDVYiqVlljeCJIhcGBXJT6GxIJo2hL2MTrOKONr65/xX5hsyimHiJElJEMxlBjjEA7HFoV0dI/rtOIlJ402c3vJhIN13gWLcROsnHSwaj0ZUJnrSi0kZon4TqXAo0MQEq7LQM8bqRHPT4X9w4D0GwzFyXknlOrXIlTU4Ik1QoAsrTUeHs0bokAsUWuT5TxO65xSjoMrGqJN/uN5DUpmXIi7IG1DdAXGkprqnPVZg5y760Hgu+mI2nuc574Aguu6KkDG1XMbg7yQz15eQp4NbDgXF8M/Hp2dH386AeISjqhTP0yEv8n0R51TVvcneqRKSnSVi6pTOBaUzTiFL5QW/eNhGjw0dpv48VCo/Hpr6nrcNJzYQmygxVUdJiJlN22yJnxPeWvuXwcUvO8mI3T3mO9uR4VIM3H9pr4/T60S00L6pPN+XtnOcDCtwyykcBjzgjFskr1PpN1zuKZV3axf3MdBKRWuZ7btuuVQMh3JeFeBJUqRr6LAbqiZOoUJmXOTLuectW31KUhhqmDIrQ/yUBw+lCA2jFb5khS7Z0MA07WDYTnOJ08xyopl84cmXgSrVS5Dh9eh2ptGhKGChBvMXn5rmbMNuP5h4QJDEu3qCdDLDo2tp0AiLxYipsQXPz+x48JaMDcTxF0+Y1t2zKKr03GbS0oEhLeLUY71AYnvcFHKkbnRdWpVeTdHyyndLNr2NqVf4zXdHzHEJjmCGZ+KZ1YwaVxyixFaFmW8OrrRyK+Fi7366Cf2ykJXzK0QWdr7KirRqLgo8pg7RHj6Dw9qseBxrY73NWmzPcuu9dqwSr68aKy5MdmFSS/FLRFZybSt0BbEDFToCWsnhBUJMvqdbk/hFe8fUBy4wpNhrDl2XKxcQZU4eRY+lBygUoaTznJcdm0mV26GlDZJXlry7V+6gGQgY3kRFYhcBTnoE1EV6UvDJ750tczwxGddbup/+/liePb+T2eViKiOucgFew6MmFT1G/usBKpqa1hDjYR3DdGuTFdPa/qfzj+dvKdgLpmsPQUF+/yjWJuWMAVDaXvalmd5l1IXmuY+pfyidL3hEJhMNhyS/tWgO8fYEVHci1TUZDvtZpTUCExd3WAU0GS7mSSDvmI4PPYho+JVQPx7uoYrSu7lnRTG/YxNBLCpx5VZbrdQHRQi39VVkeLQzg6FlbXiAMP6+QV8pN8r9OEV98CCYstJ9g7aX9LDIrgVV8Mmqd/dbe+/4tdAMuma26zcJtTkq2NpzzG49xoy3o3eIOz0auLfU07LztoWAfYfseTOu5NeCavkhlJ3yq5sqiz03x/98eTzx4+2fNvqk2SQe23Pcnk0rp3To++GdE1mFg3fH53RM41T33jyyuYJ6Z1EhVa/ermCCE6ovBFXa3Xber20zMGx5uZcfTGIVCKCR7zjF3Ua9tmni0/vPn0cXnw8H54fnYGJV91EC+RROF/Oh3mOGWwDqor7SvHxpjPcrW4BdRHG8/jKp4zLipokqRX6X8a4C99SbKSucZCGboGW2CcGReRZhyxTh8tU3fhQ3v/LeRiz/IK5movDCkOI0jOibiwvICgyL+9/V41AE2nDoji0oVZdZDAkVHFNmsieullSeKf3X+7tyjgwdc+kJrK02acyfEmkP86W/oxc2rQW80CORIosFYbPvpMpGD4Pb4cfj0+OHsWqkR8cBz5cHF98PHr867/9N+c48RcEAZpuH2n7F4A6A65wD+XOzi/M+tympcXjk68/PXJ9540Qo13RgkN3tHVef/ly/oAjeuw+aEN6tPWjt/ppETQ/p4HzAeQL/K/Y6t6r1wev91/NH5TpOwkenwT7n96cnTz+9V//J/QQxDiRGEcgEizAgOheMBRulH05cL6OkiC8lJf3tZxTGuy7LJltv3OyiLzALRMA9mzYInBwKQzpQgawonut3QPjigIYMh2APMYCyTLO9Ps/1J6ZGLdGqsKr2jbUomByAqjpVuku+YWkDYedz5j2PglBourX/eW3mvi3Vk4v+DZJgm0H0/y+cOq0C4qvPOcfnH1vfb6DFUHwmqMBudDcx0OCpbNYIqkFQEkJLQ73N20Sal1meqakXGYJp0xMOemh5X53bxcjKuHJuCCea5CCLKooVOJpSVpz9ZimhC7jJa6JN07lxYC7ageIqI212iN/F8YCCGzgpUOxSQ+YrdfzGfb0jHmaHmcIU9GCDGEWH5FrSnlHWg3dZCsOgpr6qCwGgwqn98M56wbY9Lujs4vhyaeTowLT5RFY/ZvwR/k1ZY8WFbY4b1ivytmJolm5VrEcOvWDICHtiI+k4zqdl/3b7PWzOvAKSg2Jf6XV5ATkWUQ2waCsMVuSEkmn2vXnDlKjJb+XcAjL2xdn4vBpYgy46NW1fTF8u+xREE0MYb1R2njhj4t7BCDmhMPV0ssXDmZXA52uhENqTrhtrl3P6iA3bVZtJIWXOvbWhTtp/ZIXE3V3idsk+BEWDCZXWkNKpq9QsHgEmS0n1gwx5MTFN+6TNbjKsWjmp5oB5uFiA8Cqx5VVOB2XJRerbMrmT9Ur2lxCYttKn8Dc738osvzJZH823zQFCVauAOCaxEL5Llx0wjCTKyXEkvvRBT+hpvri9DDqMKvMixfXt7glpuFP5MeooHeshBV6op49OUZO39YDx+6DJi8eu86DqlQj4qTE2TRU/uk9uuV9Y6jSd9kRjrd8ygGqg7FF/T6k66I0GlUlC7ef4hlBvvCTb07XhVn5FgDtNiJLHIdMn68vjSXu5HDwMNZCu/vGlQdiyY+rrqmUeTrZHHMHnj3QaW1K/RLGpRrwgH0+OrlX37UdZr7pu3Rw0h3QmdyB8JLYS8rjk1rhlZdPGOdpCUqeKfi3OOf4Sk00r18mZY7XISm6yLxSmKWGfaolLqATYT4cFl9MuSMaU8wgN8+9NYakWAggFv0MbGCG0EVeyqkdctYqr012vnLaJad9zl6ZDa93ja50if4S2SJ16pXatNT+KnVoCgrGMnQJNgU48hVdwrNqJKltihwfwH45ZpgqYlKDxX193ApTOu4rwmbHeZFioKglnSPmwaToSmrNOT//1oG14Kc7eM/5P7LKiEAAqTrpVTCb4WJdUkxOSUdmsHqic/OjrgH/IjWXWSHgLL4HqBZ7TnPpNMecwexqFty1flpGsBRoC06/GOPyhu7AWLtrp81ML58Zvm3bQKabpldU94L+jfDft6iFfYfxO/dBmr9+xwLqQurc7YJHURRjL8AbTLdzLE3CzkHejPb9Hca1feff9fDSJElshJoC+6jav1S3+1k2KKs2HzfauFzpqcwvB5T7mJ2/sQq1XgVYq0KVdjNLO9UWTQFtY9SmVja3Trmy7+tt2bSptXlPikKxrF29Zjc28wj0jvACdL2itlRSuCxaUR81osHTwSLtqC80o8ETVKH/FSTk//Hq2NaGGa3/I6poVvXIHhZW3jreZPe0dMuhpvBYd+ntBzsUAIavvbNrjbXa4BLVcsOrXP0V3R+sYJT6Zrq4yfwquh0uguw2Sq6BB/mjABZNSFfOyiQO6TBazO5F0i8GFvPaYYpZmbalTuShfmoncwutaAyEmxBdD/NyePIsJSWun/DxL75s7JaOhy1TJOV64j3Pif9AI3x0TsSI13m/sf+wIU+gBQtQ5xKcDQQH754rhmIaHfYfwu7u40B64eHvm3fvQHFCD7rF4Q9t9mvk4J76mCKh+1VnX7rnneI1CLDshdNf1IuBxe/wM+9aUwOvVAP8CZNtQEHnu4vPPX4zz5b4gn/gebMglxXlHYYL5BVqX8G8eetaOLG3nTpB9+nDI6h2EsN0q4S6IFRsJYiMZGoWCN/XDSgYLgzmJBm2VzVRMiMFzIug7PFVhITOMyUIW95bq5sYxUhiyumDnIKy7Yt7bilDqHimMYQLjHw2plvSliDpneNTp98Z5MjC+A7cnmUDRbuOA6kLV8JdVq9bSD7hYxsoUgguz3KSnwhUi9angmDtgGQN5/5MZMHuOF8h883q3A7+Is8/LriCfkEg4Yd+Xr7ZGRT7xFblkoxurQEnWM7MtMp4XGNvAZEwPknRJa3KAYxyQu2G8/7Tn04aiEhUJXy8oJuyzXHTuq5j0PDR2dnjsZCPQB/hOGg559Q6WnR80bcw8o5PtZ0pSVGg0wWT+oL2fMy72FWiGqUrYKmyrmDWMi7bXqEDWOT+RtcdEqXJa7hlJvx+s/OKL482ssWZNeWQuW6dc9E2RPpZVqvEgOn65YTSgHr6dQFg8hGlizS28gYAt6RDUq6HK5cbVYdgtGqV9/3IBiRUYJxGi2l4WdEWXXOjlLIGK2h4m5TrrWxzBWjiCq0VMOU1Sy0zWegdMNJj3FiBqYZFdQe866elTz8EkFEC800xTSLf4V1qzKT43pc5NTDr4DgIZ3TWUnz0nBd5s04TBNlAp/FhTHejw3Qj1cKfJJ9rn85RYdILIK/f9eBb/rtIsLr7BNYuFcO7dufLNHNoG6YL6+xmnw1HegKCgb+H6s2hmwtiXndpMqabtSgNHQIpIGw49RE+4AtPBwVTEhXWI77CGCbKr9KDFuXJOMzw04PG+XeBxUIlu3peHu1JJPql3VZgNcC1RHecQl60JhevFA3F1H2FkwGqUuFMotwk4jp0ZB6f+u0Bu9Txunra3OWhSh1j7TjwKm9EmzIujJHI/rIreLi8AhbKRz9V+68dd7UjxF1Cf7CoMd6OW5tIpXJHayUdA3IyoInZjAPyZ7g9h+VBebDw+jNCfQH0Bxw760kwzTeo/ggcYWKnG3ydRb0HnHwuRXz/m4+f3r75OHzz8eOnd0PMfHyuQg2NT/DfB5sv7vj0+LTyo1jufFJWJYmP88UW90UWcBb/7oIknYXbMIcRLaD3Tr9txdIQ385CrgnQsRJ/kfIxUGZqwcy/39ZuatFqKyYYi80awGEy5KzsueXFcMgj0K68wTK/SFzUnlCkJdrEHIjOvxVgCmTFuYlbNxyDi0sevAKAggQx+KUoK/mfnyQhjEik3VWTobIhWOEWpV1KiJ2To20ERagNMcQDL/fxuxw3RhQVU04dPWYas0b/HB6cS7MgHo5HpOw2+LCuZsrB91vEz8Sw7MgmhHr1eXpp9fGFU9lu13Ikib8UKtusYXXwyKjkmSoUuQTFIHuAzVAclkSc9jTsgrGa3MeweuEdP+G7ZTLDF/DHfhyTk2v0XKEXNRClfHx8OYmH6oc4R104Wm6+tbQuC2hn0C3H0p1ohHvosKh7OGct9VNeWv82wkQ7QJKk5WK+XDw9P8I0LqCq+pkTLZBDToBMcNfBTwJHeBmQFlkd4sxxLaWt8bSb10swqsH0n0hEozXXxCCPJlYoLd1lfq1w+eLvFqfkr0sU64Vx790HmdazNeSVsxhjexvzQ1RQWvmexKilbQBpdtRIPBftlY1hd5GvUxABrEqQgLcR+n9BHIEcIz1GZuVI7Rvt2rBypl0WBGygJjRfWOC34JoSt6IbA5dEk7Aano+nwn17okhKaUPn0CFIBqBUYEpr8aRfLy6mddvtuttBfl0OqazsRAjYX8OoFerRomW4FBCXQfka8jWknF6HiCZtiBIwahe0u+2qy8iryVqc1lRymOc1RtcxTiruXQrgl7Q0QR60i8P2ng751/51gBOh6Jh2k0CLugEyvAxSdzO4E/9WiK7fCtAz/1ZE66US2F8Oa8GQAbU4MK3Tzan8XHooMNRTqBA5VpEhrARPqA8Y0FdSP7bkbtEwLyWfUKFnZq7JTRCBopGcT6Cn3k3v5/MAzIyxu4KViq0KpdBgXg69c/4sOI4WnQ0ieBbydrNYheTO0CqhdebzcFIsnlBRtt0shdmO47P9EeZCcNxuly+nhVWP1KQYepHv/a6n6VQC4s7uSwowF243OrqZBIHw5YRxcRezpNyXY/q1rFOddtsSxC/C0DXDk5NMQ3e90HJtAB8LqmtmCxbVo9wLpYew3ko1CpH01r0m7EncvGQxcBCfsvXKUvYNqnI5OjuL5zmeWB5791amcytmU7YFwYGyxAYjOvXAJlRCOsNbNUkUycBzklJ4SRSShSTqNNE9AUDf6LhB2gL5Lsv6DaJQr8E/R+In18AMO6IaPT+hrv1IEcaHygNFlmV8l/j3uj7EiU+XSy3znWo3S+r4oYX/7EvfgzqhhjtACGZNHhdAhvu48yDUw8emPLlWa6woJE6zcRlmEeWGfCqypWVIaXDyWnHXR0MauLhsZ/5yMb4SCzeJZrw9DWqutAz0TRkRbQ19q94esM5jnspMXljpkMuy6C4kQ9m8fUxwKBcmZD5zN/IvwvO1n4Q/G4qXvEcVHTyueRnZagC6xRtqUcfviYc8Z8fOMk12yJm9MwoXO6IhPfKH+IaxB8w96zmraANdMDEODIjFxYiMuFWhLgI0GFGY0tUmYKvU5WQB+QkUaEEg/FHrnp2lEgAbrFWIU04Hhfwi4gx3fu6WpfemY1bbVJ6ZDuDCelvVrnT3IuvZpPkNp9/sTfrS3eZiPfCVjnUtF+hc5LHlTS2Xr/B2wSYgAo/w/AdJwzkloKTp67ug2eMmsCWNdwVumtBgU2hWxfiIyjpyogqjFCxEJeDjekS1GmFpUlnmcaPIlVjL4bZy90OwYMx4NrSwGfpQU1wLdDNKZCv4vx56MlJgRLGEIm/Ws5TTwM0LymCUkblKXL7VBh0ibpMD7d66LGY2jFLTYu9icfBXjMJMPixfqjGLrGR10Dn9GXlVpOfpEvTuxaXheCpnlxvj5Vbz5d3On84dkfuXnB/3YQAf2iIbZshHzaZhkqKHeDGJbimjanJPrhHHn6Kv2Ic5W2oHbkT0gUyxhiU1MCWABlPGxUCZ6tEQEFpmBAaasV9bvK0iT8dYCArxL306G7UxBBIKoAAdil4RCmoY4+dFiAb+3CrvyKbFWSpCsGaqyEdInvYFhhphte0OCHXyGCT4NkWfe+3z+1O6VAJaFPdIgMFZe3SQcwDt3Ot2m4w89VdQ8FjSrkaNpF/ROfR/spw/B4YryhFsIuU8FT8VHzoIIQ+UgeSSlLwq9WxNftKbjOYhH4NvigDApkyIBy8P2u02rbom8NEma0l4hD7mz83mKJzgyXed1NDjwtjYRle+CLwd0Qn73VcfXCu45LTEO1e2VixgUkW+PCy14GJGUg0IC0NL4yCY1IorqM+JOKWl2ZugTgaz3xMkwcJhIqQGCQ2MRne1NNjlmyiLvNJcOYINGslJzbhDy067Pvfbata2dw+s6AIDjYlMZcjs5Zq8Z8nNiacnMX1METg8tKrD5uVnuVdlom6VM42xaV/yPmsZMP1bI1PhygbyRIVIYnrVihyZaKBjKd7+zA+k24wuXq80nomDy8Bb0ZT96iP8bgQxiDZFKnMy0UEU8JG0Qi4HiuLWd031xsrhgXpOFR2IhjwQ4VkvRNQSk+NSsASNRrdF55HaadAS892N8zR74uis2z87ev/m3cXR+4Erbs7qDryK0Jp0ayOITGgoCaXASyEJJb2lxyIJWWMgtXZZFWFCq8Ms5HdXYmxQ3zXcUT3JBzQnFiV/YEzhGTDbtlE+WdZJ+U3xXsQ5n/qdDNVGdZpfTLmIsgS419BXafTEh3m2RKkfLurYPLIq1q/hPcDXAWnhNTv4YWT/YMlpucKZp20nFp3LYRzGBY2fZLp7juc2QS4sY4c2OeQtvkZReZ1tNqLTJCUPReGw4oIOu+DmfBiL/f0WekVF/oO62/nyVavzitxWFPCPZx5lq5gIfRTMoluQ01995RRZ4yyYZkBq4eUVOR9xcu2dIBDbTuixSApJJHUaTjHNcT5D6GBE9A8atGFEjxgts9sucQIzNKVBQQxgJwQUDeHU8zCVhg6vEbMi3nEBb73thH4pvFgkXJCxCj3iH3HfCMtBN7uPaYeZJnutui9O8DQcLSDG5UznLo1LvcR4kkYpmGSQi1tLvpHycilYaAUDbfWwEcH5sBndLuLbZbQrICnx8WrAVuI1DTLXaAx+8JpESoMn1PyWhBatD5NC2X9N02syNVQnKDWE4RQ0vICqrNI/MC7V4kqsrmVR5uQdDVuW7MRqWkaNvH5hYqQtit+lfqPKNnL9KVedDOtQOSOKjKvgkVjFwKDcOv71cc+5+Hxi52C/aKe4yt2cgeq/XFTsC1dtCStemv2H46UiuW3pCFAh9UMxQKeLiOBMrvopoVLCK3P2k5shMbAGPYobGmAUOsMtbzTpTLdwD3so28PHvD29Rrk9vTdTfdJE//6uXfSDcHlll/30pTBZ7AiXWxUuP8h8/yV65XvdM3JC8u01PUmRdbnN0RBrxSOfOpqywg1gyTMlViM0OY5xV1XmssA5p3aGuUVWrg6fCbk9bdrwJaO5l88gvwZM9BCB5ZauAmBaIxAteJlcr3OAISyzYCh4Mb38ksJg43KkDrJua2hYAcW8b4GuYXrYCMUohDZCsD3V3a+GX42MNfzmFP03xa9FJxDWbF/RNUkfUJTkJNDvwYprT4o87T+l7//f3rcst5EkCd75FblsU2emCm9SKhESqoyiKBWnKJJLQNNdg8JgEg+SOcJrkIBINgpjY3OY0xzW1tqs9zCntT3ucc32sqfdP6kvWX9FZEQ+AEhVPWOztmXdIjIzwsPDI8LDw8Mfu+6+MOGmN9s21SYWAv78O9jh3i2D+SB7f1VScWz3kRnljuxyYlX8/V3Yv5MuwXxy729B5GZmCD/9nb0iuSvF+9t4L76Hf28R3yLnu/fub30MVEaaSPTej9ISQtLSADUR/Orz5II0NhuNxJREAF3+f00iwKxPKj6fugHXFgvJhQtzont/20XdsVE6NuVIgkZ+hhVM+L1c+EEXrYfw4lQOAAFK//e3dN02nHD6b0OoVzb6SSDLXhKG3MChrvpmn4zSYSo9iX7EoBQr8wKWUfDXzk8OTA6ABI3ub2+0l8S89wWY9xKY9z4L896XYR500bRD7pQDuVAG1ogzfl1CGAU1Llle/z2zei+7ei+/Oi3Dbjij2HLwlY300vu4W/36RalWK1Xx/6y+r754VnpWLdUqlVINn2vVg1L16+elo+eUFQOW2CHUeFZ6XitlBcF1j6qloyOatFi5VD08LAmkZ9iSfDiolr4uPc+GAAggEjWoSWW/PirhSsD/HyoMq4cHpdrBoW7lxQuGnNFDLP0cmqoclg4qqvhR6TlwitpzxqtaeV6Cx2fV+LEKSFcOEwB1iAabfc66aM2aMc5FGIHS4gHzpeoRyZS7ertKtVpJwYIta+x5WyqoEP2Nm5hz1Fc2s1hnkIjlDcCtEWjhTd4ReM3J4l40erokvzLxyPDfngy6hpzHd+oE1pb+3LRUxTt1JtGCXeVUpe2Rw4BFHpP3rgkrEhvj/gn9NnZQUyiLVjQ5GvLXotfh4cF2YhFZUsQiEu5ErFhpF6vqyOypO+MH5I7oMAzQaS9LYYSz0zgKFgzmVOBtARkqE7cohn+4fdozDyTZdGfJLCzeeAsG2yww30bQSnpAXr1p7NwZhm1ANBbFjyAiB+g6QByj4iZb/0K1Y0LdqEUt98+jEoS+oWMJ+TnxrsdaOtL1of85DRtGn2CHY3yosIhrjoeEKuog+2pnSpYubiWAYpFDqMv0MPWMPBguxcYfDpCz0XCs8Nu6fFBLO8DFCKaQ0yOqMdsyGkKIL1Bv2vpTQBhfAMIV919Bc4q32NRQSm/6/w9u2w9u0TDzhIZYkBsCG7L+FuPlJuUf9A/CnsOBimLMsZ+Y2+UPFJDdTUYXUF5DVCSDPWAQ99lwLKtjOEbLUiqbwcPJRFQLA1mWpAqcv3vt2MRUMEiMZYpg5tRVWoY/WxKFZCYFsqxVSRTY2NbKn7AhR0JJduxd2oPlDKyFluGSfMqOR4sLnG5vLpr1DKCd/OQI5ijHUdXFkxqzNcpEzhzRlE4VDYAzZkCwcfwzdBXKjDbPiRVNJet5k0is8T/2o2otC32ZUqVZtcbTqsEG0YBcg8cMQwbdT0GqZDW1vcpnXTTbhz9ahqQnFZY+FicTWsFUnzf42MaBmSZDulkMB7fDpPm6aVuu9GdpbkcHs0Ew45jHJDKKj6VpRBuLWWn+QKQFTkKJWNgINPIEZGFDhxXeBdUNvonfPsFNK3XNgPrBNn/KTepzoG9RHzawM0m35U2KYayshe7+lspb5gdvAfwvkSXneloZEMjNtDIbMB5Tiwgrv3Keff08K8S7DrOixTEME4RubU40hgXjptK9yflO+Y72g/F0eTMKboeNxAYTfyHx8P6+NA7782k0vVlgVPA6iPzJDIW/wGm9npVgCnHFYHejEKPVdNn1A/2ivPTqKGSsohR2KX/J+NgDmKiZ3cVIFV+8KpM05kc81il7O+2ptcuml4WZ7dNiiwt9GNO+saJ1+5tmcCHdjFrXxrLd27q8jTVtWGPK04yC+9lLvOBkXmBY/6G6WfnTUghZZTqJql0bHE85spHMSxOs/6O4S/GcYPHd9P3JL5AS8GzeL4ZEWZx/EdySeLroFdXO1a5Xn6OLC3PX9X46LZ8+9oYTjOO5XNywgYpmg8XiQA6r8FPu243bF/3SKOr7+XkO+3BivRlxG+7V9en15YfW2cU7lxBAwC68uPqAgWERmTxQNHuXtBJwB6F4hmzMvmCfmnt6OEbue6dsg0VJcDPig7e+eXOLmG2L4iIxwybLXfUAZMU3JIFdXLauj0++z8gXnuFGYER5QlQ3npyM+WjaiSWOv5u6+gb+fYrttA/rnY7vf4nswIu7r+3g9HWlsfn4BSfxmte1/+/mxLTxrhx5nLiJwyl8x9vf/oZKm3aGf01zCPa/muu9QylKebewL5P58jZzkoo0CEyskZgG0bzvq4DKyW/A830/lyeYEZw8z96AkCXkOU36fme7JIZ9Lo4kPZPSgOLLtNWDOZ1xm0paPWy9vs6aWdT+IAxGydZtgwBum3bKhC3Axlb5rP+7IKSjPubPhjnz0SwxkODGGG8Ib8XHU+Ax00nY9/yvZCNF23rhTXu2GXuyBgiLCl49R31Kax4D7PKazrnkNX2t0HGF73RpvaMtOW7L2UbxOTeqWPMrV8zBMeaCyYeNMymXgzPuLVn0PktbUlNYHCe23BeG5WbyFpmUfQwp3qjGHL6WZr8IFkTxKOuKOM7vvs32n+S4zCvlyRT5cnExLaIyC7FzesMbirGBI6FQsx1L4xhAu0T0mKIazwh0Y/RpW7COeK5eQSWcq9etlhWpC0BFX0T2w5jsh/5eyr/B8IzgkCrQDuOcW9ZwhohrZPhBbDNpIKMFik+Ca4JKp9YHLQee8gMO1UkWEFDIiJ2odk3TSyYpbAw5Bluk/V/iyD3KfIL+TRg3s1e12nkRYL7jZK9guDf6+eWCQoajkJ+Ixo3uQHHABMNNzK9nOqpg/KXYuSXhSqik9rTYky/Da2JvOLhx0yr8U27z6B7HsfnFO44TqpsTjAeHJkPWoAFQa8h8a3LJKMWDr4YNUynOzURmGGybchaMx+jiPIxjfkSeTclCRvd2dADNWluFTS5JMkAyvql1J9FDcLVRB+I3qaJKXjHK6leGBz/2/jEuIi9spzp5mYxaFkyim+FcAmoux56YXpJzaRewGsI0wrGq+Ianp0XZr9KETeYupZYVe51HEZxtg4/dcdhrUJMASb2jdqG7Zls8Z/xy7enTWmXjmPVny644uSnIxqtssLsCBPzm3dsY5a2Ay55BXUQ+S7Fsr15zOOiInFY1sjFQmuSZTISXJ16EdjGHAsre0+nIQ87BMYByvGmDSfr2QibGaEpDRRFaXUt4IYhS6m/DBZ67xlGiiCYTorCXkwEggXWGFtueUFjQRKuBoV/nbRvVjt321qWPQHUvFMS4Wwlw2c6Geh1qFvWYXU7Tn8kPtPDUUs4YGgWLvvZCKPfIBarpE5fw/A1bfqrIRj9IBdRLbDT/wdhojEDMiaH0VdCPGV7WBSM3bwpY3VaF83csjkNlc0l5Y0WktO6Ifie6KKVkDDkqGwVj22ErNVVZ2Q2EE8z4OBpiYlhZ2Gw9XGYas9QqhKZg3iqUmrgmf3hz5XDIKtNCMq3bzJpH4vO39/nk0gHdomUfAyneLEcaf5zvsI7LZDQa77VuauOCMQto12Z06Bx4+fovTk9aZ3952mzbtO2QggrVmw1L17nT9qz4venhLE7Y8pJ/o0A9HTUM9SkafaMDUwr5MTv5AhVxBEg31afok64ZFFCmMs4Zs0iaFFrVTlTgg622zlK6BVMJoEJJbCVAfDpo5CkNMpRCn+n5W9/bNH/Ql3SbJ2mNzp1WLuLMQ4WIeRmBVXcTIrM8Zr3sniWyvKXP8yJmDZS7sL8ZKzN4iR225LNxIdBZQVHS4VXS3tyf2dvBcNTtjyk8QUIVu2UQYl2vgMhV9ybzNufiEt4o2qftonbGJmmEA9jFRjjcQudLULWP+Dpw9S3afsPqmnsDCjK8mC7wgHQfDhZ3jZoKikdv8dYSpIiqFJKw7uFoRKI36sSIT3lU13mKIW2HTlkKS9qP/sIqWq1UsgsKtjdue7X/m30ow+2sV/slfJI2ivLaX3ecFcCuHwzWT1zoXPPk+uyq1X334ezNKTS4IpiSvUCe6E10h9cfdcd9d9lsOZ8ODNMMOdJ0OXS5LuO9odd1SsvaKL51it84x705bIeN4rlv1pf1lwJwze8VhHPn215I4TaWQ+dVUQN768wX/Vm9XLaAUhCuEc1XhHi3WMwiKHMbLu6WPbyJLd9Oi9hPiRZGNdf8J851kEmCa/6KKzBa+BspoYoyLRyPeiLhI2N6sEZ1C00UKKGKwOKqBjkY+GeSQvpbnM5vyzpat0URHd8tmySv5bPjvV9G4QPMzo1k0cV/BbpoWH8Owkhvyq91eLsUVSgCXj5VruD/sGQTAPLJQuXttZNHlxyw2SRiuPaSyqNRDuAEuTD8mvPK6y/nI6d4EzXPHUXAeXBfYiJivlCVBA/peQzC7vt371tlhVJ5HISTskAuRXd+gsLatiSbwuozYHzwUFyGG8mbLJwgM+wSPYrxFBM6nNAbf0fywv729vrqK93OjuT+IhqrRlA1adIPQ4sBHtxBHscritFokZVj+WWSVNX8PRThO5lNNDVL/1r0tGDaq/o1237FJLwCrIHbYJcTXd1KzvNohwk7vouCSTAMy4QUzNYI5JQN85XDL2ZT9nv85lwF6EG4iaZcThPzlEx6gYinD+FiC+mkqp53XBfIlar7KyzmUxDYJsXfXwePZWqX1zIjE5WJEhkUmgWT22kOha7wG4w8/QW5biOZVCFFKafFVg+bKRTXUjOLq0GrF8P7hXPyC9akmhYzaaMkoSTVohxgXO85Jl8AWTiaj8ozu5+KRCrWfyaNzsPJ8sG5oCLO98P5ttkUzpSddDAYOKVSiXxiHIyTAn0GqdbxGIrA3EK/XwQuQclgtsBQcY68doqPAIdy1dSc2BzE3g/YbzeTMuyuK8NpeO1uJI++f5ajiFMsKi2RdmUl3iPJ0mAdvgWmGN5OxDFoC71kbqKq6TPgbCdUwsf3pRN3hPHm2KuKeEy9ZBTUTDICAYWGJ9u4v13U4P/XxW+OX2+hTLKyZlrHr4vfnF1vosfrZThaFDEept0h3d21nNv4ozSqrfq64UDnVjHSI4qPNn9IZtjRaQtNU0080c7wGHt1ffn27Py0KbaclBCgEae5CNHYI5YW45DW+ruV2Z1YZzEjVRtplcwjW1s2nM42kMRpdgTJHLojoX3yYTKb2hGo8DQNdXIzVWoysyCnqpAgtDYETT5lAmZhJiGpZ0U4C46XD0W0A0Oaz4r3UfIZX1Cs5P6sGAwtezHEqy1rgdSCWTL8XhxWINH+Yhn2ixIx+O4RZYUwqKkXf4cfE/ZpqfYMIfU7BcA1T/pYQ2W0hTezroTuxVtQNkpdTGeNQ2ljf3//Eibv3yTZ3N9g6j0sWQSW9HE4iG3eC5SZ4ZH8a+6GzvAhkBjyGOFQq8hJ6RuVADxn6uv9LV1VIQCxxlNFOTUijN4IY2LzlTl3KOiGM4oyY1QLuPhqLaEQOAsbUE+/CVWCnl5G9d7u1dESLIFzxKEfIrM8xXfmLhweHqDHpmsyC486gZcEiI6fl65MQoiu5M5Mpo2LwWvN+8QYFdY+ISbtjr9mGi8XcXA94jw866xqMJh4bUHV2nUYXzM9oOQ5paJQWUilv6N2EI3EN+2JK6i3hucQWipCz1fYf3wRkDxOr3r0KuUOeOMWi0T0Ff6LdaARgAgzBR9QUQ8Eijuzr4ZjPx6OfSwFz4cvfDPzqRlNmXZaIE9/GN9aOPd3Qw6eLOYNAzPRFJS7uYGthzMYYinVW1hkgWnng+/jjWA7+ye+D7gbJmsE0GnYeUdSuVCgHd9OQKK4XXxZbN74q7t8Wl1do2+SAUa1S/e27YxiFOQ52V3zFhDb5jZk9/NVwgy1Ebja/5h+jMJF8QElYzSaxiHijhRpfFQmOusCHqbfVw2YJjAZ4pFbzdv7KXQxZaGui5m+lX3ODHd2AuQAmEfXVpKiFaDS54aThQTwVIzTympL9iy7rE26yhTii8Ef3ZDC/KEbDrlUlYWZYDjWclWMtMvJUTYw0208awfei+2IDXN8V0e1BQMDnARalA+SqIZFIvcrSoxddJ2nTvWggr+/co281RgqAV5iaTvP9k/Oar/14QL+d3F67rw+vTj57v3x9fdO88N7+PvDfv3Vi8rauVQdqRObIIzrrw6er52frLzdMfy7AXI5hv+b/fo3NQzbsdqXBQpgq8/5DcsWILKeXZevT//Sx09H8ql13PrQRBT4GYoAgUB6Z6kWoFaf8ReoeHrdPHU8EVnxk8C/brWc2dEzeCNQ35y2js/Om7CvX58eNy8vAH6tgh0x+gHYZ3cLJwoIGZi7Azlw3QmBqlWVs102AiNnO88rtXEk0+jKBGZ3v1Ew7g0CZ153vIoxmfUWJZZs3Dwxn+pnRtNXtQlwEnzBOTo6UsnOVQ56uzeCfyIJfYgdSkBDbwHXJ9cQXfB2GQ7IRNg+CqRrIi5zm8UZ5meUxIlgaXEN2jkyTLMoalCSFeDyU9moS0vgUqZNGyWYJGuDDxfND1eYFOj0TSooFS6zi/JxzPCiuOPK7CS5lQ+64x6JN5FkHpzRC+imwlDl2LTEJSpjWfd9SgDCSMZJUNovayOsQTda8NpcMXb1Uu1m7bzHYom8KfwdGgjRzv1mNA0WvuxjjM43TkV2x6JxCR83oPDOb0KVyGpE9zq7mcUiJodY0MC7Lix2NoJCs38hjPHarG8guljUS1XAcZzGcLHIRA6az8SL3LyNqSGG9ri52zIIzzrcoy6/JwseTPfQz0n30KdLWgJd+oRGBJGXdFzC+1cKM1SWKEMrrF0n8AU9++H5LfA/d03YCUT8OTB2GrVsCjzj/c18xgi3L7O5EItVCTutCUe0vEH12UdnRTivUzZJshqxbSK2m87dSOxQzXuyjSDWkTZYkhZdZWj0Et6gmY9rB6ZTC9S0QXM3eArojkDpxipq71s19zs0ncaRgxZx8J2l5qTZ3D4aeVLJJ9no0Mx9VtkVFyhKuMTVYkTmiweNByYrgWPmOFxEhMLa3WDqpAhIWSN4JgcjB6ZWKgk2bK+h2upxd1SbPDBtvatHC7WfEyPSe/hcnriGLE61aSMK7Xqt0lF7dfbuTGH+acc1U+uhS5k+LMyTJrVR5l7baChI6G2VjE+BDlcE1iYUHS35w+ZdgQoPEoXtjcAuO0+UTXB6u/BtepPlum3dQUyiY4BLb7P2qL4+bbac1vXxRRO3RsfTMuAaThQrAb4vwDGreXtlgN9n8DDR9ov7aPhQdKzPnD5ZfXbzkHDUJbWob/Vtlu8gEmqF8QYrC0vtOnCYHk2RVPcDLkaPqqSqa72s+Eb9Aq6euLa9fO5zFpW/9jd0Rt+ncSewO9gtqzN6k8/tzvwXdWeeww024X3O5qzOb52msoTlQnWHuI+mRsyCYuSBDf2E0niiGG3NyWLa0DYurF9R2afVSqVeqgDvhNLXx+8NoIa5e8xinffh63S8zfvPZfxJgryLDUffs+GoowjC8BCvjO1Bd5R3iPvNW0QNt4itS0P0+E1a9oLE6v62vW/dGOCpffvETMESUPYFwjZY7OSMlrdnfHUAvDiGZVwnpAHB4IyGE32GAmmrunkkrhHjeXE5ixKFMCsUsBeWihRfr9YPOznsJt5RDJ0ICd9Zit4U1lg4D1NA9PLitHhyCcfrizdO87T14QoE+CXa+BIDkHgxL1H/RS/ldqpuXCyh1EQGsI/OKwIL5MV33/gZopqc5bRKxrcPdYisfaLLIe8qXJdY7ZgjD5pDAcUBcFbJJIVteUMTyd5y6uzK4IHkxrs22q2iK4XW5/Qxvs88DHznV/rvJ8t1MMaZ9VZA1DHGpw4+wamDLkht5dX+/v4VsFXgjb3pQ3EwD+4nDhVzpjexij+CQQ4WZPFIMVCcbxrVWFla4JxDP//Ln2gMMTUuy/BxEVPv/+9CXfXlVw2EkRyzvvzGwYQyWM4T9II3pNbUTkbIe1nSRKX49ksKLOaSVpyNUCPlEg2y7A3+8NwnPxSfjItPBs6T7+pP3tefNJ0PrROX7WNLt2Mq5MvlHLJGubHI1XsyejyDrFsJTs0nEOqfpbT45fqKT7+OpmL6EY1vDYVEpi4Cz+GG9iFZaf4p8/z+yaqGScexJhIO/trckMmrldvzgjPQFfQ1QAFB4lki8TZSo5mhO8zVG+bppkWTKAihGtEzdIcPdcPxhpSID3B82apH5GSE3kO7yq5JD+1aR249aobXlqU+zADMGsS4fBFtrwko9LJSILD0U8oouvQxNDpMXc/9DXTyAI7x31D8F1ezf3iN2SvcV/z+9OLd2cUppqk4lJfWaHlurCj++Z/+M9k/OJhFQME1tMXwnSwc4u8JUFdnF+9QsIUiRzEEfnv0zH4LMii8eBG/YAW2vPtr5VrdC5DvyJChT0wBlb5oKTNmCcX9+Y//4JLNOLyrsRNoF3aDAud/R3ph/NC5utHsyiWAgPwUjKK6A0D+ke4E8C/DvXGd1af6KhitV/frtcOKJVwcDBzN9wD8H8KZhyAK3JCvYOzp0G/de3FcJfzy0EPZjX8XneqeeXMaOyIA4H9e7UN30UReYK9//uN/MkxOsMw/OqubzFuK69Pmh/OW87//p7NaROv9+quVQrDo1KCLiHcGqCuessZlxloOtbCY1j7I5FfB4q6uLlVfwdlMLlPxCy49+Ib943Xor8v0pJitz+qN5ZyOHSjiX8G+AFVwe1jvt+sGkp0tOKOfA6D9L6jd+vmP/53//DdznqoJ4LUX7PZewNHQQ2GG27WB/a8EsI55n849q2dd7gkZ9y+msSRjyDBDEFpAyDdklMwuZkl/SlRFBovsFJmnzRi5mbS8Cis03nFMpZld6ujZL1IZMxccGy0ZB81EOVxC1mSPLxLmXpgVgTmlhGJZxSfFV355fQ2si1cPM4qjul+OwUoNP7D8hFmRDdKmm1l5/ilRG3e73avDeOQp2OFT1gaNQxor2PMBHz3LBXz0LBMwzIIdAMNAS49TNwLBOFOigJlh3ghkhMB/fdn6jn2NB2k3boueyuqgWvzd8Q8JULZ7sLEyNSvAySeClPFZlv8fed3/D/7zX1y9D28946bOtgZw15j/5utf97TLp9y66+/9ouOtxc02HG0T5RLHWrFmiNM6QHGdl0Asw+CA2F0MH9DGAeno4W8VTHE6f2ywjIgLnvwN+RFDpjcO4qNkE6DQAQEm4BgdoCmMLsjuHx2EJ4cD7Pjfl2O6eeX5dLqIX/gMWBmUHTiT4T1A1GfIOWCF0Whg68PIYLgFehpRClYYlYaTT+EceDpxnlare32K8lkXBC5mQJ5Zu3Q3xcOMUzYMXmG2lYYPM5haaMUud7DYcmn8Ef6F+vPhZBFJrJPhQxgtQJ7maCfm/qQoZmwe8oaiwWkCFVep89eT8ZNB8cl3T94/aabOXWtKEsHHQ7rxJaKUNXDOtOoov38OYQUlS4Rp5NnpynGnUDXb9eIhxYZXL4zgO9ioKyveaimNh7tCuOviakKoxncwE7TZYawwZMuEzoylaNnz5u6PD9Xej+12pXj0svOUAhFix2HmMElJzQBQZ9h2CUM2D1rwNJ3D4fAtvMJZ0EAECpLGAcMBUlQ4DETjLhc3RQxOPRii373EMUM35puYGIvxLDm1bkq2024q1++NBG2m7iRSKZT6Izjee8l0dzPtFY2x1YypkfCAVqWXE2Qonnjf2xMNiREZtho4R29H057nxpPrKY+cZcAxg0PYDO1zFx4mpOnS1OpO0Bm+JInFVJJiozFcXiOSn6jdNq7UumEzCB83YqsMfqOFyXmE6XAWB0tB9RsHh1iFWS2TE3mEOvdH5MKUm4rDlcyHZBf/CU31Js7p5duXit2gC0oAmyLep6rUTnI6pZiD1mjjg73yS+hVPvqkBhELlHj178oKFmqSSmMlnMjdaHlzEz5QgyX+jSy5BMPtGtMdQ697wNDorwZUQB532f3d9eXF+Q8gt9PTyfXpcUs9tK4/XJwUnMr0eaWC1+P3bnKqUxrwwXI803bAN7haKDd7EPXDUPIbwlgPMHJKLdEZPYWJZObg4gsZXfTwUcwG6BTRDWcwv6XfpeP57RJDi17RF28wZF09Bu/tdgfTfrdbEA0mXkf0RyBUN3Tl6+D+TVzhu+Fo9lYV9Y32SsFggJkgqCHPLRbn5Kzq9O+mYX8YNTwXTVMp3wNdcOEquQNgDfc7mFwOln7pTMchH1rI7Txgk2aG4G5sjMxe78hhWKAa0gTmhhqFfefsqvzmoul4jAA1GVsANJvf+ZvbmAXhXLJwcBOXk2ER5q6DH3AXRYUrmaqabaPN6HgmYdewfxjIYIeG0KWamCiZfjZ0AjGrfyrIpIOlHcmJtgNwCZ+LyVIaJLeqZg6/PqhVVRPTRP+w1kuH8oxQmBbqqxCTaL+x4aBIYQEY9OkDRuuAwdYRvzmiBIyREgU3Q+t9BjRBUQKubp5Hk0/wC+QbDGYg4a0jeAahDdiMbvAc6O6IE1kUzyE4/gJ/6ZdhyDFqy3DLUODo7dAO7C54I276AnzFd+RfoYsRrP3FPHzY3BTw5v5yPpf4hulxr6gWgUXgpdyIPAsc7B8aYHtSru7gsXo5cxZT58W2Wczn1kh35gSPEMVoiC4K2JuzN9HL2AB6BAKqinrD2RFB0kQLQxi4jyGG+dnSnhXgXS+bdJB3hU7rvFktHdDErdP+hXyneRcMpvfwqQxM/vys9YPjfddqXZVZq3V7fXVS/j2+2IJLfHMSM8D4fkRh8CECZJVN+0uL5/FExlueG0yJIFNNXpP5+Kbm4+uKeKSFZcEKmKPdpV4pSxMJR914uFtY+/LLwHMIRgqiuaUHHH7oC5qYqQmsQGyepHxBk8EIX6gGtaNRbLjXpWobAZN7ijEPlY+KXmc448jrYrbEkxosKHZw4NtbZL1y5OYDOKxBDjLE0Y4LpVJp2xyEvSaza5q/UwAb5z6Yj2FFqzmzZViC+aKo4rpmAq9t3gRw8yhyAPFMvqfgsJAnQz6jsyyQiFKWnp28v3IABDD5/kcQMkEAnVLwNMprOig53hvFrUg23Nwl9gHbwIPfs2eKI3GoAM4jqgrx8hmvnefD0SN9E18R/yXtjeoeOgQhWjjeVjyKVMqYNLXKe9carANnih4xMEGwRSzuXJ1eO80WcKv3m+E/Eife0M8TFP3nY2c4uxuismQUaxVexkljh2qrPbvaMldghsxokujumDl/inJpWULx2I0PPVEowW3dgNwCTQtO0mbjjscuhcrt0Mx0UpAQCkl1cAaK6Pa0wuYwWQEq4hUlbkCegH0XR48/QKeH/SVf19NZBt1fsKYyHFcKIAxLRmcPao3+UHI0T6sqKHAZ7vt2ryxnpYSdeT9tvqeD7Bo+r9lGN6tZez8c7HfqaCaJD2Jc11n/OHHohRjjddZ1elzOR/JRTIjqaK6ZNhjCEtoxmEqk7ICwiBj5SJFc8x450FRMjU70iFHoBuGkFEZw2nj0WKuaUjqddpsfXgPtTk6bTfHxqRq2+ik1goYLdKXTnlseDD+VoQUyU3ZTAb0kglf6CtgaVDpNwGq3DcTUOPw4Wb3unp9dnK5TZiSkcHzdbZ21zk/XP//pn5y3KMu/RvFLTK7eDxd3U2A4x8vFtPhaq/qOQWRqadMRH2BcN1tp+Nzuxlbb1Y7UxnfHJyenF631z//wX9XLHysHB+3qy6Ovx3TqaJIgrT6SFvR19+zi7eXae4enEWRL5pnot7DHyLlO1Lm5yNpo1XZFS3nsJzDTaJ3w1k1bCPbgt4bGFCVPdFKPNiBFi+V19/T6et2u7IDUwYuXz17WntXGKDzsOjCsPMQtKx1qLR12c0qZSMIJ8Fibak2Si2Ct4LxET712tVwrVzp1haGr8yKXMGPk3MuOwHb5NmPapxarGTiUVgCy5gqzbnGtx78YJZ9crcXfepFlmb8dMCWnIz1CRvV4GTak0MuMMPcWvJqhj0CXCJ5GW4FLjSzw1jTG+XI2+RSMwoFDThp1PA1M0VWLjZb9glNTFr8+hR+tOB7OGb9kzxrhiVXnVUOyD8H64mxd8Ob5s2cHzwymw/vPkKP0G0d+Z7wErtIbwv8W98PhBOAhS6Xqrp9mZw1FyPpeMr45GW6phEU98wEEDf1bH6czt2NBkFakVsZwaPeIpGFTAYHZkm4B2EtFQuP4nXnCN0MGLkFkR4JxAS+mIOpNCgmKCiEAqy4eDh2hePyC9FOpdWcqfZSmqYIc53ZKQUX9jAWoSK5hqxWZuY7SXuzWhmkhSL5DsHNGM1Qd+rHPkC7l500Ynq+GTg23NSVda5kPiMUGhgY18UU2cZSqzFaR5dInRSAF/pfQB+0xPFqGap9GZGlJ8dtXFB4yHC/HbAmDLwv6VThJMYW2Z0e8ZR2wZ0W8rcWvdP6wau1FMo8MrkNjdaOUCw+1Z8/pS0V/IQ0pPBxUElWsnCr4tqpjX6aHOBSmpI77Zca2LBiWsf0yNlW2T3w2j8CVToGokboWV9AvEsEXkpwJIeijBasICSLr917CGsfVFKDcE8m2ptZ9Di665TgkhvU6gyNtQUoDykbH0j4opMbEbedDc/rNh6Wb5Wg0Dhb9O2/utqvFow5ewXWeet/WfyzRz6/8b9vfv3/X+daNE0x0UZ7aOpLGAdLf0OqPg1W18GztNeSH/61XSL/zn6r2UUOxQ9ukyPBwgVtKCvNBHcO12oYsC4R5iKqwRNEJPLcAHECPrPrI16Eq/G762MSWkMvJx8n0fkLQpaHi1krQlNTL66oCq5CpO2RLB5yHb/rlUlCKKbdpSs4bW+FaglwA769oX7vAzFmaLSd3o4Lmfbne3atFPZlOOehSwi59d4TmJ47bRbrSKXqXI7ThmkodUZYPQfy+B50g9F3JC5yFS+/PiEvPcsLbtMqNIn3WdHSBMXTVkRTV3V06Bnhtz7XPE453jr1Ds9AeMvMb1zgGOd5Kj90aiwQ+xlKXyddQPwrENrrAWxqKX+0iAQchJSjS/TFk9R5+6mV+UksnhwzR3fS+q8Qnlr8Q79DfVOpYScm9MDPzUmXnHEUgc/EdLYWPBhzbLin83Y6yy0dNV9r5B4dO6pJpW5EcUF0V7iSRCZ5LUmJF1OrYSd4zKJ/Ob3XjrghD5l/ruiMqOLovltYzRCMatnkXj5V2qBK5noMZFoRtVz+5HKsE9hHyGjHyLfU2Q+ntBsWS2EmDojbmP+esCJC/saTuMTVgKASmRieRZ7EXV+mpKrqBWJzYlIf+Tnh/LpYYRWsyCDFpSURZyAz7gSxECOIWPLi/Ba5HO22XWIIgQGugV5BJ4duBAbqoUKQSBYGRVBO4P06aaivDwnUclUAlsXZfFb/BjvX4hWFzl0idkXxBiVGxi139zuAgi+WEo+LkJ4yw17uEjUc3GHX35OprIlffxaT4sb1X6Gx82W6WUapwQTClfGedtOImtuyWcvtY0FY+qrKw+CM0AY+l97Xzf/4kL6RbZL3d5N6ostK5NEj3w4xuCsgpBaYRPUjEtsUUen4HAka61sWUjpFhnwwB58N7ZAKoGn+M+osRjBqmL4tKbvbWpwRhPoS5TcrEp7Vd3zrtx/JFJ0MHFEeNIj3o4zA1WilGL3Y/Ei0wgvk8Dhq1gs4dsFz0GzneTi3l7fRXKZO7PDEnL616XvmgQWjhvizWEp6pR/D5ajbCDKQBGt/IVtkIwlwUeiZI8dP2Rko2EGi41GNovXxoymGssfqYlJk+smj0EQek7Zq3yZvXF/yUG01Xrv9ciXGoDhL4m+4mO+s8vORmptHGDGt8jUW/MehCXo5WsWdezhpEaTjVK/LwNYL/klZAQ94qPayKLerjDRPnOTMTuTi30+mALpE2NRrfy6J6AffjGwqhiArV/p3DGoxJuAiR55NeSa7qXjpnV2dXsGfKaxi9AeU0jRMP5DRJHpBcMQrHQK1gApJFhObf96SQQnCwdtGwaRjAiiVPzzhO2sv4mlofb6I7tK3rwdql1BCbEZgvFg28ZpS+O7MRtA6kDG/CIVqeTwbTseQ2Qm0LR7JVuW1oKPkadUaeZBtbghnAijmdSckO/KE7sOSMRWqvimetwZdRE4fXXyjUbInThwkrBVa816g0HuQILrA2mIz2unQ13NC5XPDRzU0+okTIHua9xruhKBpx7BrSWxcfnlWO6MdkeM+GYO48Cuq1yuELfo1Hkw3kdNF8jG/OQbhk5NZlGvgBfirNhmSNW8wrg0npudCGNgbBI3ECUpYXo2WP8oiXTy4a5gVsSU5sGwCBcDl8ICaCQGAkjkcLtAZuvLlo1jNgGSJ2NUFZYtld7kUXe4GKw15Gtlw32VM4cG0qp6jmp67t4hQy2Rd3hqJGW0ctSjfLBaZci4W02HAKhTs46kt+GeqR+RXm8gtrSzY/vkrGKkgqnczCSks/wcV9G2glVrCAeR+gfncS27uowmqtuKkkqRlpmPeSAnPFjITpLENybhfvgxHuueLRCuzNjMwcn8knHD2b4GWK5Ojz3qXZ0u1Ng/nAk3tYoEDBESl7FKr2uCk/M+Fz3rkyKy3RMuxyhkKXoTfiJhpxO410Y1sTOhUcXApWbieLhhwEQOUnkv7YCN/BfB5uC4sosQ7ZxxVeHOXGPny+NfahDqBYrfCLk+sfrlqXTjmOrAAfD2o6+mHMtkfJqJIesmDuAXp01nwjxqRO4IjzCChtU6HRRnAF6X7B4aen+IkfOnxJdx+ZCThj/c9y3EObxIZW65me0wm/adki0ONnnTE+6J7pzZT/jTbEx1x4GPAsWwDmwFaCRlsMLDo6zpUYXKiRM0wsZPDc7Kz07oqxiGNeiXmFemac9OAZxhzt+gE6jvLA+XY/Das1XnfxYCyC6GOqjxxeoN1JLT0irSJoRjgTivsoI5L6yiHqEDA1SooedtG6Dx59n0+jGHquDS9ZDwQf0hHoYC/6jx9OP5y+yYjamB2IDsDkhqLrZGWKp+h7chgStNUNAl6qPTC01mmzdXbxzkSImnuIq+WEUEE3iXCyTCesDNRJXQOPYaUK/91yuCTWrprfUDYm/gPFAOAecBTArH4oh8VkhzoZVgj3WhXLUUqlExyPFF8Iohw9YEuAUmtNPuVGCyY5bPhx1+1m3O9Oz6EfifBlSYbchnaUrzr+RHlTXHuQVXcS64hjHf/CJQSM5Z5TliKbGoW3IeD0uWsJkW0IPsqKTkUOz5rQWJ4cSqf36WCSnzlHubojMSoFOBE9ua71EcGLe+37xjRLwUYqE9dG07qcxSNBTz0cIzNWCFXJCB6yl33AldR8q4xYpNRCKohn5oRf6ZlZx3gWqmd1p1og+tSd2rrNFOt8zswnIujAKupZcy29O/26ExxYuzFUBRQwe0NWkbILX0LVOu8X0L2sgL+64YweJA4P6jJF5xmQWlrNeg4vkq3tzDV1MoPIc5IdOrb3gwkrvTCC/P1Uwp2y7yIe5lEjiSlr5iAPDGbTcKLc0RLLw8wbggYvKslP5oAReGy+e3558n09d1BNwxMW1Im2OTTj04RF8vinHpKGWkV7/3atZYvEZhZbK2/tQz/3jos0aYJtQxu0SvIXY0zUbG+ogLUopWF81wblvX3o+4l5PLsLoqHHJruIEDEmpS1mhxaYeMjHEzNajn4oWKra6C87DkEWkWpPERiI+/iHLy/xB9qmYyN23M2ZaJP4nluA29SktKGNhMEbrcUhHpe8DCbIGxBeTVGUEmeFMCTeCG9GaMe8ypyYsd1wNnOuWzsqeVWXYE6h3txTUoHieHt58tYNkkP1XYNBLMUKyd4EFWHaN52Cecubyw1wxTL0eg5zZ9KlPrJ55Za6wQBWQDxyacVACU1ZPSlh6DsKW1hBFzNdNDLgvT27bra6J5fvr85PW6dv/HzCUgUOVAto5vMeg8ANR5OX/nZyKz2Gw9HAMfk/1yixhLFBzKZJrH3NdxoO4SKvYaHmaGnSnZaO1BVefQy9MfKy4xsqNYHOIE2auRyZwtAZZDiR75hD2bpHthlS5mLLPFluzj1Ctu3WTqpkhLg9OHHfuHFkpKvj6+PzcytEEsVGQhXW2og7aAhKAMGtlmuOcxKr1flo5vrpmObxEXy1Tp8S12YMa5J1bbmYdtOMNdG6wymOQZJOhRF74+ChK96IDUNXJtsMF7JpaooNtL8B70TfjVgLjyGtKDQCyAtjZwmjQ1FH5kOSKUjnzT5ZeKGAF0fRcv4p/ATbQqKh1l0YUSyNSMQRNN7XTqAO5dbEKB2PyqGSNfD9AIZheutE4R+GpYQoF33kGGjGlEnTlz1mDGYqnuR0pb3p+CGpHHK2ShcGHwcYeSBJVe6uiSVUyAPdUH2TWEloFlIaioxliof4RvZCSpWluYlT8yM03v7YiW/STC1CHCN+xAGMJcrvDRedr7Phor6HJnynDTh1yE4AXu99rrbEuLNqJCFnhEhVE1BFLY945FNjLmpnAd22CeZ3jONfg49/qVDm5jarm90Y+9hc3nG+n0Jc3fe/5IzJgpiZ/iBOe6B7qFMfrDecVHXGH84koIADdCVSroWdLifRcjajM1JGYfOrqiGuyRkHRZpf2PxLR4fbW8GcQT8rGnAVaxvL7Rd4ErT3ucl9jESs1FfyzTi/GQQIF8Mxpn7IOhQgrm0dHbSjBuezJW/+85nJZYxRasQ/tfDOf1DfO+GbZrqg5gdTotebGv2ygu2pSYfh9jbtaBpEDbe1Jl3dIoeOaC+0IeVDsPQtODXXn89fVTvEYsWvlA40S6CEoWDKsk8r8T2GZ5LV5hsKhLHDNbIF/d3nyjxd1iKEbhzDC+3Fw8auASqF0fS+ztFC4TUqHwoJYyR/L4WIBDntkPUbKq50qgI2hbP1GUn0OQAPhR+2YusQf2cc/HbFYLUKQiriL3UM928veYfmFNUFW8GpGUY8HOzGDLfDnSV3WB11x5bY3oaTMLqDefkTzJFghpETJeNeez+JkmTwMOdnfI2JQZxGIVqgTGMzwiXmxgunpeYCXfLOLg0JV0lgUg+kfeXouRgAxh7UTbrSZmVoS5gwQS3kbsScPR95y6BhxoOTMNkYqqyxIXT2nmH6041Gy1szhlX7r4+LfxUU/1ApHnWLna84xVSBoiluTHeJN5CxgwkGSEyg9ctjhhVXCmEjfBiJdQ+Lrjk/zEBwMU2M8G8xRjoI3J4pdg4laTF5TQcjOhhyN0hyZdAvybDFCSXZsUQaIPsbWMqGMJs6bwfxLSqe8iRIWCM5vDHqDbMXMfIN1fGS2OzJqfkg/9I+U32kLPVOpsvRwDTlVqZogyHeN84flYFRHVU5fdSI0GYXXzmnjO6aRLS/aF5eCCw0s4wjLqVKGnH2sKTqYNqlmZTkKa7G1yF7mcHIdj7Abj645lE0piKefZYzFUQem00YPOcSb28PetWlse12SZbsdjEEVbcrelO6eeQT+tMuZlMl8+rvh4+0v51hpJP5csYZLaPwFihQ4j+ePDXP3rVOr98XBIqfdqBAfNCt1OPYVxI/ljudaqieYVS7mOJuWHJ0bDvjyIb3JWzVRCdENPaalTZNI41N9aBiofIlqlLBkf1vydNE6Tp3wsDf+7971cbs'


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


def parse_saved_setups(text):
    """Extract up to 4 `tuntunnel create ...` setup entries from a saved benchmark text report."""
    out = []
    for ln in (text or '').splitlines():
        s = ln.strip()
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
            if len(out) == 4:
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


def matching_benchmark_for_tunnel(d, directory=None):
    """Return (path, setups) for the newest saved benchmark run between THIS tunnel's exact two servers, else None."""
    def pair(values):
        return tuple(ipaddress.ip_address(v) for v in values)

    try:
        valid_pairs = {pair((d['iran_ip'], d['abroad_ip']))}
        if d.get('carrier', 'none') != 'none':
            valid_pairs.add(pair(addresses(d)))
    except (ValueError, KeyError, TypeError):
        return None
    for p, _ in saved_benchmarks(limit=3, directory=directory):
        try:
            body = p.read_text(encoding='utf-8', errors='replace')
        except OSError:
            continue
        setups = parse_saved_setups(body)
        if not setups:
            continue
        m = re.search(r'Path:\s*([^\s|]+)\s*<->\s*([^\s|]+)', body)
        try:
            if not m or pair(m.groups()) not in valid_pairs:
                continue
            setups = [item for item in setups if pair((item[1].iran_ip, item[1].abroad_ip)) == pair(m.groups())]
        except ValueError:
            continue
        if setups:
            return p, setups
    return None


def optimize_tunnel_wizard(tname, matched=None):
    """Apply optimal tested parameters (--tune + pool) to an existing tunnel without changing its transport."""
    d = load(tname)
    tested = next((ns for pid, ns, _ in matched[1]
                   if pid == d['profile'] and (ns.direction or profile_direction(pid)) == direction_for(d)), None) if matched else None
    default_tune = (tested.tune if tested else None) or d.get('tune') or 'balance-speed'
    pool_map = {'gaming': 16, 'balance': 16, 'balance-speed': 48, 'ultra-speed': 48}
    goal = choose(f"Optimize '{tname}' ({d['profile']}) — Select Profile", [
        ('balance-speed', 'Balance speed — stable high throughput (mux=8, pool=48, pad=64)'),
        ('ultra-speed', 'Ultra speed — maximum throughput (mux=16, pool=48, quantum=64K)'),
        ('gaming', 'Gaming — lowest ping & jitter (mux=4, pool=16, flush=0ms, pad=0)'),
        ('balance', 'Balance — lowest RAM/CPU (mux=2, pool=16, quantum=8K)'),
    ], default=default_tune)
    best_pool = tested.pool if (tested and tested.tune == goal) else pool_map[goal]
    if prompt(f"Apply tune={goal}, pool={best_pool} to '{tname}'? [Y/n]", 'y').lower() not in ('y', 'yes', ''):
        return
    edit_tunnel(tname, argparse.Namespace(tune=goal, pool=best_pool, dry_run=False))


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
    if prompt(f"Switch '{tname}' from {d['profile']} -> {pid} ({new_dir}, tune={ns.tune}, pool={ns.pool})? [Y/n]", 'y').lower() not in ('y', 'yes', ''):
        return
    edit_tunnel(tname, argparse.Namespace(profile=pid, direction=new_dir, tune=ns.tune, pool=ns.pool, dry_run=False))


def single_tunnel_menu(tname):
    while True:
        try:
            d = load(tname)
            st = subprocess.run(['systemctl', 'is-active', unit_name(tname)], capture_output=True, text=True, check=False).stdout.strip() or 'inactive'
            matched = matching_benchmark_for_tunnel(d)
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
                optimize_tunnel_wizard(tname, matched=matched)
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
    if not isinstance(value, str) or not re.fullmatch(r'v?(?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*))*', value):
        raise ValueError('Enter numeric version parts separated by dots, optionally prefixed with v.')
    return value if value.startswith('v') else 'v' + value


def version_key(value):
    # Compare canonical decimal parts numerically without Python's int digit limit.
    return tuple((len(part), part) for part in value.removeprefix('v').split('.'))


def latest_release_version(timeout):
    repo = 'https://api.github.com/repos/mahdiweb3/tuntunnel/releases/latest'
    with urllib.request.urlopen(repo, timeout=timeout) as response:
        return release_version(json.load(response)['tag_name'])


def update(tag=None):
    root_required()
    latest = tag is None
    tag = latest_release_version(30) if latest else release_version(tag)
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
    update_label = 'Update TunTunnel'
    try:
        latest = latest_release_version(2)
        if version_key(latest) > version_key(VERSION):
            update_label += f' {B_SOFT}(New version available: {latest}; installed: v{VERSION}){C_RST}'
    except (OSError, ValueError, KeyError, TypeError):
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
