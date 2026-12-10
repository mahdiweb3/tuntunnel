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

VERSION = '3.1.2.0'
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
# ponytail: give every bidirectional single-ID transport its own opposite-direction profile ID (e.g. tcp-stealth-direct, smux-tls-reverse).
_CLI_ALT_PAIRS = {'faketcp-pck': 'bp-direct-faketcp', 'bp-direct-faketcp': 'faketcp-pck', 'kcp-aes': 'bp-direct-kcp', 'bp-direct-kcp': 'kcp-aes'}
def _cli_rev(p):
    return p.get('direction') == 'reverse' or (p['engine'] in ('backpack', 'rathole', 'backhaul') and p.get('direction') != 'direct')
def _cli_has_pair(pid, p):
    if pid in _CLI_ALT_PAIRS and _CLI_ALT_PAIRS[pid] in PROFILES:
        return True
    if pid.startswith(('gost-relay-', 'gost-reverse-')):
        return (pid.replace('gost-relay-', 'gost-reverse-', 1) if pid.startswith('gost-relay-') else pid.replace('gost-reverse-', 'gost-relay-', 1)) in PROFILES
    pre, _, suf = pid.partition('-')
    cands = [f'{pid}-direct', f'{pid}-reverse', f'{pre}-direct-{suf}', f'{pre}-reverse-{suf}']
    for tag in ('direct-', 'reverse-'):
        if suf.startswith(tag):
            cands.append(f'{pre}-{suf[len(tag):]}')
    for tag in ('-direct', '-reverse'):
        if pid.endswith(tag):
            cands.append(pid[:-len(tag)])
    return any(c in PROFILES and _cli_rev(PROFILES[c]) != _cli_rev(p) for c in cands)
for _pid, _p in list(PROFILES.items()):
    if _p['engine'] in ('native', 'spoof', 'split-xhttp') or _cli_has_pair(_pid, _p):
        continue
    _opp = 'direct' if _cli_rev(_p) else 'reverse'
    PROFILES[f'{_pid}-{_opp}'] = dict(_p, direction=_opp)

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
                           log_level='warn', nodelay=True, keepalive_period=60, mux_con=tune(d).get('mux', 8), mux_version=2, mux_framesize=32768,
                           mux_recievebuffer=16777216, mux_streambuffer=1048576)
            else:
                cfg = dict(role='server', transport=transport, token=d['secret'], bind_addr=endpoint(listen, d['port']),
                           skip_optz=True, log_level='warn', nodelay=True, keepalive_period=60,
                           mux_con=tune(d).get('mux', 8), mux_version=2, mux_framesize=32768, mux_recievebuffer=16777216, mux_streambuffer=1048576,
                           channel_size=2048, heartbeat=20, web_port=0)
        else:
            if role == 'server':
                cfg = dict(role='server', transport=transport, token=d['secret'], bind_addr=endpoint(listen, d['port']),
                           ports=mappings, accept_udp=has_udp, skip_optz=True, log_level='warn', nodelay=True, keepalive_period=60,
                           mux_con=tune(d).get('mux', 8), mux_version=2, mux_framesize=32768, mux_recievebuffer=16777216, mux_streambuffer=1048576,
                           channel_size=2048, heartbeat=20, web_port=0)
            else:
                cfg = dict(role='client', transport=transport, token=d['secret'], remote_addr=endpoint(remote, d['port']),
                           connection_pool=max(1, min(d['pool'], 32)), retry_interval=1, dial_timeout=5, skip_optz=True,
                           log_level='warn', nodelay=True, keepalive_period=60, mux_con=tune(d).get('mux', 8), mux_version=2, mux_framesize=32768,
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
                core_cfg['upload_target'] = f"https://{endpoint(abroad_addr, dl_port)}"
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
        # ponytail: h2tls shares TLS 1.3 download_listen; exit.listen in core/split_xhttp.go is plain h2c.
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
                 _self_path().parent / '.tools' / 'tuntunnel-core', target,
                 *(Path(p) for p in (shutil.which('tuntunnel-core'), '/usr/local/bin/tuntunnel-core') if p),
                 *sorted(BIN.glob('tuntunnel-core-*'), reverse=True)):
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
                        if profile_direction(k) == state['direction']]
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
            if getattr(args, 'direction', None) is None:
                d['direction'] = profile_direction(args.profile)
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
                    d['direction'] = profile_direction(d['profile'])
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
    lk.add_argument('-y', '--yes', action='store_true')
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
