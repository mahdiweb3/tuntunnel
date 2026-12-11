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
    """Direct/reverse label for a profile id; single rule shared with the catalog split above."""
    p = PROFILES.get(profile)
    return 'reverse' if p and _cli_rev(p) else 'direct'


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
