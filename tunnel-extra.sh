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

    # --- Kariz Native ---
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
