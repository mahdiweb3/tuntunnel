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

VERSION = '3.2.1'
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


def compact_transport(key):
    aliases = {'gost':'G', 'relay':'L', 'reverse':'R', 'direct':'D', 'rathole':'RH',
               'kariz':'KZ', 'hysteria2':'Hy2', 'reality':'Re', 'vless':'VL', 'shadowtls':'ST',
               'httpupgrade':'Up', 'faketcp':'FT', 'pango':'P', 'xhttp':'XH', 'native':'N',
               'httpsmux':'HSM', 'httpmux':'HM', 'wssmux':'WSM', 'quantum':'Q', 'tcpmux':'TM',
               'mkcp':'MK', 'chacha':'Cha', 'stealth':'St', 'tcpraw':'Raw', 'split':'Split', 'yamux':'Ya', 'h2mux':'H2M', 'xray':'XR', 'tt':'TT'}
    return ''.join(aliases.get(part, part) for part in key.split('-'))


def transport_grid(keys, default, allow_link):
    current = keys.index(default) + 1 if default in keys else None
    page = 0
    invalid = False
    preview = ''
    while True:
        width, height = shutil.get_terminal_size()
        rows = max(1, height - 3)
        cols = (len(keys) + rows - 1) // rows
        digits = len(str(len(keys)))
        names = keys
        if (max(map(len, keys)) + digits + 2) * cols > width:
            names = [compact_transport(k) for k in keys]
        cols = min(cols, max(1, width // (max(map(len, names)) + digits + 2)))
        size = rows * cols
        pages = (len(keys) + size - 1) // size
        page %= pages
        start = page * size
        stop = min(start + size, len(keys))
        rows = (stop - start + cols - 1) // cols
        cell = width // cols - digits - 2
        header = f'Transports ({len(keys)})'
        if pages > 1:
            header += f' | {page+1}/{pages} n/p'
        if allow_link:
            header += ' | Paste link'
        header += ' | ?# Name'
        if sys.stdout.isatty():
            print('\033[2J\033[H', end='')
        print(f'{B_BRIGHT}{header[:width-1]}{C_RST}')
        for row in range(rows):
            cells = []
            for i in range(start + row, stop, rows):
                name = keys[i] if len(keys[i]) <= cell else names[i]
                cells.append(f'{B_CYAN}{i+1:>{digits}}{C_RST} {name:<{cell}}')
            print(' '.join(cells).rstrip())
        footer = '[0] Back' + (f' | Current: [{current}]' if current else '')
        print(f'{C_RED}{footer[:width-1]}{C_RST}')
        hint = 'Invalid. ' if invalid else preview
        hint += f'Enter number (1-{len(keys)}): '
        try:
            raw = input(hint[:max(1, width-6)]).strip()
        except EOFError:
            raise Back()
        low = raw.lower()
        if low in ('0', 'b', 'back', 'exit', 'q', 'quit'):
            raise Back()
        clean = raw.strip("'\"")
        if allow_link and clean.startswith(('tuntunnel://', 'TE1:')):
            return ('__link__', clean)
        preview = ''
        if low.startswith('?') and low[1:].isdecimal() and len(low) <= digits + 1 and 1 <= int(low[1:]) <= len(keys):
            preview = keys[int(low[1:])-1] + ' | '
            invalid = False
            continue
        if low.isdecimal() and len(low) <= digits and 1 <= int(low) <= len(keys):
            return keys[int(low)-1]
        invalid = not (pages > 1 and low in ('n', 'p'))
        if not invalid:
            page += 1 if low == 'n' else -1


def choose(title, options, default=None, allow_back=True, exit_label='Back', allow_link=False):
    if title.startswith('Select Transport Method') and options:
        return transport_grid([k for k, _ in options], default, allow_link)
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
    except (RuntimeError, ValueError, OSError) as exc:
        print(f'Benchmark error: {exc}', file=sys.stderr)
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
            data = json.loads(item.read_text())
            if data.get('name') == item.parent.name:
                out.append(data)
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
                e_opts.append(('restart_hours', f"Auto-Restart ({int(d.get('restart_hours') or 0)}h)"))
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
                opts.append(('auto_restart', f"Auto-Restart ({d.get('restart_hours', 0)}h)"))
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
            return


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
