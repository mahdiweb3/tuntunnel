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

VERSION = '3.1.3.1'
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
