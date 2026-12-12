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
