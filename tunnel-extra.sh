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
