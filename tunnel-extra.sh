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
