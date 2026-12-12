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


BENCH_ZLIB_B64 = 'eNrsvdty40aWKPqur0Bz9jSIKpIidXOZZbqnLrKtcZVKI6nc7qYZDIgEJVgkAAOgLlbrxDztH9gnYkecOA8n9k+c9/Mp/SVnXTITmUCCpNTunn3rGZcIIC8rV65ct1y58p9+t73M0u2LMNoOohsnuc+v4mh3q9FoHEaT9D7Jg2nLuQinYRpM8jCO/LnzIYyWd06+jKJg7lwE0eRq4afXr50Tqutk+XQeXjhxNL/vbJ0uI/g1CeAfJ/AnV04WpDdB2nGOUj9ypmGWzP37zPHhe9BeZoFzHdy/dvyLNPanThDlQZo5Ye740dRJl1Hm5FeBkwdZ3tl6F0d5Gs8dqJQ5SQjATJ3zD2evnTgRcObpMgPwnbOz75w4dRIYQRzNwstlCi8nfpqGQQp9TJM4jPKsg2PeChdJnOZOGshffnqZ+Gmmni/8LDjYk09XfnYFg5WPYeJPp2mQZfLFz1kcyd8LP7+Sv2NVIoG3WgtZeAmgq6dgkga5Kgt9BXfqIZ5cB7n5xMhV77KiodzPwywPJ0Vby4skjScarNnVMg+LGvfqQx4sklk4VyjIr9LAn4bRpXoRLoKtrbcnzsBxr/I8yfrb25dhfrW86EzixfabRRh9/Pbj+fZbf3J9Av+5W2dv9bIZtNW+iO86mX8ZpFGQd+L00t368bSmwR9hnrd/TP379iROA3fr+z/XFDxMZ37U/vHUv9/+3k/DX92tk29ris7iLJ1vJ350Gc/DyN3a2vr27Lym7GXcvoyzfBv/cbfefldT7OMyC+/8OQ37yl/O3a3TuqIpUEE8D9owbvnb3Tqv63/hX03D2+BidxsWIa9DLD3+4fD07OjTMdba7fQ68B+M4+T00zdHHw7P4O1wy4H//ZMzGAycXsf59hOM8Ga377ynxe00aU1O5iGsO6f9tfOGVyETlYe1qP40nOTNcDpwcfjtNIAF3M7nmduCtXQZRgF/gMccmsuQQAYulXrJpRQrGbj8E94Rp4kHLoF0ioVxLQOQu06Toes7R6ftr9+89aD0Mp0PYHa8Vi08t5uAc/sEaP4YXJzREnsuPJsB9ByIXiKmngXV9STZACouZYNqOU0G5+kysML3/buT7c/vT54H2S/LcLIBaKLYk2H7t89H754H2GWabAKYKLbhVF6enjwTnKudDYChQhuC8t35+cn2zmpgaqFJrvINwOFSG8Jz8t35BsAwS9vRWNppADwL1ImmYGIFVyMmxzzN+QOoPdMB6AlBPXujdp7L4ET16tgYuhKnE6/7zpu37a+PTteTAMP2LGa3EWQa13s2bM9ifE+DjjngMyF8JhMsIKzlNDqsihs+E8pnM8Qnwsmc8ZlAPps5bjTdzCWfCdqzGOVGYEmOuRKwFZA9k2luBBtxz/WAMfvc7TinrHpq7FPnll+1HYObWnim1GNzY1FJjdYYV16/ouSIBDgA1q1z/q5+8Zx+V557CUcUh9TiSkhkoY1gOcbCzvH3zs7+fu9L592VD/9/Es/vnbcf3nx/uJM9A0pTuNixtV6ySAhXMcN6GG7XggAGB1uZmwICpn0YbSBDCCiNEPc0QnymaSJHxXA+ixwrWkmFGu1qST2KBTDPpclagDYgyWeC+hzCrAVzhZmyFpBnU2ctNBXiXAGZRptfdBzyJPSdYz8PbwLnbRj56b2i08MoT+8HR6dIpId3YT6ApqrkeY1NlGU6vTQH9ST7huCSYK2ycL7/cxnbDI+pCVnAeYolaECzxhasAyjxfwny1SDJIjagUv92FVAnWJVW8yqwtLl/VTP3SliqyQdJuW7yaxS7jYhglU5nDFFCtlKrq8O+XUHehCyeDN867XgdiM8jlALMNZQiwdQoZhWgGsl82XHOhHPTeTO98aNJMHV+73wMM/R5OucSvqxKJjlMe4kBSz9piQM/hUkoaM6RJG72nbdvT51tJhBhh4qhnL0t45wggib/zhBtCM3VfZYHaejvbASSKv10uL6TVTeF7GYeZBnQpj8P8/u1kBXlVoktBc0PHw7PzgCS08M3H47O/1QLRHblT+NboJ/2ze5aGFThTaE4owqIiJtd5+z4qH2WxPGsnnImySakfBxH2gScp/HPoPRtF/4RWcmrH/VieVffE3zkIpv0iuWKzmt7vPfXd0llNumTCm7Q6dXO+k6pzCadUsENOjVdOXZCIj2t0kOhZW3US1tM0cYzuEG3G84mbrYsk8vUnwZPJSO9rgaNXK/oJvjMXzcHBz0lG8kA4VKpoIB8JpvQ00a94AhtvQgXyPp+ftlUpunsusqaC45M/LjgENsozvTe9Q2vbsfBPcMN5HDJFGEGXfZu3UFbVk7e3sD5z1TxUnJxJ0b/ir4NIFncj6cVy0j0cidmYz08suSTAfqRJvYsgVbw13rYMixagUxtUvJ2rSl5jBo2CIFpjW/9+4G7hBLUHf1PAv7nII3b7z+AjpaF7B4geNs/MsSfk3nsT6Vm33Lex7cRvxEWW6Hun1c8iARWiV6raL4rLQsisgJp5VVRxRo2WXKUV3sxWBx1Uc9Va7pYS8AlLkK9WDlItYMFGAHtyZUP/7+yC7YVJmFyFaQDlyvsdNtJPL/v7Xb3rcv9h4+gTzkLMBIAEPZuQJUTrUo9SH6QPQEeKN3u7bxqX04W6yF5c3hGhb9991GHQWc5vY4jYx4kvb3juBOLwn+RSG/HzIdZNayuC2ghwcgJ06ahF5uZvgqOb6DxFe6rtydlPBZwXW8A01N8BAqmNf4BgknH646GV2mc1SMWtU8QGP48v1oLflGuAuQZf5LutuMku+7WIk1MYYn+Vk3jBlOGFLezf7C2U27wH9Tp9YajZMJYTQRrOwsni816u5uGq4d39O7j+u6A9Ev+GXtvotCKwZmKSh1d73acE4xAck7SGCOuLMRMEUolh/YGxhQ3y8trWy4ZYgMCJLnWTr4tI4F7vM2er5FbO9dcr6Y2vA6S30Yvt8KkK+lPhKokXDdS060wsBZo69Uglb2Ocq5iyNwctFmywasUE1GxdpiEOs3wWxM8UaS6ajjiU/R3dNIOo/YRkI7o+egEHg6jiZ9ky7mPXF+CrYLXgqhzG16HSTANfQzu28an7aOTcRiNj07cqh4JI2nfXuoIFQ4GQ3dUpTaTgYygcw5cfen8EUp+u/TTqdM88dPM//7su21uk9XVyii0EDxrBbe0nPc72Jno7x3oviDgAAMTH6NS3y2zPF7Qa6WM/l5Ks8Jt/GIosTJz87z9kKePm6nWeWpFS6FBKx165paghE46yyQJ0qb3WCeTQVsWTc3iFLp1wshpil00/APYF794QTJHEE4E+KPeyl+IZO2nfP3L0ochLlxv1LLhQ3qAn40X5QR+OmJqfMD/UZgp9J0cNAA/2cwfXqySKIbPk2vxtJJ0lAdAoefk3ZsTtTP60jn+dH765t33K4inCrNy5v+WsFumd3Pg6ye4Cj2Q24YmL5csYH8ipj/sOuefjwHMo5Mfn4Xf3wTSjfBqgroKm6Ot8ZsP5+OTN0enGKj8YKiyfcdqG1leQklTB1baqdHGdbn+NdeVhR+3psFMnhAYi6E2E69Pg02DfJlGTtK5DPKmq3DiIs92FGLwxEEzGbqMZ3fEXEBTH7VtbHpNEeKezoU2+R8ejLBA8juARBCTR4MZz8JoOk78MG0mLQdk1lyMJgmngHAANJy6I3pzcT+mdw+/8Mu+8wtxsl9wCFjzkYqFM6oL77SpQ3CKxyEUoIFTk301NoHBUkGt1U6W+2me3YK8bTb1CFNElhE95Xpe0W4SBCkOBhpIg2TuT4I1lVtOz7N0aVTynGAOapmtUdVKqZeeVx4qQYYd0V+BEG4Y9XSeiRSW2LjlZMuZGEQCEIU4o023LUhjAhjOMJR/5j5Akce2Unfki2JXE9+kgSzSfoCGH7XXSnTSe0Y/SSz/kolV1CNaVegusA3DgZo63qCm9l2B2/FBZEbTpuwYOxzOg4jLjx7F0Iy+i3G5akRm34ggaHWjnqHssN+WXY48fR1HwV3ebE6o+wl2ziiGHibFTCFdl/kBfRlORrTaqszCa9HUelv/BIsmus/9cN53yN3pYJn70qEqNBjmQfvofcGAofs8drIAyAA0RsF9+SiUsBVAk/Tn8SUelILes87WOLgDc2Qa4PodjrZwTOMEhyFPgTCSVDGJoHHiyeU3rjAtZSoIJdxzqFnmDsT0dC8ufSy4zRjYjexcm6JJHOVgVDDlj+MkcQqORbgv4RMA5OWiGCzXRIKBmqYYpBa4Ua1Vrl6SQq4dHyQ3EXTUMxsPcrBAu9jsY0OXhfhG2RiiMD9BBaf5gDA+eg3P04/iqB63tj69/dfDd+dHP9D7B2E/FCSz297LHHRLTe/beIwrcPxZDlwkXoT5oOdMlnnmzJZz7SQenpTDI1nO/7FzR825l/4CyAtEHI0r8hcg+L/ldzCSIJukYcJy/UN8G2S5k3y575yen7fwvB2e6PMvQtxKcJropZvHWUZk+HOYAySeqTvL/2V5GviLbNBr4TG2GNbUYBeUiXiJv3psre9BByGobb1uy7kFkolvB/u9HWBRwQQK21pN/Ol44d8NoILQf8dZ+Gsw2Ot+eVC8ms2X2dUYOu8KPchdzmFZtTPgv1MTDZ/xg8MfSrj4Lry8QmTQR1wKAbAawLyaeoEePJMYm1/sKDHxclAgZq+MGPxImNkpMMNDRNR061uX+NndKSHoYH9/14ahHYmhC3+O22I2HL3lT38bluYGZa1AUIGivRUYeiUQtFsgaKe792oV7ZRQdLBXQlHvYPfVngVFvRKKrMgpo+VjnNGxy4t5wBx9BmznKaiQSNhZsX52BBL2NSTsryaSWgJ51ftyp2bwj1tbW+8Pv3nzGfS1P346/f6QlPSd/a2Pb37UXhzsQTlUNm/j9Bp49wRgzZtp8MsyyOgYcR6DuDK1aACliYMJQTTjVxihLI+CpNRry9F6BIbK3U2u4jgLxtxr1oRXoErng1Jd0e/tVYixqGDPaPoomH4DIN1kmYOS4jgPb8fnR+cfDh9PQPLO58G8kMmZM3wQHTyO+lDw9Oz80XE9UINg6pskGuGnBMLTNRbophNm02ASLvw5FEUW2nO+wp4BTf6th7+1AZoKjUCYLFsovSm+EmAfnp4+viN0OL32g9bWY0fA6pawFl/8jMv0JmhKg0C091MENT4cHR9K/czoiPHz1//6n52zYI5qiTD5PuMRXum+Lros6nObhcYXInnnOe7CI++IlosAtZ1mIRU7N/4cKKLpoWLdt4+bwRk+hI8jOSfw9827d4fH549//ff/Jl/+1N3dHfZef/nF4kH0OmzgMm6M+l/1eo9a3aPjbz49NotS2uJujB69dUOzkRmNw05oAol+JE6vO8O9Oupy91ydqLhRQF2BMCvdULlKxXp6pM9Ekag2F4171tbnYZbrhYZFE+3eaD2t/vXf/8tehULFWXqY+nkYXWeSccS3GWu3koTwK2KASmk2QjSLoSC+ZQMZf+FLYNUPj8UCmoISTbMyi7kc/hrj21JB7MuXHXFRBHEs2hyOSrgBJPtcbAa61vweFOcozlmnBvWajBv8e+CWKlYUZGXtQ3cAqj905/HEn7ujSn9D2Rcr5tw8zawAJZvESSB8FTgOt9o19fISvv+z67ykwYL2O8NlUuoQp8LQmMNkgJVBABEQAw2cFlJVkM7Afh6YTbZW+zzAZJyFdwMBPj8BSbrADmgsA2NggFK5m7BCvQAGMygmEeql9E7Udhb5UvsMT2ubnM39y0xCQg9MEGuqXePx0xLh4TsEJLm6z0KY5O2bMM2X/nwtDPES8Dsmwhgg9QqiJ0KBQfHnNFjEMPjiO79wPc8winFmYRXqdgjKZVDp4O8kxMwRYLNe8/6PSqHx2pnGgsRB2yFnB9gmabyAZbO923Vo/UxE3g4+rdHZ+vTD4emHN39it98luSDxT05OYDdMDsQ7/qVe006Vm4W5+JZHc/x1k4fiz0FJr3IBGDC5RPHi4eZuzj8ugyhgM/cWxnmJG0PkpycnqIsdPwrGxMeO2L71W86FWL55em94KASGaUJpwV0YL7RFKd4gFxfYKHESWFL+BWCoqTKMdMJkLH42U0HHBQHAfBK74s0HgtEr84pmmCJQ1hYv9BYViSDIVhpE2Gpa8mtbglGh5wTq1jWLpORH9zBokFPjJWhgQHuzkFVDfrkAJQtWCWjT6tU8jhN0qLJ6Qd6PJiPQ8yyMVlA8Km1hikwFfkBRVS6YA64kJGndfFWw/ZwJBJreYN50tJVQpIZeIAPYGJNE8W4NIi1oexrWgrtJkOTODyj+D9M0TjWlzc8ync+Q81MuKlSBAnQb5Vf6skJko9DTUA/r8Q+ut8EaI5/PrPFQrfy4/XBRfdlgdc7HpVFd5vSR36IK4jpftb923M7PwPyaWIp9yViZfU3LCEoSnl190LPGcZCjtdJ3HrDzR+cvoEVTq/BGtI8vz9FKPDrBt76iEPSIAqTUtxxC8bohsLnM0PJsAh837S14MXRZ2I1ol+D9pz8eu4qUHtw8iHLl75v60xkwf4D/0fk96unYYEXISX0t4lGN0YEagoQBxQ3liAAAOICptsE3JDIsYrBNhEMD3+GipvaCkF/OYzDIS/pLRW0SKpN92SEyAHejDjkwm6DweMPuyCtDg+WN5aVWnvygVpkJDYxZ6kc4FH0i4BOg7d2n08Px+adPH1j8hbgN9eD6Sd6G4eKWFIpaYJ07NBvRTHuFb+6XC+ONXUGA9q7Lbf16j9vYxtvHcnX4BArbLoK06KsnmrsFa7ESUAGcgKjFPRa9eNWmYRqjLJvLtuXjsxp/3Do8/hYsL4VIc59NC8WRAaBqU1met6/ZjNvaYpsOFzuZjruvXu+/3t1doGLcdP/6f/6767xw9l958MgFugt3Sxh1qlLvNVf7kr6xUWq2uLdPn9DmND/0el/Ql0/flyq8otd/fHN6bH7Y2WEIwLgqtfTlAX04PSv6xqLSGRBMrsdRPA3GoGGTqgeqFSxgfCU3i7NBU4qCX5a4gwEsMk6BZTeRMxSk7AHrwjeilpBgyNaRa2KLHVgp86YLRvIEQy3RDsgG1KZWtrNMkIk0H6K+kxBhRC2H5BJQhZ+DwGHgXIxVT8MpRQWCvdYBwBdZk5hxxE4FgoP3SoU9t6QtTg0WqA+cI78XFv2CTwaMcVMc2RaLRTLetDUr+AODiwwq90ZGddm12YJ8W1td8AiyqejrgP5tIdgD+K9lwDfQH1rlvgelZ8mtYcEt06B+zv0oipcRWGu8989GE+1oMQlkyM55QwJ3zlYRkDapLYH5LB+69AItQ3xYqv3nlaMRVfUysoVSSVdtKCOOjfmU7LtUo7JBLYTV3L8AK2dQJrvcTwV7wheu2kCTiFvjqqJWDXcVuZyOIsDpfI7+MJFhEUHOQPzmcTzPCqeQ87LMU1tSFzEG+7I8TLEeQ+5IbhUK4PWqxQD0dcLVxtMgydTS1Wtp0lP20AnucpSB1WJaj5VJsHQqp7bcryLttV0bJcGURbINpqvYkmRxBcF6pdq/GaPS+jCYlQC+xEVWz7Ik/AJKncEUeNe94BjXfsp7h6S3N91TNvqnTHzOMvJvQB9E3ayPFFilOU/N65Wf6WMPoxth8wJjwNmBFULfOvClRayOP7vUlYsjlJ9LNAFvhqLUSOJeDdNQshQZSDGH+T/TxRj6GUuawmyihEPmVdkYAwrGtDqzlrJKgB8u83h8DwTxjQ/KvWCCGldiMnngNzRLxsY7mQZiyxynWrRLBUUdDK9hx7mcxGbiCRIgRktypEmgtRzG62aCW1iVWk2JXmO4o2dtAGgBksim3qpt6BMdoHUOczBixxqda95dfbhZzusEkfEk/uqablykHvbkZqbm8tKp8CHqwRRZvJYwiKpsnCdVU7mAzrFvSjxgS/2vet1Hp48lPn3/+Nf/+784R5J4jc2Lnde7XyyaD0l5C6JwV2SBxaVbYFcaJJKOaBje3w416qIA938Fmz4vYMewP8FCCO+w2NbunUhORvxXW1rM+8YtZn/akMQawUU8zpaLhU+6aVUeUoMVwcPdKJNOLPMCh7atnIq7r0B0pnZ4rNaYQaXvY+c+Xjr+ZRoEMBGSX+EuMbBiQ/43H/ThPXoKnTCEPzjDP21H2oZRpWe1g9TBvee0WaIZdtgcfvqm5K4p6UPE+SpbDjBistfIQqN/SMC5PfwnvrZtblykgX9d21DEOhX+27XVNpY7k93/9f84Z9dhkiD3IHkoMEmnEZyLe8wSjUpqHE6Cjn3hrBxnZePqZB74MEWUodq5d5owZvJUAPxR7JW64HTWY4zSQsLkiLMmMjXgaII180PB3RAjLqe5IllI/jv3GxhbeBlpbz6Qu5eeVcQZuR7SaZCSZtMc6v2PgMUN76jPO7O3u2F3xJ7FojS8GrGfTR8Cebe44io2LUAwIwYryjvvmFvU9w1W27NsmCy3Uz/9QXLxM3y3Kd2Joxty6d76aYRUCO0IEQTcEZp7NEkCUIH7qoxEz/l64OwUHRoRg/fRxLnAREMhTJMRMzi/B9Yow20osnSCyfqWSQJfAB2Fhk/KkiEAxXRNQfdhVI2tM6bpuUBJsrRVT67o4LKrQG7tW+SqZqGJbki0QlnLupcNYoxsOlkLd6kPWQX0TzWQ/sodNesW7FqarOlW4GzhT64wtJJcmCV8qm/9tVHga0EjLnuwh9LTBADQOyZyuhczhxPnrRsFNLUeqKRKIiAGq721sLkB/Lc+2t1YckIvOrun7A2oaT/yyrhH2VmstuSxnsOvl0SrWMNqHKjNDQ1x0goqFprdElJ4q7eG9CJVQPSvFeto5cLdzIfneXZWP7Yp5DOYlfl4rcdPWk8vK3q4Z2vq7+oQrLezq/4+HSbdqq6zrGus65mrrBTnuYY2+TKLwqsdjWvg1ju1aj8FuG9mMzZftcC42xDEX3YV3zrH229gGTZaToNB1hr29EWJ10igQjTkvdrrlnODUOtgalN3UxNHJNiCjktsltRmpRJr0FCvXr35IZRAVBmE22Dh55OrcQhDHYs9LqlfsFaUxrcthz5r+13iW4hcsShn229iAz9ephOcP9etBhOoj9pSEhGGY/7G4af5QPXqWfqoZ2fl3uVglLaaFtvSaqAU02gbEO7DihbptIIZlKQjQ743VFfa4xb9g7DGDxwsoSrqsUC6uITZKe/1yQnDTWCJm8ftBx0I0c4Iw/rRTJrkwsdTLI4noGPdULdWnuWy71NadynJhRPk61DX/w8YhYxnkBFfvDVfnj/t89r5x5gE8U4D7nd24Mo+zSISoelSImGQyrCUeF0jw6cdUEmyiBPlnhM3EQkqck3vogBI5wNqc4VDopohnbZLc3MXHlkpkCFY7Pjtkc6ruH2S8sAvOGjBxRKygPRf+ot4iTvvAQdXDsBqmqRxFs9yPJXe39vblcvhKs5ydF+K/mHOOeAz1Q6V9QtjBMUDFCYTFn5ibQrXiu6bkw5InATPvXnFISkswOGo2658XoX2AnJnsYS2LwKugrCZUOAbDEsNL4HWPQmQikslZOIDHmjY37BLvnNpCf9hFHZ0GZgTybhSrQtk0373GBYgcNnmNJ605LErwwMMUMM3JugAO9b5UQUoKDoUxUSYQUDBLUUTFIsio06z5Qw4E7LlMVl+Y3W6FFepOATGsSYywmRyA8WhFREvsVxAnUkQ3gRTVCO4wZZRQH8PHcsolygvN4TvSoUlCiQs0ouGcOj2LMcOOF85u51e12l+vsBTx87OTqe758nV+MIcI3SzyF7T4Rr5ZjZnjoDvxPEIB93XWkcAI5iCgxnOUIvAwXvI+NjFNKaaQMO3mPQB20eROF+iUZh3NLUEcTjMmBOwHiXRwL1y3ItaN+IbdS1UTvMN6hKmrgV9mDpWFkxQV8bzENnQFXOWClezK06A8NG7bgEYNEOvekZbF/c5+U2XC1tb8JU0465ntlM2+hEJtANNFQbYKN4El2djmMwxQ0RvnRfOK8xpCCPwSmMiIqJGYKmhqriA+gMBmEDPSAaiqgLWYYrlMlfugoLiKtMjbCed+ssLSERiQ1XNbLmdVid+qFodkT3/jMnGdhEg9PjAb2Bf9NNs3Pst6IFa/w3oAduppQf83XKeTBV0iHVALYmOzVqmGNBsY6zYcprAn1vIAvzcU2IB79QDYQEWQ5hzQY4Xw65ARnRXyQfBk1gGBMi3QE5kIeW4kVSDd93Fy8urZCmlFEkGVFxAnI7ppAqaKObRZCK8MsMG0Q4F+xo3/HrA7NCfsyFE6l1WHJwznQm0rwAt1PFt27EMUp0klyJHq4jGXeDJTRUgmdnng0hi2+kFB4WdkJcWiAZRmTVmtnWBKpvAycj0C6sVgooFL5Caxj1CYjyfSkQSquXh6ov7AoOrcJLloETb0YHrZAVK1OAR0hJ+Np2kv8cESbKkbeIbjuMFWMh3JPULVUbMExYio3toIWpieDcocRE+hLUanrS4SLIBrTcCBJUkjdGDALBw92qcIjETxasHGo9QzKlVLDvqU42k2hqfS8bTi0VD6h2ehcATzIjICcCnlYHXuXxtg3KSLAdK1sDDGC/MDH+lTSZVTyhRrEPCmK/H18F9k9XIlqOO2w1KB24LdZKLSrr382WmHxyKKaaRlHgM86/ELDW7LaHBEa/VmuKdQxYZD49bipstArR56TQrOhH48KQW6KUfXWNCxKIVUhYH0WZOfp8E8vgYBZEXfJvWuMmzRUH8wC0AV+wy1QtYGNKZjzo6H7NWW8JNAbu7TIgoBKHIt9P4Niree4UCT6xI4htbLguLEi6hlJo4OjllHCevVOu1dHA9EUSWB9EEvV0SOkxDC3pJmgPNfblPlIlTIz/r73XBKBp6ArClk9314LZF2yrkRJz6L2BW7wqYimKarY6AdoGLFx8Bwb16mIGdZWEmMdRU1QAm2XUhiceTG1dQFJ2ZUoeXKiOXeQ9Uv7jwW4I/aMNaTpOxzhNcjYjwm8Y8tirbVsUS4+7GWAP3vRERlCtBQ4zouuKbsSGlNEdydvAXDaPNjbWcFxr6DMMWq+kf9SkWpy6IK4S/gvK0jKBN1QdTpzxwLljBZRyThqw5juhWZvYZCWbFJw8BASOl9iEvepj2oeLQpfU4KhqgNrmBIn0CtTHlUlNmfEs644BL2vUe9QWB3lDqRB0UVuph3VpROXduYOzEvvUjpfM4TktHTBVkNGRzsyPzF8k80ITuumGptpTwTU3hLHkWCOiRpRv5Syi62VC1WJReBH4k4nP53ucOvmmKqp7G2CUCZFyQViXJ8mlwoyqBhKdmcYsD/7KfSl+GhSVFOFTpd3hVhfNAttVyQPE1jxySNiH4+MCAexoC5DxSpAJ0FivOXl+SKMV2AlMxlwHqmDhPOLLmDhgsgthbjsFsBmiEFYiyNEnDZXgwkwGPHuUN8vD9LmoiVTjlSqw2V7D+gYY6tTQ7X+7XVMoStCRW1XPazlMgqcgoo2HBIqhdDGig5yKrVcsWX2M4AdKVpr9aR16FW42zcCpZFrJb/qWlHDHYFhamInW8y5rKrbSq4mtbE0XTRTtKaTP4IB6kenILv9NbwIFi6VIDcvwbjER3ztuhFDxVDLZgckGaFtsGhrezAKQYYQGJKORRRBfM3wRvnJ8t5yoniluRdcQItFSD5LFXd/6R67MYECljiUzuJK4FFLf81iZWwYFjtmw62QaSHtdtt9Nt6euYnmHt6/zN3p5O1F1JeaAAaA+U2mTAD6iF+hkMDFDjGRLSJh3FRIg9QqukkYS5iTRRMmNrUyHBx/b+jnMipwNIUEZFiRERaTLSRFvS7Kk0skoUeMa81smilpME/rXg4eh0E0iodAU08TeIyEpzz2CJEj3VthTp6Vi0UqFSmCVTKZY6HloUkRb4sQa1NmKVbdXkPTA0aUKyHK2mX9NYO12v2mp9o4Y5r7dr6vQrmtaMQcHDDHyg0xTXLCpwfxsTFBRMxZZpaR+Kz4Sagq7wBlbEXY2u3nKCu4R2L3UrHqCRrzXVlaXJGrEq6ympWqBGmOPEHuRCBvnRBsVvHk4w4EPj7zwUZYWToRdiGAWbyTqIJg9pUoEWgVs0V0R6K5cefC+ZIYLJC4cCgmkQkdQ3GTSR76NwJBRqpoC5XGLLrlgyIGo5AizbanJM1ZJLgkE7MrgUvy5elLOkbKRYEjsVbgcaf9fSyGo1c10Tv6F+aDBCxp/GA0d2NUHQnDnxUhEclAhOTmJLks5A/FUiGduR/JfWOyWEEY5/jvNdu1rYUNVXSkHv66qSzWJWptSOg43tdMXHsBpqewx21TjX84hWv/ZXYZt9kJviGCFRCHYLv1EFsN9pyxW5aQU2rUAB3yqXxCpF1+Qg6ziDlHUmyVbYg72Y3eAUme90s9MMeK+aoIWK15RgMedQ3eMjrbWSk9XjIP7ovln+sGGb3jpVpmQC22A12FnRvv6aA/2cr3FjQwBMT89sTUCNuvxvwT47vwUDtTVS2O3NZxnuG3Tzd+LUcjYMXu28LObD+FC0YwSBZob/zeAPBjeu5J6jmtLLJKxejpct4GK9jWPn5nSoEqPnhv3eTinThyHiN+sxlcmEXXPIm/VpY63KwnmyDKuxTZntvpbRw2IEHLqFapPu2ZzEaMXkhVaqZmZ+gRemuDxQm5QUfNmzjLnbrUQLUhT5xZw1OlrVzeLeFv4B2ldTv6FZ3IviST3PnKbqvmTFyt8Un3Weq1WIvAAFVdu3dyQ29GPHlxlm3hc5hTAscELXFdJPPunXojzesN4xAwnQF57NhL8mMJMgBeivAyiGP8G6WcAvv6UnzcUk/QPMhVu728g57oAcS1wCb7D6hmOngslVzOe9xFVS9EKAplsWmBUHQ9T6/Z4eyKhGKmz33s4XHeBKnZ6Ib15GHGpfZI0cKnBHKg0TH3k28eIhg2nCWwWhCRzvWxdfGYChWHkXmJqc4hsJ5lUgdwngrqtf6vPtp7NzvPRY3s/Dx7pVwnTadcKcMgXjyFO+YEGFymsaiOY0qV7j0NLucND4VJ6Kiybm/v3LKd6G1S9x+ok/x02oFh0Kw18MANQI0SQbU7x+KYb3ekKTCH86QFwDXOdEfbjsf49vKaX5IIJ5p0ein263Sw9RjKxjkKdL8TGeBgPcU6SnLJreAsns7B/QYzq5EY/mOVUcCoIgKfP3s3l4eZUfCTcW9bbIzDrZeLKgM46zxvYyS7dp7Nswxds4CU77g4P7d4Sl/vb2g5r7x/4Dr7nH7QekXwy0Fbh6/AOuq29gAQ8e8Nfj7wEf/Ag/Hn//gI09ug17BPSs4bS/AXbIMYYvoT3st9yF6/z+p6imhcZFGk4vg8F/+t1PQLx+AnOCByt+avwn/vBTw9n5ensa3GxHoFm/dm79MK/76jqHPx6d13fF7Qd30EJvb9d1zg9PPzpHx/U16tHM5AjzC+P1p6ACAoaRfh7/pYpgnIbBg4vkYnEdqpApXoQUyukC3qHtRxcg87aq6UGRblK8AWZtc1jIPP7JdydQPjfB22cNHNEDN/2oTeA8mOUFxaRInkAJLM7gE0gVfEWJHJB3mZBONqJVvTe5kG1Eeh0EiT9H1k6rLs/nuGiy36Mi+XY5mwXpmUz7vr8hscpVothgsUr+kAWTZSr64u/HeJpPXB1EVw90CN7fT3yxdny1Vv7novYHQTGPhLz1dF9M4x9qaFgmU0QCaTGdFBLiF6TM369hiiwXivtQXJIL8soMF4UXwU48Ng1QzGbOr0EaOx/PP29zmyq+qqqFl9dS38qEZ43gLpg4dcSNV7RVkWRhycwfkNQepr8QukrntWEixyjeqU/mPvlEXzmF7H803wkNARetRUVoNKwLds24yn2b3aoeHwq4mXLs+LAtviimPJL3dpxUM3781hPy0HT/QEbVL8Nen210IEtBW5tN0H/g/PwHT49tcWv65Pfo1ZNXa77l08wrdEtOXPh3Ui6vx6zygYziHy+cXW/Y39kbPZUlCJGCUnXmDoficTT6KZpTKBK8b5gz0gD+TwnV9E9yduCjWz5ZXRBH9TC06v7lJv0XxGgFwiDMCiRMECTW3TSmE7gNagxKohqMzwJH8Ebkd8KXFEJI1lilTT1bzJCpbETiUdwLhcABdTaM0VjWLQ5HTGjjQUzu4+re5vElIgkARq9zA7NZYAVY/BKnJaWGjNjS8EHC/kNGz+mk6YVlXf52o/dW8Nr/xSndnGpmDf8D0/kGxF1a23+3If+jiNu6tAs3A15L27fRARHcT5EYRAcUS2gdDWYCiSxnaB5MZgYxuK+Cl4QI/5WfXc3Di0525e/sHzSzbN45Ofw4Ju9WHo/fH57S76Z0d3le5yq4m4aXQZY3rRNmBS2LQoSkarHg3IXRmLsnYOHRBFbKcBq59NzpUvyU0wevktwyw/BvI7vVnYhFa+MsvWEuxHB2VLtIYfdJoBGXMBhoS43MZv0QKbcGg+TWeLR/U2sFOUVxWFEWkjREwBsHZ5Mvl7sHwUf/51kchnHv1eH2F6dvdr/o/XHv7b9FX06CP//p7d7B4ij7PDA1wWSJufUb3/9rlP1pdv7ru5f7+/n16Ulvun89n71dRid/ni/f312dfPjh9Obg88vJz7elBhh5L63Y6xDMuHTIkENo/TwYS8rG5yppM/5eWhGoGuQlPgbo5+GkaHB5YbanLcbggq/NKGFQgW+BXtXBeSMPG3lUagG2wLtBEwWMVYfkSuTy4kyuJ1lvR3GKTtLbaci3Y8yrcxunU6Y4O6dbiW/uA2UGnlyp5QKgvuO9Y+M0jgUT8ym1sWBl7pPtYk1gioEDGCS/RFb6OmlG3lfGWj0/F6jEP+EkwIQRQTob6XJB4crss6yNrJB6ApcFrapG7DKJAaepqAdczM8mgPOSK0OuqyjeU7QlXXRV8IcVn4I+Q5mqyl1dFlWGXN+XfcT1mpnF+v/fZPe/ye7vTXZrNaK34haFVSqRumlhM51o4VOCT3H9tdpPFG75gfZCeOZrHfNaCNAGi0Ulc9E2b5n2vDqVe+baVHoL3u2VJ1c+Nk8Xc+JNm929V6hKC48/XrXZ/SnCXFBzH3UG9DuBfAv8NL8I/Jxq1DXNuboGzsPPWRx1pstFkjUlYr1Hg7I3W5H/AdiJofUJH7rFPM4wGAw5wt8tZ+8VjcJasYyxMkYxVuV+LN3g8LJn4KNYxm52HSbjOMl/VW2VVSE6s4bGU4tsqMXyzvXq7SjQUMbCdtInBl/hcPAzq4f6V3hjjnXForSsPnGtdyXUb+b+k/RHauyWLo4vPqjghUd31eqmO1j0W78XCzJpmiYJ6KNKhg31qTGi0QvC0EvRu7qZtkwPGL/jsum7jhzsRAQzOZ7QIB44hmHYgFeNEcCCn1ARZLNth1/MUsx1yAt5d+eLg1c1MGNZvFsPgLyg/Tukv4Mvvvhip3fALXGER/ERuML+FwcGifI0aMyT6fB6QocnE74QB2znMi2KiXlJMwOlx4t8SesqX8K48IW2KtS48e5hGjgWSIOMcxnt1HshHG68QHyP62L8QIT2PGOuy285bkDvkO84pi7XdMFBBjV1sQAQZnn+1zSJdyZmV8LX99Dr0kIXjc+CSWMkIu9EB4mfhvl9UcEoajJaXbApdooiuOUE3kt34L4svb3gsM0Afllk2nMiXKryUBOHqF5JCgFk6NJRX5MKSAWAkgT1PHmdPPInmKxQBLE84DVz8FOlMa9jAFYBWhaQYNaOBQOqWe0viVH9Jry5nFHXtkxNcQG/flmGk2IX17OJZk0yl6bJFNTWiaqK7DqgCROGkmjgQkoDqm4ZHsoDsK39eX6lvEOetRureMe/jzXy2Tb90xDgxESrfHpt31htdilZI8TU5WG6iloIrhpNFWlCrSQKRwwijLyaikTkoK5IQTFwe51dl4P5wlk4QdcSpj4dqEA/fkSCMtpXJLBZ+2Kq+c76qvvDXXW5bBU23/tNuE0YXWDouxwEuhUBuDT+mW5kzf1LCSo88RbAQOMt/IaWsAhEqR0Epv/PBkNxoRa7kwasQ4xaiM5BMWWefvJrc/i48kBbUvL+yA3gc0ygCpB4ljH3TZDvjRXnDbJsUCw6iXKRJEZ9qDv1VMlj/vcb16ZjO6gbm6lWq5UHtHZ1D9Ofhv5Oye0miApWJgyLTuzJedReabXNm17NPnJkwGbzfH+Z+8qfzr549eUX7cn+xav23mT6Zdv3X+23g1ez/b2L3d3d2cW+a4NLnq0USMcOWgZ9LtUlb2VK9cqXS3KDSZw0XVnWrSlk7bWmp5ZTqGNjcV/zwL24SF1vFbJAO6XUMCa+eK0KfqklMBW7GsUbFHiWdKZeZa+A88iVto2asvu+Cl31OsDfQMdrel7Hul3Ejnc6XXWBV1pj2t10GTWH6j5KVJqB89Ltqng7d0oXUL4/PKU3UB/wSz/hr/513aXmiiSSZT6gHFcdvCf7KrhrurvdnaC70+11u7vd7n73oLu7c3GwfxB093ZAj9npunhLkcDDZt1M/CTHezIASOyPZQTdtsCZkDpZPsVTru3dnf6oFBw54X3OORgeUx/FUd+58LPgYK+zTOeZPwvGFwd7As8oozrTgHHeSfnKGVBfS1khaQFVpg9e26dO2+wb9nsHo7/jaryZB6SC2ZajFBQWcavLViJ32/EBOgBmqQya6hSQcB3wR8FuZfregtOq9LTr7oHXNqgGAoviFd7TfAVNjGFEQ8D3yPN+M5aiUKd4yrORtaypOQNdLEgpYfsANHxYL4EtJ8MKXBc7bQoz9EZHDOBFR4vJ58p30hiagSpVcQ4XfFLo+cgnrnJYjcll6k8D+Wi7+iNP+doxFlvbpLO59R2QZMSm7C0hxqmloU0JHK1u9zJNJjXtChczTStDagNUSWbdNNDFs/E+T9cPUyKwCpV+iQ56dpzvzs9PPnPx184PHw7PzmjtYUKNWepfLvAuJzwS+8sSr90GY3EKTKBTpc7ncpxncp2qmbTZAlxRz1zdeup1Y1qVRjx0/XnCyQ8KvU17OaSp2O51eq4RKShEvMX3qSiBrp1P5sEdNVRZsnbOs7ZaCy9SzOMJqC3JkPoH5r3wyXEnbMtsIBwy4vNGglTcEhKN5WGrHjcrH+lM74E6i+V5ZUsna6lBkLdHvAbohvL9qF7jBTExjW+rG+wsLK6S30TBKjbbhZwv5HtJZpOktuhYJKULRcAU/plpTPGQMLogq1geiyC/iqcDd6e7s9O+mIOI3G37Qdbu7bxqX05Q11Jqq/xRN42KXqpSoTR+OVE4OxU487mCcoJBv5uapY40xndX05nOAdhSZy5aNQWepjdcJeu0Br73YkwHt3gFTYM8XqZqOlBEZiPrcixwlWUb2ouqdYnGFROkLWaX91FWjWWTOdsMxA3nzG7fbqL44J1xfKyG6XCk5bE/DXhGHBEGKO6CzDGFPWbAh89uRkcvcZtFJEJuOREGoji+cxlEQerPHTqd0ql6dwm8eXzJcNLGyMDFbRGX8uzytA4U06pBgCKAgb5U1EFewrnYPXa9WhZLl28wIOkShJhoTHQ+kIoKsvAwGU/CaToY0pnTl6BKbQMz0F1O9IG9Tdu7Oyt6rZtLpIDhhcW93nJ8kfyKAHYLTq4NcvPeaseoeqFTOjgCvhBJ68XiB141oVt1xufayaM4A/clet3ReBC8jvcgdDa3oR3qyIu5lJ+Hm1KvqTHr5sZ6ElS/WjpFCdRJJvZML3CO11WQtkx3Vvaff8RiVXyDv8yvNhC7zRI4qx0eFjm88JOCZfMJ78quExIAhocPKjtPNTMhbsgZ0Fl4V2QW49sZEIXaKR4KEV25gYXu/nGGm7e0AQBtsRKJRQGBeLsZxxr+svQBEwu5RdLdMo4g4c7Bo21bHrVVscOCP22b88kClV3SEMVlU5ifw8c6uzte9biT1MUXIWhY42m88ENYw7e3t53JPF5OQf9KA1S5UNRREfKju9uTadSeXIbb0ARe4rW1QshA/9DmK6LPBSVFERmZHAHbIFnYIrglkvr1UIsitF020EetfwDQewe7r/ZWMTlZfjZfZleYZMTWmPyIDXpenXBiXrNiq4q8lKjNy4wFpLwUOUBroFQrD+x1kSpB0JvItzDAddiiVTLAf1rOixeErTq2i4dyNwNU7M78w+CsDUXRKb+lrSNbhMrQxf0fFE3yGT2iaHepLSrzHD9NYsHFBP9xxeHqOec9nlMqZRnTb6QNUZnOo04GXCgXR1rb+D+37LKSxmgSsi1aYpYAjP24QD3/r2PR6Fcir4QBlXR6e0Xdh8ITzsyupXzjbXahCFeK9v6OfTaOyz8e+X5GACxP5YVMoClyMnbVPGetAaiYr2JuBldb+NdFKD4qwVum/SUZNnYiGx/IHyIr+1MKC1gKCvqtrFJxPOBv9PcLqnymq33LPGnwD98v4I2CKVHqs5z5gJnCi3+zwod/s8aD/5t57zO6ioim8CzI8Rr7rHDm0F2Wm5KKZEzHdKnsEOluU7VfOMa/Z4cw+cmlL/gINWNykhdsfxXIWlYEpnybu1q6oFWHy4uiP3I923i3ZBZ3Nh8x3Zo6EKUUWK0CqHASHGu+BE6hJFgEtSySbHLz5RaEniL9ECS7XJA8cdlxBPN5TUJB/L0p7usqeFflfAhSAbypohN0nR9qIySkzaK9oqQTSiDRE25HlWbP2pU2c9bICKcCy3riWg3swCr3dGAx7qOFN6KMSaBI8fCMSaoDFnch+qQYrGxtRQNClj2B8h6HeWpwABymJBrxE8e8VT3ZwPmJmDTy5QD+A9mYh8qLi7GIqKMsAaHR9Ts/8Scoo4C1cxrXylvbqIptb8FXS9lU0Ld7C5QcmO9sTWVBoBxCvJcw0MxsEtW67gu0CSM0aHNieQfPIsb+x9S/dzPnYhnO8zbF2kTTc04ZSSE5mbjO9DXea4YGMWbbCqZ4wRhoX1fBPAlS3T0kfWyoX/BWgqOvXOJD7EorVB6hXNwssPiWdGDKaQqls1JZ1aoL1Ucxv1gTrW5KMyXuypAqDQz3/MMZusLAqspA443AaonBnuTL/8jJ1rHQDLcpx0AtSpkSJlfkChSrZEtziIwzgXE5ENYNlV+qFI6xbmDlVocuyNfqIJ+dm2yVXy++1DxBeBOOdTGXHUFrwq4MJ2mxzyJ+bMAbJSYGZdTIjRNJ8oMsszvwKo5H3dNI7ioUq4XbeJbCaiTjW/W9KioqDUSywKrzg31xp5qfcsV4pSvPn8/jW7z1XvpIwChoLadoGIQJOzNHAq8Mu4epSzdzgomlXfWfMqOZhcEct/i0xgvH5bkFbbZ+BaOqczY+n8pW+ReFY1GbxWl8DYJtEbencZy6TyE06tH0ObKr0TInG2O+TITVpVCJpFMsughw20RRNcdxgwnoRZ9yTJrTwVieYkMJ/4y80Ubu6dISnGSS0dWcLtnSN9oxo2iCqhJOZA5tTcPYAc0dfqO8QQby2jn89I2DWb4yvpuXRNJtBDZMOJ86l4CfJNvGVApZZ+vtpzen78efj/Auu0ajQdk0p6l/OyaNYnwR++m0CRNBOvRthCQUBSJfJSVH4594sbmRDH/BN0JnLUqUzKY72dZ4+UGY+fDQ5Evp4gyMmZswjSOWHJg0TFzMMl0uLlz91hSoZdwDisBUjrojNwkjCmcBHRX6q0SLILTWTB/qOkd7iaIDLGfrAEdH3reqI6Sr7nNDRJq3QZDK05y5P6U/dXd3hw9U5PENPfxrkdEbh1XcAG2AWD9u48DkbThFl9ZVQKf1Boh8QPo4D9IFsl1yQzZpENBGFDflpcB3eEbA+XRGN7vWN/cKdMGdPe4WtG6Ka8PjPoBZgk0iv0h8zO3fhFl4QcWHVI/yi3ILIrXoljZ1hALR59cD50CLHEfGw8ogXc3up6jGtJwXF/EU05vGeR6j3xlbKa6sCxdhLm4C7qnBtJ0DzaFPV9VRCsPT83OH8sFFoiODHoOoiV3R/encLsLapJt0RRt0YjJqcmW8iJWQWLI5JUJeIkY2GdRoxXll4JR003EYNfdacphN6tZ56ex4zva2s9fzKsuE6n3t9IpLEy1rgkxrMqH+7fPh58P36GL7N9T7zg/Pzo+Ov8XnTgdffPPm6AN/x1/45uTN6fnRmw/4Cn/iq+NPztnJIRc7/nR28t59rHRJGX8DvJTOq1mjPh95Gd512MHCEueO7+4hi7Dp/sX1Rls1Z0dwgqgRnJ8v+rVMXSztdNjffTXqzH9eZnlz95VnLY9XCNy0+ILfJmGN+B11MwxRPRG/OmmQzP1J0HSdj3wPhvtRCs2Q7ASYxf0W0KdXB3/tbFVOIj5wr71R/+udR0c87VAm7VH/qx6+mw77e/B573H7Ib2h31/tPeJJoeI3V/sCqu1DyX315pVI0d1sbDcwWTV24m49E6B9BGifATqAzwcCIPj91YEACMvsW7pAciGKEHRT3GWAi6hKBwnfXomp/CdBOG8iQVAbeLEArosq6idXlM3lofFPDQa9cXL66Rsg+YYAu/H+6LTBYDdOD39oMNSNs/OGHeZ186ifu0b31OcTcnYeu3xc4fPJh09v3jtN6NXT2JX0RX389P4Qy384du1ktHI8+Iz9C7JAGJgSeDj0Czhlg4mhcdawz/zl+IqOOrnOX2Rq2OHkauS8qMHx5RgVcKzQdqEQ3faATVhKpuRGHWot0/wNJ1APZ/elE5KU0Z7FpdhintkKdGQ/kysmmglfUBldBk2CUVuX/BYaszAWwVQQrEI42OdV5/084BYjquXIxxfYjnysdlYVAbrBRMdv+Y6lkIFvic2iIFouArqdmuFEMgLeTWEfkYf38dTd95ZKAdolZ15T9NMWQhAEzG5LQ4B4X8PANkXAkDruc/cvucmRKrNWE5+5jnOK6sSDbKH32H4wWsM0lhLoR6f5oOT7Y7F7mL1GCR5E26w4BJEjtSkMJpqFdH+qV4r8tc/QprPDKgbOjhSyq6boKdPDLddPz8Z6Sc3csLKyem5wXs5AAUZ/2tqpEbNBauH/9//yrTx8Y3DmXATz+NbxZ3gfcH4VcExXceWs1PXFmMq6NH4e9oW2xMpS2+lxtJCuX5dVfiHJEDjRsreFlhXbUuNlyFETmFG1Ka2vlqO+eltl8wvKq69Dt/wVBrS19ebbw+Nz1Gtd1wVz8V9ku/+yJQwxoJq7MG+JXamW3F5qOXjGtEV2Gjql6RUoH7R1RhuRMBr0Gl3hRex4m8Ql0DX8pWRVLe3CFNlRsXEHX+8zinJBfMGPYJGIXyFehJ5foe8XJhmM6HSOe10iMrzl/BqKkr8SQPB2GWxx3x3+0xRPZ0ffHh2fS8DwcXz07bFXWxiNy5bcpXsx7iOMHURNs7e3C/QuMlMJXHRO4G9TAt5ZXE/xd5PTlg+MHFftBtQGa2pytYinTWwG1mL8RRfWI5ndKSdYeNwCkR7QpQv028+WaYCB8eJNGAFK5/NgOib7HHdCA9xkLd6jm714f3gM4z8cn3/69OGMlACVE6KlHa3FnS30ZrdketuWuEOhVWTNa2nZYjy+VWOZ4X4yhlPKe14nCSYt6L52Utrm7qq1RGm/YC1RYW0loZddDN9ysb2w6pM+7gvkYbQMtDCuUpof8rNl5blxt5Hatv95uo2k6Dr/7CSdBJh1h677yZGN4i4ra/wexcOAaimU0lKcA4wN0zPg2ufOhr3eCPen9Tc76DjcRrsZKAevHWm6Z+/G7z58Pz5/931Jk0IkQYta9R1s8EW59gks3/HZ0Z8P9dN/bHE3hcndcn7Aq7fF76NoGtzRb69PwbE644FxtLBrcc8hcGnGOqPz5/iCrmUvCI8OK2AJ/ZgCzAyU7OM/eNEzxul1mOLWTGsxpQxO1QUBg0ffVHLZpKnS1y6uTi0soYO56JvilPlgz3BFNE+Yy3yI4+tlIvCiRQ2cc63DuyRMg6nXNwhrFQzfH334UJmGamca3jVYC4/LZl1s0rxCdHme+OabeeBHS7Bw5UXMq/hemUvK1UtikBmTuuK97yzwZrg4MWYeSyMJUXmNhopadorBegnFI8nRqBobz4xJHZugTudM6Ppuyt4BzmJh2IuWOG4ZTo5KCSn0CAtQLCo5oeHPDW5FQGMjlnVIvfsVyA/pTxhHJYBniQUGkgYlGMruGkAd8kYUZ1meNWeJR+jE+PabAB/LEEh3XtE/y/lOusjTIBBSDPAfp8GYrljNxJkhVieg6Uv0Q6dNQYWCJhE3fnp5U4x+pyuvMgJUiftE1d6ezs+x2rA78jqcRxIMPUAx+dBQn8KvnvO1s2s4galOr79LkcTDYjfA9aegHfVln1Rsd2SeOyzVlTNpqbk3Un3tyvROC3npid42+2mvCeiSrAKmvz2ZA7K3oyCnrb/o2pPz5fUr2AmiG7kZVHjJW877w7dHb47H35x+Oj4/PH4/aERxRDk7WK1vFExaY4gnGEElpoUDmAb616OTQ3oP01x9j3JUnrFAHXwcBbfjDL4X+/gA3AD+azmT2+kACYeBEOlAXSCJNt1slqe8sD2Dtw1ptaBw1xgobjrwregJhiItlhGFdiiBIP4anLRWAmhJuPwQZux0GWF9WgDNBjaP8yWaFBiknci5ttBKPONvnO0Sh+kA0TWpzBNXhqDhvRINa9xoxOB1WCTzgXPQ3vQtdBOUaZhNcONHUL5XufwN2xjoDSqi4r0iJiT4b9je63a7/ZFgDTPc5c7jeK7rJBOALpyqO9pRBd92MAmSC3+JMraEHXuJFxdXd4zOx2+Pjsfvj06LrRIurCVGU33IuwUN7HJxT/RXqDJCIjRf6Ip2q3JeQejTbb4UZuNeXfNGDdfsnz3ZeG83mg7cwc1uZ6dz4CrY5G1o3LO4QtR9wG+PL1wbHLCUEY4MjLWgAk6c5NtiXBTozFB1LufxRVOA4hU3+2mH+6odGC0rzJKEm9Id67zzhGYwherLrSalKSCdUSDpdXCfNYsOvH7FfuiEGUnIJl0WiK+gdcxrldGVgPDw4/jT95WMbCWTQ8dp7XkUq/CVgii6b5JeQFwOQxnm/qWmA+x6QxfXirjRHb/CQOt8IU2X56BdeJra2TKheGkMcCUbhsOajffLafHs1WyQVMZuNTl0HmlpqNKI3L+m0essgwQaMwDBacbTIMkM05J+4/rn6PVIWZNyljXW4Y10W4NtTtmXOJCCNjAsaTKrkVP2kV/SsaUdxBIf5+O39AveyRDjfvHzcUub2kim/1Ftm4ACS2fZUphqTXcZXUe4956kAbo3wixUt38K8IXOdXsVTmAJ+knehnXhKko2P0+T68v2NLjQmYxFoLknIouL3q3EPZ3AB5mYOaKzbdnqaywvS+lVMZCAz0V+OhPQ60EJywhR4sCcwsoPogne9iYCf+f3FB8nUKZAgMGJ+EUHM8ldBiIPALvu0JNF+rXEBtE7/duO4rZopJ0GKLfxSi6aUn5Ll+MO5RQNo1FplrT1eNDVAuuxX7k8+zacyiIs26AbukJbvcO4cyEob31KdKAOR9FpDNr9jio1jPjUYk6VtwO/VNwVYjOBC6FCvEMCXjgZuqyeHkVZOYs9AzaUvozRyOzAbZYdJMNu4S4tUNgXDaF9B2vahwE1NYTrfgRc5rTfzjIdH93X9Ba9aWHaJHVoHF9ryQhIAnBz6oww9i06Rb+sgat6mqGw1Nin8CxBgHikle7eVA3P1E+ZNk8jkd6rbukK49+QTnCgfgo68A2TBiCJRa37olNe4+YYFRvAJYH+PeS5oimPnxDHnoXY/x4Dob0L7r2zpEBgQaxTcb+sBAhoIPEKEQ/sEfQf1DFgHPgzE7/FH3oUzL5Q+obuyZvz7zixCZu8WZDwFh/1B8u/rCFShRbNrSfs0AtyorIW9CDMEh9MkVyDj+g0lVOSxS9c79GrQPPh/fjD0dvTN6d/GtcCRv1ZACvX1WFchFnGN/g+TSaKev2NBUMGDNy/AU6Ocb58AzUCwpCL1jxDoD9EfaPvEniPpqznk76muMcoHLnR0Fn4QDsRHogRWUe3JEVhMmF/MT3Yo+vqyE/VbNy9OhjDm5b8JPZqG366MAv62IQoSd9EyYUS69iFkOoge7E1Mv+xsOvZMfg5EtoV3t9OI2Paz4MJHhti/IlzondyDAIufizGpMHdvnnlN2SM8hgIWWObuAz0T/W807pKKO6Ua6I7u6BNfqhZKbyA52M8wYSyTK30htxjaAARNOiUY397+zLMr5YXaKhvv1mE0cdvP55vY4r6E/hvOw3mgZ8F2bbkyNs3vc6rzv62bArtzuXd+AER9NjJ/bRz+Wuj2CZsyK2Mui7PgLenx6DKyIL2Lnu9zp4q0ubnNnXdru0ad07quv3x/MPZNh4UIDPB1ufOfqfX2e1yIdHTHXf1a5jo/dDOTF1Hh+nMj9o/nvr323SfobUrwig10+aH9oPLa8XViU/QuRB3Yo24jwydBQFoX9bBdRm38TPdBWmDabcD/0dfx/Rz3TwrW/b5HYJ9LDuEn+s6FNtfdd2Jz+04vZS/bb12O/udriossd4Wyr+Y98touX4eSnUWS7RCyqQiN+rqoP64zMI7f74tr4iwg3wg1h+WWLv+kjie1XV34qeZ//3Zd9tUqs2Gs31yep1u+yLIfcAWF9YXn+jwcUsG+c2CfHLFlj1woZYzzXIQH/VOcJBowKnM3eTOKf/lFkTSscFD4zPYH+03GDgNw2ooe7/xaO7h4RnkcovwSM5UeNY0xZ2u5/h492+W9BFSDuod04FY1KUS2pNsetabibG89AySLo8vcEuzicdNOcv21w7eRbxiG0G0RYf11+3MbuzsCKtOO7v7wM8yuuxwVmrPmOLS9XT+PRJGIemojfW+lrkPOGHXsCmbzZ4dQYICNE3JsYS8Ea2R1Vbgz4h8UdcOuEjG8J9rjSDHY0KkTQC1dzuYsU0zMYyD7f9SnO/SDJJWjcsGIzcIu5YFuPCvpuFtcLG7rRBgWX4P0MPjtj380ormkptNW40EzEvGa0tOo9dfGdZjJZpNl5ro0D377s3O/sHZ549nrrG7pFbe6hxcy0VGQQFIcWpF9ro7e84LB//U5FQzwnj93KcoBBozxxnwGl9Rh85nW3InQFv1dy1apgDdULpHgChtyLVbPB2Y6U6+cF+4cpZGnuGGUJgwz8euRp9NGy6tOJifNl7ySMfloRM0RhZ+jmdTa5suVh7qsbXFLgDV19avZU6IxADv6gej8Q8otyJlOM+xMGmFJWQq3HXrRN97qOJQAmAJbSc6kSYAO80tSS6NfWHaOWITO7MF7clxcGxSN/5if7++kAw+p7ZKETil7bDn4KnW6y6sMGFw2Fypn4UrlY0utrMqm3HrZdVqFEt/jBJJ1A65jVALI2YuYORNyw76H5mhUwHJ0zv55a+rS7OWVVQgZ4d+5mRxIbLZye2f1fs+xjhsAQIlJm4A1pIjr7F6pRRxZiBCg2n1ejbp/8mWs1l4RwASPqrkQnxehPh1/hwmmEpAOa9w7f5qXzqMkPIewa+0IUrhEp6xaQq2+EkMejBtQEXFvqmG15XnP0R3dBKtZ0eKNP8vMjx/h3tVEg017E4Ij19Z8IgecFe3FBxcg08kqRp8ijDLjtjlp7oY3dcnCgOk5k9BKh1NEZ9EuqBOmIktNmOr28QyIfm/K1SjWo2pv3ICXsO40MY3iMoWLckJqZX4YoVhcV3Pu3B/uvtidvjhmzqHkhhamAkR70BZZE9+el9eZpvzfXxlWCCka7zm91ZBsJEUpeqb8HnLQAUjdaveRjqefDfBsxQ4sbpMlkKn7F+2dr6xd3IZjufxBGNtVBRy5wO8gBmFT3T6ksJb2Y85DbMEdZgmBrxfCyUJvcL+nKPmpDsxTsi5h5Kj0de3Q4uAGK3UMioKoVv/xYvrchna9StKPdzpA7vTTrVdk/euQeNrgAY48h5LTeERhTzM74vWeAc+WIZyGRSFhUO2KLvGVat1o+3vFtWNXV+GlcKncONuKE+/VxsRjuNqO9KjXB12uSmMMeC11DDDkgs8Xg+pgcaocmS3kigS49HR4kpSCi3QQxwSz+AMdDxPWRMkmORpZz1IL/GKo7AlyJOlBXKhDVwPOfpsVKdGPTFgZcXGtUjTqfMJjPinfYmSsqUDI0upqZMvtsqyEDGIeBJIraS1g7HCgzvyKnHjG3BafUSb8dmLacnx/hpe1TvcVzvdp0/1txNiWD+dCtX0dT3bN7j+tIbhl/j9a50vTbMKWwL+xzkrNaoTvE6yxi3TYmdeWr7DR3HRSjYBPHLBe4otVa4lOBhGr+GdE8Xjjf6Ix3wsOWaV3WgMA4OQG/2/D7BDF41nff+z6ozkPRyDSVgi104PTz6dnnPwGp2T1yt0ruIFso9tbQGX04KlxYYQb2BmMiTTTq1aeoYUXWPOODUtzJlgMpJV4YrEV5JxZ/4NkCLxH4KYk08t/PS6zdvDnfwud626EXTVwSNa5BJoplrN4Zv2n/32r932l51xe/TyJ2qjxbBY3BISRnvfpfyVgY9Ti31nywvo9ae73sVPwyH09Xr0gjIEuorCeHA0uTQ4y0wXOrc8GIQ5uKbnASIVmAnZMzAdA5wZmSsMs9OQEMFUMu4yn7VfYSKvYA4SmNOrkpY+s1z+sUjKZDTrmPx2rRdvJjJMEC68miKTeZzVeb4ACOUZSNlsntlhqPUSyGY20R7V4SfenycS5234Yr5fMJlRNrqBONGV9GH9aH7zBWqf4whPtzHKSsGLW2XvbTyn4ETqf7jbH1WHASXWDsGMr7cq0hb9eNZ4Fy/nnNwDydBRYwWg6W4c5wHaeWxY1OR6RihC88dKiDT0qBI8GkDnpAtNojiDILBvPYrgbRYSaTmTYCUM+zkFc6OEYJVxtBXmBPW8tY4yGddc7qT2QISe5IEBqKiqN8ByY0NJQ42Itsxr1fVhAzf0oDYFH+IvEXGIP01VDd8Uu6ItuRXXcgwNb1RkyRD7CJmZnNvomjodVfxDBPfwzkL0wMsw7kgWACjaNxTQcDcYFOEAIpyh3RYgqBKiR/FdfrVcvCNhhz4GzXTY4DCjBoce0SMIYqhoeK2H/R0txft0mmYMLeG40f4Z/5nCPyKVE/xCKa53T0Hv9kr4yVKDIkmzwcOsT5e0omcsa5YamLUaVExWbzVyNHkRkvkcGiuGx5Qx4+lp72H9g4Y2pWTfAIoDA8goyKOMQMxyi/Gip6+CihqchCOt95ZAgFaEXuhFtmovlgCY6E9LB7P4WTRiTFqLqW1A/9pbl8QwkD9QA5sOdLO1Yi+jlNMNPTqKsq0sPPPuJFaXfkdlLAYDrm1/Hk5JGlB942yipmpbbJYGqt+AONC3E6V/H3S73opoac03AJZkYfU2zUEYh1uH7d4OHbAoW4/Xk6y3Y0OFxXKUqED/Ww0y3DIy9Pt+B6UczS73Dj/awR0HpmO2ZsrbfC2ym9MbehTJz8s0QCmc3ZaIpXfbyJPpDV2s1XdfXg+LK7ZGIzO6cXVgYxHTqM/ok2cJR6ZheOYvwvn9gM/Gd958MwbufH6A5Rv9BjlpaOGKW8zNYubFNJgAzjl/d0Ieg8/vTzD6OkOFV52CaDn+TRyiMunEk8kyCUGK80XfMdjeoJwGoLqC6OkYAmBcZCnZ7ZYl+CSRoPOfJo8HCHg5tX+SeQA6Z5/efT9+/+3pm4/eeq0AOsKtjmmzKfDR6tIqoax6E0ofis2SUMdYZOq/VIOvaVSmLD5uLs8NtyL2KBRf7qisBduOi0Wxgwkvqd9GZe0Sz9fIYoDc3CQDdKNKQkCGX9E1aiUJYKfRUi20GqgJ0gtORtsYjcrwiAjtsSigA7aSVHUYa4iVrKASZdiIAjXgUhKjrCOubKBJFaP50h4ck5VoojuqsEseXDYmb5A2xgVlARK2XTjlA3GED41/yaMngjdmLtAcsnTOpsepDvRcCEXrKsF1HieDwpV8iDohyjjZyqBobpIsB0bjA/jPyDSHGxQANzqRFlt6zjNgAQmYlpNlOliAtBVStrSOb6+AQZMNAeXUCW46nd7p2U7xiHQBxRhtua2wKShJni1MiVK8oBHV1IBmzRr0grrTRgwWNmGOrz9USDynX01xSw6PHSxmH9RwPnQKC1ary47A5ia+oYJcwJJ4KrEsKH0CHZXHA/kLPKNuXu8ofB2LvnliMlmOM9AOMJ1pl1AwTgL/mjWIQdfAh37s3hwkhWSruBe7zqf3JHP+iMlqww9JfC4qfiUwFmKKyjwkmFzFGqLElcWNRkNmfeF8MPxH5C/N7rMtOv7qnNGLpv5VzC7MM4g5/i5oU2is47XSFD1zfPS1nklRXuBxGiyz4kYsRRBMSmPGrXjPAB/CcE1w3wLSRCDhd3SlqQQX1yVfctoEtM60BYaPKo6JEszSrDW1LTfUEQcXjYL98+LFLVHy3n61u1M6s3i1jK4HRstpMLlp7u60VSWr440qGjk5dBheDuh7HejRFPDIjW8RyxcT2tSmoEU388hnzJLSQiwy66fiffG3Q3/GoI+gJ6bJyZEqdCx23BrM0EXKe7rZT9s+ouQLoA1Fk3t0BGHXgyFn9AkmS7K2QIBOGi06oVwb5yO1ClTy4DdJ9RGenUGuyVemFa/LS6MscRhGm8EhIzHlofe+7Tw54ZejS1Fdp68vG2CVXTa8VuP2okEYhcdS2ttB5ag/wIAIoXHRyWyo1BIHs/mn9SS/eX6/ekh/kOhjEhtwClENr7xf7E9JACL1d2C5xXkchZOm93Lf1BRxrrLB0HBzNji5D9i526CmwfhXfD1olJLu8VIqd/uVBMjqrQI7KAZK9+QeEfL1ft1W9ssGetjxFMhFgMQskmsDS2t4daeDcZGk8a06XqdO2gFPw6dW78AbIPUUCOWz+3ql3dFg0Oi+adTRM2r6hE+K5CDEkncHfxVBxpQAM75VZYyMSYZ7pdcf1XjtpPqNCR2qej6iPpsHQdLsdro7G4UHAE4Zi6VMDNbO9DUYJw2xnAoz+fUKFQBdxMvMcIXK0AFFBBQ10DKz1ojDh+XNdZwuw9ZWa0aBM6oOxEhvJFaSHHfroFthNYLV6RtzcTwdDEFdxaisZYqKxKbq/VpLtGQwCvgmMcxZo/VF2QGclS1E73WmS73y8HZLciqvcIj1lqRpQxALL/Np/X//5HwDGLrC8UzRfQ7iCXPf38DyIO0H7yKhQFRxI6y8m6DFd6VhlgYHkwokuELqgiAHImdeh66wEP6h3R0gxkxJUhkvjQSagI6jawBVTYDKeF9xSuJVgdZCOWCNQC/eLpqpzRisKwm0NoXt3GxIbCC6yDieNuo89NBDWZUwjpzC998NBFSVfm7TOLp0tN4s3SC9yx2AZplg2rn3Ak9IrHbty5XyctCzewQy60aYwc16dsV7kQ0QwFaxGuWPSnwN586qmKvo/eHIExYp5DhHQsTLZpyY3DpAsrw9RnF4aXyJWq1zevIuQ/cQug46ZWVEuPxeO7glXrVTVfGf4wu+AYHKTTnJP8xVMMWbJocj9VSwG4tWRYPCu3lK81ME7OOmKv/UPXBK6XOpBVdX+jjvGSl4UBn/GgEhei4yoabAWAzjGTB1ETRrjWUcLKYRIZvLtgFSQCc1TgFfmCBIYeLKG0bgCcl3zDcb4t2UwDLxIvvCbrMxpyKdgs/Agg2dO/FsBtypIAT0+MkIFjEbbVqaYkpsC88cW00gPeVtU5MNpqbI4wJWOz4Cs9JLSAJwRy8HUKJ4rEZPYufS/bBl9Cat2kGd0U9oKNv8RtU6q58KCUJ0RzWrD+V8VXNXiwVXQ5WwXpP1OzCVYqEyvMYZslD+lpFUf0oxSKhbiuuVcA5NgJ2vxDDlKukbqVQMLOq59l7bTAoTYaYHobNf40OgMep5nXR7xEV7xPX0jQiRHs4VQQJ1l2IX3KRMb1XeYqe3Vn0KasC8icaWmA/6t8yDgeGHmRZcqbTE6kaQjIUDuyr1MTYWRNOWsI/RcUYJajv/hv/CZFMKPESMLCEZiqHEGKdxOMgopDN8XKeTLPk6DzMVmcyP2ORdsAQ3wao5EuvWkwGVua7UQmKWiO9Uxj46DSHhugz0NJca8fxS2j8MSL/BmJyCd0KpYSNGRQ1+sUYIkGWN1sOjeR8piCVqbbpcJFmTM+BxlEVLtMl/PK9FuZdLARikbYiuwFhSU12wPmu0c389CHwTMlH7gG9VKoHgum5xgYOeihnkhfztFSXkWcKWc34+/uHw9Ozo0zEQl3BEnfhhKvxNpj/qjO4QeqJHqqJE17mo6L3oCa9nGhup9lRzc85DXJTFszZ4puw29ZOxMAT0PuQ9ouMsnNoicKDFp4ORigzktCGLEXfYysK/Diji300v0DVkvru9KIWniYvh9b18apUYHNIyHRL0qjaJg7kg5iHF0JhX32KT7KkiS4BjPK2qafP8PgkqWX49s23XrcafVfBTDW3krPLYDTVDF9GUZixbLuAbEMzqo5PCrME4XR9kpzixKEFsGa3y9X12L4gApm8Hw3IGUB59lBWrphJNvIhwq12yDq9ZtY+NCENlCjejveI+Xecl4PqnyAXmJdotX+dkisutp0Air7wkBsbZ857YcWmFmBsPzLjiiS3xZ9ktioniKHsQ3ntL6eNHJOrDqJL+c6OLfutSil4sZ3TnfdfblH6N13Sz2Rib5LBn/FU+6DJDWXqLYV0Wxb0+JNJIyoWLvf68KPbKAlrMrRBv2vs6KtGouCwemTvEeGQQT3exkHKtTvo1GcE9yw732lhMvlZzork82d1JL8UVFnnFDK7RLMQM1OgUayeElQ5yEDj9gcIrXq2gOHCN18NYc+zkWLmCanHyLHwoOUClDIee5Yzt2iS13AwpeJK8tLzif+sCktGP1UVUInIVEKFPRF14MA2f+NLVMsdjok0ZAPDd5/Px6fs/ntYioj4+oxDsBTBiUtUz9lkLVN02soYaCe8aol2ZiZ/W9L+efTp+T4FfMg99Bsr42Qdb4kyxuHUF72nbo9UdTV1omnua8ovSC8djYDL5eEyqVYtuw2WnhZbHZL+8h6mrXqhe8S9d1xY36GJzFgXT3NGlqG7DL23pre5wntluQdrqPgyjgKZVmDk96CtG72MfMohfxe+/p6tp4/ReXvRh3FneRgDbevSb5coQ1UEpUF9dny7OGG1T8FsnCfAUAr+Aj/S8Qmsv2Ecp7g5vjv6FcwLud7+kH1FwS2F38Cnz+zvdvVf8Gog1W3PDq9uGmhRxR+FveNl7S0bl0RuEnV5N/XtKwdlb2yLA/jOW3H53PKhglZxlmDiCFaWtJ6kb7w9/OP784YMtibn6pBLxdss6BNoNuGpPDj+O6er4PB6/Pzyl3zROfXvMq9I4abxEhVbvf7WCCKEQkaN4Dt+fBePipKHW6stK2hDgBh2ZMqQ4ZNhJ+bJDd+BaO4xE5hPBnd7xiyYN+/TT+ad3nz6Mzz+cjc8OT8EQrW+iA5IwXCwX4yIlDrYBVX8QWW7g501vvFPfAmpBjOfJlR9GTY2aJKmV+l8mGCvQUQysWfAuqKTZyRXGjaEbRZIky9ThMlXXaFR3KQvuycKmZFQXgrjGBKNskqiVy1sdyszL+x9VF9GE6bgsiG2oVbdDjAlVXJMmcqBuWxc+9L0vdnd6FqFkMEN1KbsmRS0izXaFbeVMju08jnsibETek4auOPkFhuM+YEeP/Qfs6VEczHFLB3P4Nnd/ki/9Oe0GEIMoYmBSKcHVCQZ2O83ADnx4O/4A0vFRLGX5wXHgw/nR+YfDx7/+1//sHKV+5EgoP0goT4FV3UO507Nzsz63aWnx6PibT49c33kjtIq+aMGhW4h7r7/8YvGAI4JBa0N6tPWjt/opCtqfAbXfg9CD/5Vb3X31ev/13qvFg/IETIPHJ8H+xzenx49//ff/Bj0ECVIXhmCIJBUwILr5DSUuZbAOnG/iNAgv5S3bHeeEBvsuT+cv3+GFfehA75gAsKPHFryE63NMV2/c+PNBZ2ffoDUYMh0iPcIC6TLJ9Zte1HajGLe2ftSF0bqWeC6zwDNxWnKzNxoNjBkH4gb+W9xPKIlWbCkmAVAIOqcwHcCEvNkdjMDa2jp5c3Q6fvfm9PTo8JQvEwOZNw9z0h4Ak/48v6JEvVO69YYyz+MP+itXN61suXPepEt+BHjXtDKzIGk5heJKBfD0QR4iJIXs4rUzied44YlYO6JaJ9XK94tk6sK5ldCxzVDckg1M1xyXSKtOLcsH7Ax+my7B6L456YQZnWJpand/YmGVnb10nhXPlI4eeq39R8HIvHKzWKmHF4AiergEPBzs7+/uV1K6g8kCI82Czpv0colbUMpR2HSDuwSUVJjWppikv4gZ+gtMz19obv6C/3iD7z6dnffxjHGBKRyCkYpu6HJaF/pQpCga6SmoCUkD+jPs9ds9Iwe/wCBjTWKpwJk7HG0P/sV90gjVgRNYJ3jEjJp0jRXCJMWkovCpE6KMD+EiLBWAF7ScGNZcGk7x1JKQEi3VkRTIdGgfz0Y2XVhX27CoXNmZUDteiBOSqqZxGPWub5JeJ8Rr25p3mH3G066hbDlNHgjSd8uJlpijxjNv/CRYVrnyI9YnkVME02PUB/XWakc9qLjU5b1aFZZjPcYK0x/i7ZzoweKQExNOU5My3Q3Mw6X0ekAcPJq5YUiqvsbBUglqfBi+7I0AhbjC6CLO4oS+t+IOdATUkrmsBISgF1hWN6EvQWomIbydIlf1XOsBBUS+wax5Cvp1drdOjrzJqmZmcExRF1ZrnC8e82+tdoOwAsiueOlgjvsXTpMif/CV5/yzo+9f1CX7WXHwS3OYI90Cy3MtB5FFRieAkrI5Hext2iTUusz1NIGFBSQ2F2Aa0Gz2b4f93R08RQC/dnf6o1INcvSIKgqtmCqAlKVmQtNDIpJ0cLwUsigGZK4dmqU21vkipLCj5JxDVpFGQjF0Ne8IcUR5QY9QpLjQClOf+xYOEzAtgRdIpobir2mwo3Vrev15dIuiUSwOVC6KvqVaASrTg0SBVIQ7zjs045XeLCQ4B7Iu86BjoxzTQBVjlYeXxEe0RKQNSZ6CMSJA5IIwfTyyGExtOLsfL5g/YtPvDk/Px8efjg8x6uZNoQmxqkj60cW9g9QmVKZMxN3QHcJIkJ01W6pi2qzbofBHbYNK4C0eJvdJs4etWn2hm0wrrATcL86u/Otgk1nNr/ycUUVHP3AomXO+jM5pDNiedX4rqEKDX20g4wAwoAGwTz4XzsuDivbClr9EBCxiC/KeHPsGZcl1Qk4G5TspGEudyCrfniDlBDQTzphokFBkllNAUZzcK5ODcIAPk2VK52uJBclV0bG5aVJ1n/ZcJO1IDRyVN7ZtXyrb29Y9F95tEW2PYaboHh6xV5kMXKLCFhP8oGDGmK626Xm12U/DjJIuRBOxG8NRch5fHgLPYtfr2lVR9kWsySZTgHhNg59JSr92lqhE4mHM7GoDjLve1oY7aqXLr2ozyq50G5hWllhaNb6C1YHORBnsZ2Y/GoYRu/jmHz0kFJkcbbVMNhtRQaG1G9cbeupqGZy2waHomDUtEXhi9ddVXXXaoqtu4sumbDv2ekXbpqMIotJWuBZZciCST8sc1DZOR0dWrOtB6DNE5zw7uM0n9Vi7vlreidZcnEhYjDpMdvjixfUtBmhp+BNp22q4BlbCCgNRz56zTbGAvp3aHjRNDqWPqtSgIA66z4WGyo/eo1uNYoQqQ5dDLdxRMUCVr6Xsxw3prlVtdamSWuN0tCaO5y0yDil0z1Azq5dTSW8uFLexYHGrk76olxgrxEfZsBbur9y4Mj0LRQqoO95l+nh2u7sjzx52v/ampwrGpYL+gH0+OkXciGvLsXMzdCmNhzuiDDEjsRtmLymTeWiFV96JZmR3ISh5puDf8pzjKzXRvH6ZlDl6nNSxKPcqh3407FMtcXuzCDrnQ5rlTJCiMcUMim0Yb82GgfSY+Jmf56mA0EUGyRnHCn5JqTZiYDRfOd1KWIhwSireun7zfeWmu35VBDn+gEehc4+ZmqsgLDFMCkOE2QCy0UZTvk1eG7qooR+ws29icMHaDX7rYKQJvtL4lgaiaXKbE8Rl0IB16dwPX7QrgggMz1lb5MADOcBH6aii9ITZ/IdcpHx+ypLuHPPE06Ejas05O/vOgUXpZ9ug9KT/wpYfAoHb8tlVMJ8j1yAvWlYxoxmsgejc/KgbyX+TJcw8GXCW3ANU0a7TXjrtCWf4vZoHd51fljGsSYo20y+Ou7yhO+LWBqhpMzMoZoZ44NBApptl5Klun9O/Mf77FvXzjxjWfh9kxet3LCnPpb+lW9rCFsV4d+kNpqM8ku7+3n7RjPb9HR73+OjfDfBSUUlshJoSH6sL1VN3dFti8eri7DaK0Vu5NV5c8S1D9nqehdms1UJ/O11uvS6yVperBO5VgjItKgu6z1CtW9ncOi3PHsK2ZVPr1uYFLEvnqpr3muMmmEfgzhcvQNcrq20Vzc+ing1RNRs9HSxS04ZCRRs9QSf770FU/y+vF25qgP/PqCta9TS7a68aJblJoGBp4k3NyxaQWu8GqAZ39HasPoD6yI4VDa+KLanpfn8Fo9TjRnlbDjMhjqMgv43Ta+BB/kUwx707EHjFDe/jOJrfi6S4DCzmfS42gGGqiTzUo5awptSKxkC4CdH1uCiHCRkyUuKGKWdF4Mt4bylrwjJDUm6m3vMCNB5ohI/OsRjxusgGsSEoEjMU+38IDt7NXD6hZHQ4fAj7O48jGWEBf9+8eweKE0ZHWII5oM1hg4IXZj5mDut/1duToRdO+ZowWPYioEPUS4DFb/NvDpOkBl6pBvgT7qBBQefj+ecBv1nkS3zBD5iGIUBZUertpYMj+4vzaZlj4hgujDsHFGDlzzkjaOMPjUfyVGuf+fx48d1y3RnyvviWnRAIn0t7rZ9+ODz98OZPZ+oW6LqAlnNkXyqMxbws91psvRH8UOTT94+gbcpJp4vg1BaQiFwRSYQVYRAJXLegYBgZ/FLKEK+OdmTuOCAVsdgmVzGuPSYesdaCO2CYkzDXrZ7ymT/KvonMiy7I4vKc1F/8pjGEEZ5RNChQkrtYZdtHJ86wNyqQhdHVGKLINpN2gx4SPC7Ou7zZtKzClA9Yo5TjkBJLzi1aM9q5Wg4tCTMQ9uHCn4uLa1TsBbeDT7RfiTygpPIQSPhhWJSXYQ9an9iq5BLxrTXcG8uZlyMwHteYgEAkjE/SvXlfGjDKd+C0nPef/njcQkSiduPnYHqQJ5ab1tUvg4YPT08fj4TIBvoIJ0HHOaPW0cj0J9iOsDuPTrRAKElRoGYG02ZEu9ZsqWhRtYJbS/UFS1XVF7OWsVm5Qi2xqCIb3VBOlDaJFwucJ3l51bDde4VJU82FU6oph8x1m3x9REvcGMGanhgw+zUo+MHTb/gCK5QoXdw8IS/tcitqLWVlu3K5URVYo1WrvaJTNiChAns5jmbhZU1b5N1RemKLdUa8ANb1Vra5AjRx6+0KmIqalZaZLPQORPQObgPCVMOiugPe9cvSpwcBZJzCfFNcvwjAucuMmRTfhzL7HSYKnwThnLKiiI+e86Jo1mmDbB3pND5GaJo+TDdSLfxJi7n2KeMBHmYA8vrdAL4Vz2WC1T06sHapWBhkzmKZ/f/tfU1zI0l22J2/osSN2UJ1AyAAsnu6wcGs2d3sGWrYJE2ytbvCQFDhg2Sp8SUUwA9x4FDo4JMPPmyEfNDJ4aOPjvDFJ/uf7C/x+8qszKqsAtjTo7VkKbTTRFXWy5cvM1++fJ8Lj2yGTdhnt3t8l6W/YMHAvy/1k5d+IhvwvovnfSqGSwmjEUnBsOyVevgHPghMVPBsTO1HfIR+/JQJsQUQVQ4LzMXZAuD8O8Vi4SP3jSE72pOp9EtWIWA1wLWkO676JNDU5lVHQzrJdiouV3+Uyh4iF1j5hpJb4V/tWodP+sHw1ieXFB6qEnvWjgOYMJFN33eskaj+Fjfwx/UNsFBO0qLh73t+sW7GRxMmbGqMOWFoAyXn7hhQ4j4QZwFrYjTicNgRWoaxPQgPDl5/TqRPof6IY2fRDab5FiUyoRGmYL3Fx4tp6xEnn1sR3//u+PTNwXH34Pj49G0XHQkvdLiN9Qr+94NLPXh0dnSW+1K2O+e00XWdZslmm7WlcA8f//6ETjoHt2EOIxBQoWgWSHQA4oKKpC0BGUt5R8jL+XAUPjw3iisaX2smOBNDFgmeXEjJ8AoiPFSyIl8VnU+cME18NFsmVlz2LBatGCwLMP6AwpM44EoViOjyQ7wrl2YFWKSOEYtpStstXfRMIJKzvoYqjbtU14DflL2z89P3R8eHF2o6C/FSSc19qcTh87VtPo9IfKdnui6WGm3Zih7g1YI9mwwa1YSY1iJeDGfdfk886SiHjHGjhPd3SI6BdcGkqyl8VxrH105VY3Sl4DYdSQD4Tepj16Vc+7daHwW22ESaSRlkC5ZJJKlMcH5axrKBO/P8YQY7Fp7xX/hsOR/hA/jHnSyFU9+1fJGFykhSTu60HMy6+odkOUolfrKfOqCrBkaGKEfSKG/aQw8O2MgtnLOq/smU+JX3ZoppMGFJkGSL1Swwt1UPkyyCeBouvOkEueJgOvHR+BGiYzsrO5D1swjEeZ2rWkLjaecaS3ImqNUpIdhqawlTyG7PjNRkbs/ALjDHs1j2ooGaQ6oiW0EXpwoi45tY8WqvMAYVFIuS9H+CLczMcjYjgceW1qjuERftKqnZNRujG0QIR2jLBSjI1jlBeBuzX5SHqolVplc1TGDGta0nf6evRxvj7uMxQv4cQCI4cO+mqAGH0w+OTRKblLta7PZ5MIaVnBHZc4fvw3OelJb3uQulkI9vcbJpuvdT4VWh2XO/6T8fJtUqSfxkhcCQ1UGMt4g6k6qlHkBEh4E+nAT+unUSf4pwqAadFWIEFyS154l6Q16tXTOS90SfqUy0GWqmkWJoGhXkl7QvQCqrpYcdPB3z9+GnITqp6kVCxiqQiG5hjq+Hsb8Z3vPwTs7aXwrR8/BOfHpjhezPxzV1KQERd2jfNDffahdK24DO5nI0J1TF3VaInhzi6AGbOdZ5f4XoeGgJACX1EUrozBNTIoBxRsJxJ4CTjYnGAT9+GI+HcI3o+wW8i8ECDmk5bjLswtMsb23rV2SuMH5uJWGIcBiPIrZ/y74lZQYPinrEu1nIBIix+Zya8s3N0ZhvcZyDa4o5yzy/2aybHuWav6bZ0J+1jCNKqFhvfE0hlqJ0o7Qp8+FQNDnRLG1WzYj22ahWIztsvVZzuNBK3JZx7eRiMNBdK3LU+eLA+JJxacGm4t/uat2FHZr5IhVL6jR+YU8SHua43iA9FfTcVm6LWbYd5a3BiOYntsfeg8K0y+mqJy73QBCb+LqIKj24EeozE+59Cy4Zo6Ic2X27xctCLep4buoBYH2j2gbXFhy3qm1YphUalPlnT37yF5gJUz6jv5/wrTuoHv2PVUi9Y5Pfz2FjGuIJFyhYLo0M1RruYl7CF1X8z57SPOgcDWiSQjS3VWwqsujVzqNIc6uKyt2wXS5oJPkcuA2ziCygkJpsGZkMy1xkQorzldX1FrftKFzC9Uo27nw6Yns5CLzqjmAKohIbAX3r3h7xm1WSclhVmPdIYZlWFtI12S4XLBzKhwkZj/yNtIvw96dwHv2dfZ9lzlRF9Y5vVw8uRiAVR8DSfkv+SHLr7Szj+Q6psnd60WRHAJmuSMQ3LKM092zmliWLvjAx9lSYSSVzJlyR742ghsFniVu8mixYfkICwyuFXxrds6pUIeDCNY9wWuWgiZ8mnKXMT5Sy9NxWy5qhdbb6N7XfiuAqZS+ynk3Abzj9dm9Kk+5XJuuRz1WrGzn7x1Jvgk1abCwsqSDo3hRj1ug0HFOieJq+tj8OZ2iVdpTbyaFNBQBWRBZLO2zkfqMmKjVKYSE6UTZ/R6vWWFjGqazyLZMrzczItVxo+xAWjJmJuw42Qy+2NdcCUYoKTgj/N31hehqN6UxhkYANHO0MdJOGyjumZ+8Sn6tPomrEr7Dn3xufj5kN3eYMZ8CZpL6RUdhFQtRDPWbJHlwCiTQckX5F6aCuQVKfXFsqqGwW6D5Wox0v73d+e+FJjQ5SgzxEQ3hRk6z1Eec1uIrmMeqHJ4PpHVU+mD+QksQLr1BTHMKcLY3wOHGHUKmQsaWBpkLQYsq4GaiiFF4dRMqcwpXOstamq8oladNTXirhdUjxnBtjoLCAFWBi0UpjQYAxskB8RvDnVtYeG6dnKY3BmqkibSHp2Sfo+4SfPa/DoU76rDk+jVHjvv3x3RkVfwOIUu8NrqjbKw85B15CzJuecoUNC1ZwX61dYzWSfEWZmP7ckYEJGK60I9ykNBQ1P5MXdcSQB8pIcktywY4DF8hTE+R0HHEiqIp4JFZU4mp4+KJWq9GuqwAfrbCUhEmkZvy6UulFA8z9ZC41IFaTqfEcFfniCdyjHFONVz/4TnRJfYm1EbcKNjCJIq9fZiD4WDnAQMLB0OLZcDjYTu+gNifMV/fQ1gBlMpj9liwJPhwGcmrQoYF++r5RriZbOj7NK+2dI2zQKiJgO0I67Ozm3D/Xs/a88cJJLrig8SLTmexbiSQfOHLoY8Q3pm5MI4cZUkzcgiSbUVHFmGr9ReDQFOp84Ike2shUH95ZGcULASQJxXGJmZ/m5LLHCzq2YuNnkpLJdeni/UrjGXi4DYICUO4SpfjecmEQmFJyiK7ocBSQs20K/IDcyk2bqQks66+YFyJYVtEV7lhBo4AQbgWHF+v0Lq1u0jYHI4H2fT9Jhy3h/n77/PDdwdvLw3cdXyrcNjtBjmONHcOSi5GNDSWLF7qkksXTU/ozvYTcYbQJXBZFeKGVYBaSYvPoGdT2LWVVS/EBU+NV1tYZjI5zGZCSycoP4Pyl6J6mOcfoD7raTB0nleQn08UcuFc31Cms5cV4scRTP5qUEDyyKpav4TngV4fTIqjU8UXP/cKRe75A1UeaMbc6OppFMz8dzgSsx7/AMFU4F5Yzj2wOfENITYecD/6iR+EtGQ1FKoxzQtE3aJqPZiqNEepRJdlWya+/flWtvyK1FUUgYDSogooFi3rD0fQOzulvvvHSrHE0vFrAUouub0j5iJPr7gSReO5FAR9JER1J9bKXLkeSzBAqGJH8nTLZb+hP9JVp1DKcwHZMUblsKJkCdpM4qZRNfC2PFXnGDYL1dyfUS2EBwGhCl1XoEf+RuoB8DvqLhxlVCaTJXivuS0hR2TPcYXz2KPVpXPohepOUM64kneS4dWTcy26X1A0tdUErHjYSOBk2k9tHevtMdo0kFSgpRqyQrvFw4VvA4AfvSVxp8BdKfksii9GHvUJZf03TazM1FCconY2lFLS0gLqtlj/QK9WhSsz/yiHMqVpqW44qInpaeuXk+9TEqLsovlfyjW5bTuSnRHSybodaGZFmXCmNRBEDg3br+Nfxrnf58cTNwX6W4TZP3bwA0X85yTHT5lloNS9d/KvjpVJYIhOTlEpLkvbMaSIhuIqCGbaUSflqz/78lr3jy/SnVFKDUZgMN2toMpmurXYaRQoe/pnAM7/IwjN7s8Un4+jfa7iPfjhcXrnPfnqTmixWhCtThc9/qLpcmfWKKYAo0w7eoCkjSEsnKlRmjrLslaCsUh2JGsARpCy7EUD2Z2iHVblScM4JTje5kWU/h9dE3JYxbfiQydxKZpAfAyVaSMAspJshMK0eHC1Y9LlVf4EeJ6OhSthND1+TE+ws67ODrNvpE5YiMdstUDVMf2xEYjyENiKwO9nzF6OvsYwN+iYr+k9KX4dMILfZtl7XdPqAoKQmgX53CsoTpnnav52+m56+sOCmV+sO1QtsBPz5t3DCfbcM5wP3+aqk4sRTpJmXM8lQxd/dRP0bGRKsJ//uGkRuZobwZ7B5niQaSuXuOjmL7+C/14hvhRSLXunuOsCsuKSJxHQCcVZCSHsaoCZCkv0/SS7IYlPos6UkAhjyvzaJAKuzqmTQygKuPRbSGxfWRPfuuou6Y6N14sqRBo38DD8w4fdy4Ydd9DdCw6lcAEKU/u+uydw2nGDdAEuoVx76aSDLXhqGWOBQV321TS7psJS+in/ELBmPpgGWUQhW3k8eLA6ABJ1ur++0l8a89xmY91KY956Eee/zMA+76NohNuVQDMrAGnHFr6oIo6zmxZWGoGd+3nN/3sv/nLZhN5pRPkx4y2592XPcr3/9qtpoVOv4P1bf11+9qL6oVxu1WrWBvxv13Wr965fV1y+peh1ssT344kX1ZaPqKgPhv65XX7+mRYsfV+t7e1WB9AJ7khe79erX1ZduCIAAItGAL6nt16+ruBPwf3sKw/rebrWxu6d7efWKITtGiK1fQle1vepuTTV/XX0JnKLxkvGq115W4eeLevKzDkjX9lIAdc4Im33Ouuhc6pjnCsxAdXG/gMnSM+KUu3qbSrVaScGCLWvs+Vgqq/JYrauEczQfbWaxcpCI5Q3ArRVq4U2eEXjNyZJRtHq6JT8y8XAElE8GXUPOY5s6gbWlPz8rVfFJ7SRauKmcqrQ9chmwyGPy3hVhRWJjMj6hX+EANYVctKLF0ZJ/LXrt7e2uJxaRJUMsIuFGxEqUdomqjtyeujP+gdwRw4UBOp1lGYxwdRpXwbLBnMp8LCBDZeJWxPEPj0975YEkmx0suYUlB2/ZYJtl5tsIWkkPyKuL5s6fYR4JRGNR+QQicohBBMQxan66989UO6bUjVrU8n8ZlSCMDUNMKMqJTz3W0pGuD8MMaNowHQaHG+OPGou45nxI7qQOsq+2U7L08SgBFCtcREiWh6ln5MnwqS7VcICcjabjEd+tdnYb2fC3BMEMcnpGNWZrZkMI8RnqTVt/CgjjA0C45v8zaE7Rik0dZfSm/3Zx2+zi5laJUjKYClemsDfyr7wPbJGGGxxaRb2wP5/GMeXNrBz05vCoTMpWNtJ5aJujdsRMRlQ+hJtV03ck5XyAlyM7monjDMnLwM/L8rOZR74xMHGqjzEf9873l5dnakQY4+bn1Sk1/fOfckPt33zKDeRvZ10S09oOdrpKkE9c3Ar3FUYE3nziOSYrOVlJazm3383pmAnmtdEFCaL/KfacCBe6YjuIK2oD3BqoN7ggkL+j+SpRstbKt6oWTbqqAMWzDYysihzX6Hf5BRXO8vPyK1ITxzxisa3ZcCw8fIhJG7ltpqlxrXC5OitIwUYfJu7P0m+Kz2QKNZhslU75X766Hfl6q8J27P5t1bQrqFtXFRlyTVdwtsA5R2fCkpjDwWhxgrzv3clF0wGvk1+rzpxMugPKthyGSg5pOSfOHT+xGRA1iemrrGRwDz9nwZBEl/PxmkXDhSBSJpTC6n0EI8DU5cqGYnvMjNIak948nf6ANiYc7F2p3JeVh7cl1gDZRlUpb9ENB8TeBxFRfpxsZ7/jpKXfl4wPq5g/EZlFusS7EwDGMS6m/enIKMnn49c7dbj8uj+hSILpdXc8jONQ58t+Fkot4fyPBtPud4eXki3N3czrTQckn/g1LEPSeNmA6z5xJ66Tt7gxsqTsiBsMSXw9dHzJASrl5uAaBOx2Np3Ew1KjVlPZt+nFDeWtLflvOeVf5ZiLivC9A5N/IGJBoL5JPolLOos3FQPlNUmtCylxdnqxhhRz2mFkAkHw0h0fbWk0fVRP7nuLmpRZrY6nE5jYSdRH9K4p82Ytpx9VQnnsfQsHZU4j4KzLySediZyGSuVx0SiHRahe0sU2CPK+V4UXEEwTdskw/JTXFNF9ztmVqHmwT9hVzEfFy8cIi3j0ydnZbyJYEq3JkRF+Y46X+rDyspyhWGVRC1aJ/fRfwKoyGYCuAIz7WIoblgzVL1e8wqS5KIu1650AbvrfB6kCdZl+HAwtq01MXF7hfXWGSkXN+hwAXL6y8HztJUF/nHNJsBxbdWMlfKosw345Gcamzvnq/+5l7P5OvLNY0Alcq/s/SxNnyo7orOkwNvcyttAMLHX96OZ/K4cWzDp1RuNv0YCy4Fgjomq1U8W+5s6OoTIR6qxEAGrpILgWCUewybriDd56UW/8TGvyxgo6k5YRyMw5ujq63SLq6wnBVyWbEjGQ4tEkMOW+SQisicICD5OFxJcsfBBNWvA/B8XghMaCRsBotclYPcKmZFr+bDMyJznZTDJRZmSRTOLRWvFkcS+Vk7pSlWk5oapKEd5FVGEmN0MzCp3xjHh9TI+N8BLOlWJljU5QTl7vpl/vddx9jdn7dJ+SvMW5J6U2znHgMqGTd3ijl2nOsYEu1gY5q8Sl3yaVucyRK1F+r6xKQrWApnkHUs7p369KAZKSD+KXL/REu8POjFJAwfGKxiyULPRJhg/5gM/rDd13qnxnxis2evy6s/7KvfpRtV75eSDHWolJgRClkutgfobxFmVvNyhALEL9SY20MnjKqhUQgITzIl/CSdPJ34GORSeE9Gg4qdQoJhPRqWEQaq+2l0OowSyCl0CoxlpK9VVyXPf7dJG+vDHzggdZq+5swCnBLGFqTJIT6hR0tEOTwayCNSIDGieB2eTc3OgdSwwJT8rabhlA7/MADCSdumObwHaQyCUMn5F9Z+u8MEyuOzY81e04lgzEb3R/WT1FYkNRpTNEynErqkh4NoMuMYKNnTtICiquilGck5vsihIdwun1TJ2dca+X2GW/Cpc/dPJ/lY2t4BPFS4J5TJ2fIXbJUrA8EuyANOH5rESBjWEqNl4F7rLnltZPMwD1XMJYchxhosnV1I59mc1doS+pTvGzNm6KTj7ZjYWTNM9tTTejogCnWibCya0KczvTJMpg0f3ylrIrPdNaVOT2MxoP1uz2iqe4p6bYMOzC/Bqyp57h/KmF1lPsizt1z29vOh2VjHkz26o5J++jx5VsGZyAwFksi/p7OimvpDJ4ovpXBdW5uIJKHpvJ4a8zzG2q45+iechIpabWVjkt9w/nMBJH/cNNVM9ngFZa83x+eZmRHPfsDWP58XzOXt8zV0KjFuSE4RkBfJSIa8+xo9KNjaA9+SQnWE996CInfYwk3bIvBuvFZxDepKxg9Wq5wG7LSgtZ/kzZ2hKN4RJA6Qvp1qCURsYF35CKsf7tFYzMaLCLDTaSlPUCb2Xlqn1V51tDeUE2ZP1NOpvQz7gy7Huz8EEQsVSF+x6mAnCf70gkZ5+9JSfUanmPK/ewsdTIdP4J1SJ5Aj+r2PY/S7yv1zaR73PFDBxyM18YVhPQLJBQ+1x5VsWm5rVEuVMKo+fKu1QmPlU7dYMqrZaOnSIb1TJ66Q501VuU6tCatVRzpeaiqxDrknM+pBPW/Bq1t9bnFJ+N+rmWrMw8UO6rFpXm/lIXLmLYm9+6WDusa29ntqwdDxy0RaHayUcTIf6ZKuvO1MgJd55g0d3RECsoo0H+Ciut5t1uWSsMsHP1sX1hfek9AhSWPd6GRsjF5SeJA/Co7NWQQ+TC1tetfXV4LnKaOu/gzpYUiJ09GER9ewZSzSEVxAE6oZ6H+U/cUqkVOIg3nxuFI6oQNi4N76vjcFYahePeIPS6Tc3JyqLIUBBzLtQDXB35unKv4sGl3PlldEuXJb7L3wKPfuXtePXhS7y8cxo4KVYhudjVpKhyFVz14luv1uEaKwSHh8awADUNsLPpDZZWb3c+7A+jWxDKmkwsdLDpzfAyW9wNRoRKGbeufADDJAszreBxtMBntQ1uw8tZzlV4OeNrrEgW6Usw7s6cOzC+KvhW5FRK1Zu9xm7i1EHBBZR5FC+D9EXmCkvCNN9IB1xQgyIVoJFhuyM9v5nKwpFcCHYDpUqPdaKKJCOuinOg/2ZFXEmBptRJExcpPMqzkSj0jPwrjpFvlrXFFJnlglU6Oq98e/AmcPiBLHhgDo6RVT9vdKtezpyStSODS/JIdn+n2BPBlQxE6UwwHQj83XjhGiH7i60dH6ZuybnALze6wI/ty8hy7e1dSfq4GfyOWimpnCycd8VKy2JlWiirRd+SuVS5IGjgmNJ77HDCdF/YvwxSOmFDIWJPTF8l2R9KxlRg5QW6V6enh+7asvaTqil7pCzKkmL0RbVFDfMGma5uJstslLPMRhsts1GUqoW48ToryD8zivgKuxEAO/8MfppzlSUFynwTTQ0eGznqmSzr2HjpZFiMqQsCeb1TzuMqLk4yGNmEH5iEJ6E1Z14H6fVJQq1RodZYG4MRt03JCCQefqvgSRs6/dUb92Ixz1trLxcxlGfPBqMn8Yyn9pKk7xcX0cnU02L4+5QqK60o052FXGCljdk9kBKdJI+aJWZwDa500jW30kV9qDvvqGz403l0HQGqITnS4u7vT2cqEENZy6kCgdm5IxYioTTxArihWCOidWMc6aK0mKEvZsgZS20K8HtF0qwcAqRpYaeYyaAfV8fDQRRm+nRDzXppaoGIJDCXoARzb4lJgSXViVRkE1+JSv3RMJynEwOgOMP3iDHmAR2aZTnss6pMyWZdSrpyEQssm9SmGnOUP5zOOLf+T5J6G2BVNnBcLYSx2Uge6Db2+GhcD8l38iCbwUteNN3R5nBvlapScOGa5/OQJOGhRTtHxUzuTql/53HcnQ3DT91x1GtRH/CpeibXcQs4L4dgp/HsWaO2lmX3Z8uucF8F3XjkBv0UoIDnvHudoL4W+E7JICsOYrdGu8Qkds4eMZeKnk29hB+K6tlm2U82Z+UasY04KmeUV5yUK+JplUqi8vDz8dbc0lOcqqQWaDp7JR5JMjZ624ug3QM3qD9JzENIG5FCun4ycKqyla+YzzRJyztBihtvYgRzUFSY9dYGk6iZhzxB0dZhQ3NBVNAA2ZBYbJycZqdv/vzw7eXRXxxetO2wj45W4rdMyekJMpfsYlOgkquCPFScdjadjvjJjMpPYxoLTMnkHMSYUxcq3+CGvtu+45iXgzd6gQc5ZKB88ZoC7JCk40zVxy2RP8scqNSys8a7PfHc1qzsckiFVUjS+l+j9vj/rSgKceP8zFCK3K9/VjyFckr/xYIq/rkjK37x8AqZh8+KsRDTkWMFhIXz78hLolLm55Wrw7TozbxFJJU3PvXjeqMguqM6qze2DZ9Pww8UAwLupnO4hVBKKluTOetiiQ74R8eL0y8JqEjy/vRTXq+ZMRdU00v8OyZDyiIYDa6H6VIVZh0JZYjNRjbSMTYIZ5gUW9iYVFYzE+YnIdVu2SQGTtKPdc2BuCQgywUDVniX1TA46+b6BW5WpNAMqB+uq6JWlCoL6FvR7sw4mHSBwqIkUPix9t/tr/l4zfrgcE/+L5ElJxWlShYqWShVilDjZ2YT4cffeC++ftl0VCfVBZV16DXWKMeiV148hg2TdbCVXA6qrFs/HE+XV6PwethKHTDJGwoFv7urjiMMNp1eLaogNTb39nYdjiufW57SUXWHcUWBZxRhXepucmyXsruj7NhFGeykIppLNANM1MruDuLF5+/KNI35Z9kzVKbq/reR55QDM1sSscWFPsxp39jRuv+iFVzOdqP2tbFtt9Zub2NPmxKjZ4h29hYnUW8NYBTDVSk7XEilzSKV110KqcJ6siZYnDfr/OQ3cIp+Ce+XpMEuzr8IrynEZNGrqJOr3ay/xHI2zF1X2wXumdHkqoyJuK84Ga1mg5XKQBJTwJ8SSG5kWtMPjaZBkKu/AzkLvXK4D//s/PD89OPl0cl3FKtzhYB9eHD2EX0OEJk8ULR6l7QT8ARZ4B7mwhULrp9zRz8OkPveqDoAkhDkasTaXp1lz6+M8S1W8mCGTVn61Q8gKz4hCezk9PL84O0PBV6N7jBwRLUwmttYj2ZO6FSqi6KhvkONKvbT3mt2OkHwObIDb+6+znmtIz6Mwycoe6nHvK+DfzHZEVyHfXLQ91WJKKz5vGGmx37BR0Unwz9n6lOaX/R5lbNDJUXi08JOHMkRNs5FKtIg31mtZRDP+wHuFgobSr0Dnl/EMqVwUItrBZEWaEM+zFqheR8fcgYP1pzgTg9ymZBZHL5Usk885EF5FdmCoLNe9EMiV5QzpYrewofZKDdz/3SJRnZK1bVBTa6lTP0PonCU7t3ONsp909GcSjRa2CsrF34bRqRbuAHywyL9ZLYoiD14XhB58MTYgifEFfz8mAKHRxd++dxPogmeF8QSPNeRBJimNx1KkMSK8NfCIX0nM5NFSSFZrbrhROx2uc7z2M/63ucVFmGHQJdL22SKB0FlMa2g5wNit86rvsARfDMncGNMm6jGbCdv27GbQMWfRfY9I1wt2FrrtY39pBy31zht8xcOY/c6x6Uv57SkqJHyW/r5PkuF/koOOcAocpbfLiw7qhAZ7Z/kA5XyTBHPhVSdMnU8ZeWsp6c3avuqqnxud1hri3JAq1Jb7Em89YvZS/NspU+yk2aHt6F+/+cZV7N7UhlJs2bTraxNJGNizVpUN7Cm5llSv4QV9XmWsMHWn8ao+sUNql/amFrU12Z2Vs4snCW5k2nw9sSsiiqMhqK2kFNwCfKc0nzhJGsekYUxmtJUwQgn6NRjCCtsyORWfxMt8GKHAV9WE00mRGErxx6cwrq5zkqPDU20Wug1PW/bqHbsvtdufQSqR6EgJsNKgXOb79bZwX95u/OXMP86gZZSB8ufJQcL3pFypjIoNCUbS8Aatmrc/EzTccmdKNMRBMGVAnaYBCxECh3KCGgcxag3V2UIP74787h4vZkNPavb3NQYvqEhXGERL/vAZuKr5Ujjz4cnndWDRAvrb/3pjONf0DCeNYrjBJBqqh/SOK3cjrzQLt/aTbaeZiAvMoevJUAiq7fyrvAOndATi/w1t4qWD/rqrisa16Bb4BaHTE8wdWbTKeKLENbMVNjzNhPxXMXxSu6RcUazrfzbtQhBA1UZMCjGyqxTbFcofjIuBNpV/zhbSTlbuPGJox0MR93+mCqRpjSxayYhUfUKiFxtbyZjRR4u0ZWifTYF8sbYpPPtAnZJvl3uofM5qNoX7q2ti7fnR2eX3e8+Hr07xPBSasQGuqb8oifxDRoImp7/3enFpXe7azgviEzejfvzaJa0Ec+bJqWhbVXeY1JQzjLbqhwH5veyRDMAzvm5gnDs/aYXkbvwcuh9U9HA3nvzRR9zPllAqST9iKYUIapkSNdwTV720Fa5cz2t4Dh3uAo7fbnif7RPgpsE5/wWF2m8CAopoZqKFxJlR22xxtGgB6sA19BEgRKqCCz+1CAHA38iKWS8len8Wv2doggy3ptwOcohyRt57ZU+LOPoPhwVk0U3/wJ00bB+CcLIaHZUJw6qzNCql0+VM/ift+OlAOSThdrbeyePLjlg3SRiuPaWyqNRDuAUuXphfON9U+ov5yOvchVfHHuKgPPwrspEXEIXfU4tSPQ8AHHww3cfLncUSjvjMJrsCORqfBOkKKy9L9wUVq8B4937yjIqJG+6cYrMwEh7FDuXEDqa0JNgQ/LCEfD+/Oy57mdDcn8WjVUnqEsz6YfpwAEPHiDPI+KWIuv9PHzIIan68nfQhI0IRTQ1W38pelow7V39hr2jEhKeAdbAbXDIqaGuJedxvMGCHd/E4SQcRjuEFKzWGI7ygvX6CZVrOZT9Ad95ZyHW0yqiKbfTxDwk8xgQ8fA+WqwhnXyq1x1/C+TKfPsFNvMhyDSTyu/Ow4cd6pf3MiMT7xAlHBSahZPraQ6FzvAdzDz9C6JPIZlUI+3je8l+AcUUSr5SK4s/g15PhncL7+3P2JNqWcykj6rYR9WmHEzh9jLHKCAQF+P5aGdmj1ORSCo8u2l0HE2W994JNfF+GM7XraZopjyJw8HAq1arlIDSw6rBMObrOWwthiIw19DvZ4FLUTKcLSpYllUee5UHgDNHT4eGlzhM2OcBV7FzUoaL18l0GjXsCsmjDaYirXuVinLW0oXdOKk9h0kkqe2lTM4aesnaRMvZE+CsJ1Sq4t1+ku5f8F4MTbGWqZeyDrvJCAQUGr5dx/3tpgb/l4DyQsqkP9ZM6+BN5duj8yJ6vFlGo0UFNnFqQHq4K7jaYE4cfimdar+3bjRQfh/sA8vXMkmxxS+Smxr/xkoRmNmnZDoz4qVvhje9s/PT90fHhxfi7RgNWCGX9Ie2eS0tBluJVVXes3FdrHjEOiumo49c20jxYl7Z2nLgdNaBJE6zIUjm0B0pdJ0Pk9nUhkCFp2monM0u05CU4kzfsmdD0ORTTlIWZmRa9XuzCtwFx8v7CnpKIc1nlbs4/Rsf4I9P/VklHFoeVZz/jvcCac5cMjxrn0aO/hfLqF/hWl/+zQPKClHYUA/+Fl+mPLgy/RlC6vcKgG9e3fELWd2DKJ6NwoeuqFZL8+mdgE4MXfBMootFxU6ykgQXow7XbGOY5qiZ5N8QLa/ZMGPKM9vHIWqLY3KBpi8xLy10xcNYJHbIBwsavOnOXr/Q0Kw26ZclMVcA9UvSX9mrvn5BUXgKgZRlCJPJolub/wjQmtX61YoUoYiRaXphfWiFqR6L7xUM3bAidGMuAUN1RNNPSe02vWM4qZc0R+Z0Ik7oBkiYcGeS44q/B2Tp6WqnXvNl3l0wZd45+ZI57eI2o3aMtKDVCkuXFJV+WavZs3u5lvoSyURfk5OHNjlkP8QxPGUx6lGVvf5teokk9htMDWK+WdyAxHB9M1suuv1bGSfpiikvIyWNcixvDAam0oZ2g8yy5nYGCRgLPUek9Vt4Y6z7EMVX0SRiNxhuRsODwRS27t+qZt94NdVERpAzG7/yLpBjVFCSFNMMVsb4P//Ilhixd+DvhDroKsaV4vpAYexjOSPnoYRiKimTIt/zLGfQxi5JSJUmnfXe0jhS0qJ6zXtGqZowHTiGPpQTmsJ0PBMXvimy2wQlVEiU6tAbkCpQJ/t0hkZ38vYdhMqPgVJDMNEAM0qYN4cDjbm0j2naTPszthbuQvpQmW5ejqOwN6Rc24/K6QAEj48qqvDo3JBytHRDAp+Koy2dH/6FIcwAn3gYM6cmYVX9AKnw7Ogs8FcmtdqlGcoojAOhiMOhP+jF40oShXLBrHnizUFbqtjekgOKvG+60znef9gEhELLCRk8gc0Mhq5UC8C/BhlihpNPaN4kYrabe52O4lswOMz6BLt3MlDThR6ss9aezNr29vYpbJS/Tovlf+0Bv8eWFYQOR4oOGylT0bAHipi8AaZ5H4K4jcIvnjva6kp2vLgK4KkbeEG+AQnSuqnkh+mFo3DSH7JPEh8FYTdCj4KS+VmoWJiaj5tpPEQtvn4SKYfWnuPz3uafo29vCueYC3fHZntsJkPY29vFepu+KdyWaBCUlRb+yDJtOcH15mGgagMFT9lAcI9LUnhttlRgfg0nhjmfGHqtmocFuZyMBxT2U3SHe4TvVvAbSyxUYOSPOH58wHk66FGPHmXCra/8SoWI/oj/xW+gE4AIKwV/oO0VCJQMZltNx3YyHdvYCn7vvQpWhuX7LqTTsGgLq7eOXWn6KiEkOo2FRxm8KDDdTOTKQnkrtX7BDukEaj5H4QjGplHxHqGDVUIamFPtvEfcg77y4JsHxRxkIaGLMO96JhHnDTFFlXXygAAqSUEh4ByS0CY5r2XQ9h6iVkHKb0WAYBh3FkxCMQccdeAk+XaRKePHZe8K7qR4LUkukBomHPddoJ1QfGnWbJSBqY+3dPIg/XEmuYGWQKCdSoGahufDoXT49hJOHJ6vWzSLU2pqczwmaUG2pEbNauNqhd9RPkP6jGXg9wdwqX1HEJkIlK2wK5s9dd7ywxSLsvgCt+Mtn25nMgLFoqWMWgGbXscNN+Dq2I/EuySOHfS1YGCAw3Z+WaHGeIrLvP8cgztQjn/m1fd28e/n3AFneMQS2ihuRvoyQo+v/J+8x+3Ljyfw/yeHx96bw5O33384OP/Bu/j4Af79/Xbzm1e1lXeqBtIkBkQYN7/ZfbnyfpI5xWxYXUFGRYBSvZjUeVV2nzZlzz6XcpplcNfdtpv1vXqn+Q3810CKGiaDvqF0XzzoX203v21gjfnHbVGfwFgb8uTD6Tv8+Yp/XVweXH68SH5/PDs+PXhHYlgAUOov+PG709+e8AsQvejFS35xfnnpweURnrzWAN8cHR9d/j559O7wElb7BYia54cHF6cniAzCNScR0HePC5dvNxpgZmg8cZpeBHNdp1MvKquDbzhZjodzcuzk1a4OSpCtxK2U04zKpuGAdUmLOm96pRpn2LWPZHGN5u5p29afmDxPfc1yZgp82Xv9+nUg8y7jmdujEfzLXt2QJ3DMrTSydNGFc77RMHxy+3OSij7zMKRtDUCrSziW5iUA/sqAvTBAq5swfaGuu+ozy/93Qc50H08uPp6dnZ5fHr7z04k6cMOf7BwkB2OcDNZ1lhGLp4MH99kt/aU5mzoajVAcrK/Emgr+ijn0B+TgVNQhJoUocLKSglqKMIiJ8qYHfPLzG8oKZ2k0aMqlg/ShRtWiFYL5naoWrm718MyOjfgN0nfEOqItpcEynNgWi4QK+NXKGzMipMbBU7XiZ0dG+UCM2ejrxObMwFITjWBOf0jNLwjKQ2PhiJsY66QWuHxfZLNv8ZrBNUFUIHc6kBsR15jLF9NGtSDCdnBFc0r3BAK/3Icn6ELp23WilVxkut/6BUFRAvYKfXNbj3F72/pyu0MKsXHsoTMwvGf5Ne0xvI33emr5lRsd0tO9qG2KCzQlXJLPEkTmi3uNh5G8mFBY+QVupAI9l2lgKmXx/bQii/ShFqmTCXm5OpOAUakDKF6ov2in6hNoLr/42JEVrE4YWvPqB6JIC0mdMu5zBegaTh7UQsyKhelIAzMmRuSOgzdACtzEib+rqvsdLujKrOxQGBO3z5qhGFoRaD6oqokAKk+Sbu4oulibR+YZlJyHFmwWgYSBt+lURXixIbD2vNKdlF8Us1pqPEg1ti8Ldtt5qm3qRmA3Rtk1ZVjibw1NU9kCp25f6QBCteDeHF5cepfnBycXeN54JS3ireDG/SjAtwX4dmfltR8N8NsMHvbFdmU7WHW8ime97s8fZoupep0t8nKXumEFrrwbClXPEx1YUuqbXTECD1FVbINBCbdQxwjc1UdTJOjdgJvRT9VSfWs9rAXG92VkCcnXNk+4y+EUwSpwDNmYnOSm1krf1FzDT/R7YtpVlc5h+Knj9E6S4RDdvRKRIFyk9htRkbTCsj2DTAoQY46SC2ywKZo8PThR2JU1TRpa7kTNf9ZEzXOYd+Dn7QTPO2ZNs/dr70Jr2+n/mh4dFnqekxMjQR5OjZ9Q0k81I7tRuplWPCeN9SNqi3X8mtUaHHXQ+vzggwHUCMxKTkTvQ/SmYHdtek6nCfJdEkPxgcUkTxGE4SFejtNcD5QP9LviE72BJ3r+rFguNt4FsT1B4vHuur1tuQYAhyoAlfK7SWAJKNtTYB0ssQDAeXXEPgJwFiWwDL+BPEAA5/L0LOG+F97//p+eXEM8tNBEabWbcRNiJRhwj8C+EhVYJ+xrkmNQj9GqKnrLP/79H0QD58I8ERMMHV5M13+Hnj2zMLFxHiKAx+nJYeXt6YcPByfvvIvDy49nIA8vJyCQMsdiZ8Z9FCDooTC1puGHgr7rFFLy4H1DYFH0gGffuioNWAQF1FIERWTdlMulXk4eCXP5QHMA7GqZprAtZGoi2Qd3k618JRDXWfbBSBAMHdRKrz4mzJtHYeB9of/7KSPAMs6srsO0HKic+RR3+cJbSq5DlsWYjPWPyUsuOxNhOENiH1L3Z8rEEUk0u0vxbOlv1VVbQtm5M4rNUz++QRubzvmNmZIqEojUA1FKufJgIaYQOEx4O8Qix/DK1j9ub2+f028iuM6Bpu1EMebB6Y+WWHdcVROk4g0TLReTscEwEf2L0D9+vlVKVCc/0zhlQhlQERATBjwh9qcDgLVdmOwn6+1Z2MwnAwp9RQpmznmxmF/hHyX/q99XvhpXvhp4X33f/OpD86sL7+PlW18KAV2PqVEgfkd4GIhxq1hNjREzpJMzDFh0q1EQmk/S/YBEdFuo8CFvBVOv41TpoFLFUOKkP5rfOjUyt9ZnPDJtxgH5lHJLEAraYYbwxYtb6mmsCOnQeOZqO/P0/MIoBCFUfpYMjed904hHJdXnPdwV12o/S3WKCr5v1zli9x6LbvOrhmEUspSeDsCs90zaV9BrgYDCKGtlAkt/ShtFl/6UnAbaJf9XMMhd4GffUt41X58S8LixB8+/4eeHJ98dnRzCw7p6aB1GJd9UdmOzFwlMW+FtvkzBODs6+Q7FZ2jyOvmcn75+YT/VunH7MQjA8OCV1e7y44U8+yuVcaQXIguQKcTg1DKqrtEfd1z9m2k0Kfl//MPfo5GkdId1NHSZrbuy16WYOaAfOZYoO7SyaQjI23AUNz0A8g9kb8F/Ge6V7z3eNh/D0erxbrXyfAKM+4GBoxcJgP+7aFZCEGXuKFAwtnQK1u6d5Hcg/PLQQ7ch/rvi1bdMe3cSEQiA/9PjNgx3G4YrsFd//MN/Nhxbsc0/eI9XTgvQ+eHFx+NLFEcfF/Fqu/nNo0Kw4jVgiIi3A9QZL2HDULQSjQJsrlUAF4KzcHHTVKbwb+BiKCbwn9Ct6A5kuEcujIfbMljt0C/F9gJWey3ndOXB6wUWgoNPkFGvtttNA8fOGpRhreBy+Cc89f/4h//O//w3c/Wq+S+1F5wMpoyToWeiE+QB+18pYB3TCYJH1nRZtYWK2yfTRHLwFlOlqK66Z8ElIyqBFvkrclPknTZfZDSyUi3sU1yCWX2q3WpTRTpzu7EB0ri9poAmEuAGGnROGoYqQRgMmY0DZxIvtiivT9aVNkrXlfUhrz6weE0aSLM54I//9I/+Vraoise6fkMfqUValTOCvz87OL88OjjO5FwYaEc+OVYzpvhMhyX/5NS7ODs8fOcrZW4/p2/KsskrW4vhRAmqNIiYFZj1HhNnTuCO74+OLw/PD98Zjp1NZc33V6adT2FRZttFSkOJnNLiaWblpMiRGiRjPlTmuXazsdfJb6/dU3Tzuqs5rbSBo9+sHYslj9vA0RjtSS9qvL7GGdsWvHIJUbgpE4sWrjA34HWGKkfFH8ry5wIGu1Z2QcYAF46dkh5sc9PslldeyH5uG7MMZqi5L64DWRrGa+G4f2BW+z/4n//iB081XeijxcmRv6gBw4D7C/pIiCj4pXRE1vFUoB1ar/3JaH1MOhtHgfn4y+qBWP/T9IOtn6X4sUhSoPRJtXMofES+k+QRBR6qXH6YLw1B0CYBcIxJ6DqFqF2SJ2rT6lcdXz9ORHaFb0gShQfKVTa8HXax3HaXcSjh3ypf+HT+0OLrGDJZyqnBPz8Nh7PWbqIQuQAodA2GbT/GdNVUKQJuqJ88hCfLGQf+H3aS+SrtzKfTRfIgYMDKw3bXmwzvAKLWlMwBK8x/CPsIk9+idFnSiFIe2Lg6nNxGc9Er+ZeX3fNDvAp14U6jwjmMr6s3U7yyeztGxBqwlerwfgbTgmGo4rCBPVfHn+C/8D3WKI4l2x5wgngBV1fOt2fKfopihqAmTyjhsSZQ5TGjZfhq/NWg8tX3X3346iKjXVhVF/cLJgenYyei7Gjg9AaFKs48xUlToWWVMIUTvmlmv0RhTX3Zblb2KM5EPTDSPWKnql6g1VMWD/8R4a4qjxNCNZFtJuj1yVhh0kAS/GDcy15p7v94X+/92G7XKq/3O88o1zYOHFYOk5QKRAPUGfZdxaokg0v4NZ2H84f3GJgDfbcQgbLHWYsx4zUlPsZUiP5ycVXB+iuDIaaWksy5mKrnKiHGYjxLL62rqp2YZpFO1XcldUloOCm1vSqTbedhGc905h/M5mssjVSWH9V6OUFGVpIEU/ZCQ2LEhjMXrtHr0bQHJ4ZeXM945iwPr1kTdgHVQi8F8E+XllZ3ggmfeMRllczH7Ay314h4F/Xbxp1qsiR4WYititiLFybnEabDFTYtNeuvPJxiVUlghxIlxShWPCD3h1Nwwdpd2I4U2HqLbvgT7/D0/b5iNxhDHoIog24t8bA/x4ra2oUxPdv4w975VcycNLpVk4gNqrz7N2UFC7VIpbMqLuRuvLy6iu6pwyr/jSy5CtPtG8sdqwuVgKHRvxpQGXncafe356cnx7+HOzH9ent+eHCpflyefzx5W/Zq05e1Gkrbd356qesa4PrYucLdghJPN4z7UcQ7BNXYA8zd10gNRi9hIpkVYwYPlEVALcFuL1z0b+BusQjjT7DG4ujvMNV0CDRuvTJOEMobSm2wnMhUarNXsDkcJwyDv6NMa1M6IujER20u7oTecHE3BOEAXoz1mUE2BEo3rDO7gtiNhyr1FTBCZqDklbQnYRzRbOblQaa3ySZ+iIawQQhsm0A0GdBz6kLFpmDuAsWFYQHF5NISzq/p7+rB/HqJZQXO6E1pMGTjJBbu6IJM2++CCMEGCrS/9kdws2/pj8/Du3fJB98PR7P3qmlg9FcNB4NuKB2V/EplTml4PBAto/4wbpV8DGJAJiw1RoFINwCs5X8Pu87D1vseVbomkQpzToUc/MIQ/MLOKEDihlIhCVQS72ZhNMeJPTrbeXdy4ZW4a+qMfNOCDaDG8Y0G+jHGyzMl0MfgzT7mx/IuLr6HS0AUxju4w/8dYkGh7kPoCSP6jy80Hk9FAL+r3EYo0i8eZsMW/u6qXOplL5TiKyyw0Vl0FS5Hi1a7IOUtj+S9uO8btuLrOUbdcagLyCwDxLyJNpUQfQp+wgGNFjc/LQezn6g630/4n6D1/enFZRPFIeKQw5CMWxsMiyuZMTank2EFiKfphJarq/l0bArpHsa/j2eSSxpXyiLxNinqCNNuGbTxa1TiumavFJU538PWmBwCibEBcClCQrNDc6K62ft6t1FXXUxT48Ov9vHmOL3z0E+Sxiprg1bx+o5VnnNX36hH547PpEPopEwrkQ63ZPmi1kkg8QWCS0SX0PTKx+EaCocVyvTGvR3eo90TtrC2X3KSQNh/6sZVDK33BGhCLimhUbyPJ7fwF4jzfrJnYvgNdxQ4VXWHx7AGVFGIOPFdXcxDOE77O7D8MC51uGZZ4EraoB84ydCxzbTxPmdXt+eYEgOjbOfRfXFXMFn95XwuCeSz66CWLIM5+paMDHsyRSTSCeiVpH3Ta7zAKhz30Xg5bnov9/a9V8kBKKfluh3HqrNYD/Yt3kYr8RBDGHG0R+/ifYUg2bqVYOdRJhAdrenFnyIsX7KmP6ukl97i2bJeCh3YA/XqLi3tJolzyO8ubsLB9A5e7YDMg7YjryR1OPHt9fnZ253f4YM1uCTm8uTYS4ziyRkCyKrUC/vWSccLHboMr7AInixFeZx48eR0n9iok5Ug7BV2yBxdHvROWppIeMrM7a850JefB55z4FMVgzUj4Iyzn9HFTC1wBaJ4kbJV3sG0X6kOdeKMRJ3dpc8KAVP4qrEOVQyr3oe44igqc0YMd8ECp3IvwmNCtDesywFOzHllub5NuVqtrluD4yjnTFA4UM5S7y6cj5czxfDXTQsInMUHTqMQAGcQKeCIH1g16kmiX4DzwN6f7Fk6H44e6J0IK8E+nZrKLSmCG5zwF38dHhVqZUxRo/bBt0izC0LbFUU0YY/Y3Ds7PPcuLoE3fCiG/0B8r2Ccb/HeOR97wxncJmDbj5IbDUpPf7uM5pj3Qx18R2drZgbmY0ZToodj1lStiF9I9W9ivbdt76eQksqYzrhkpsTzhxPSqKQ1ZiXJsiTgS9v9HChiEPIjdofF4NDCqihxBac7nII4e/wCBj3sL0l25Is0Ru/ilyrESWkfMe8zXXypN/oH+4tLWk9GmaHxFLZHZWU6SkVE9bM+8bqmiJExye3J+Thrb0eD7U6zUVt5+EM81jurHycePRAP986qST+X85G8FL/UJoZXZL1QsYVOK0UtMs6l2EQ8R6VJrs9oOiEKbq34AdN8D6JJNYrhRvdQYkNMRuN52L34+AZo9/bw4kJiguuGo3lGh6XhAl1J1eDvDIa3O9ADedr5mYzJkiI5vaIk7a95RrZUzY2RTjWjRmQ0a2biYn6cPL7pHh+dHK4cQTMwTW+6l0eXx4erP/7jf/Te4x3gzTDWHsMfhoubKTqjLxfTyhuthT4A8eVSS1QBwDi/uMzC534Le23XO/I1Pjt4+/bw5HL1x7//r+rhj7Xd3XZ9//XXY7qtXJDQq16SYeBN9+jk/emq9B3eYpBpmXepXwO/l5u18vfPQ9ZGq7EpWsqIlcJMo/WWj1F0RqAR/NpQ5qMUiFbEuAAp2kpvuofn56t2bQOkdl/tv9hvvGiM8SDfdGJYr42atmym66w1d0rZp6IJcGCbahcko6CiYEo6E69d32ns1DpNhaGPGlLYwaWgCjdAK4DTTIB9+t6xKTJb2ayqQJsCGXeNGbukbcN/0bpIabwkl9fCFYKxHjCVBidNjuPzZGe2pNG+o+aXBa9haITQ3M/LaC1w+cIF3lrGuF6OJrfhKBqwI0cTJfMphhlzBFBQ9hoqyCSg4g81r4RrJqjaqyaPv2TWhjqBGNUE15wRIZm6cXyjlxLrI1xKpdIhIkC72FAqBU1jPeEANEu0KtEt7O5ysCEFkxSARjKq1W3oEUh54bUf7farThoN+31Q0J9SQLi7VG+VbsLsWd4VdS5NApdrz4bzpPT0cTJHp7SxQX67SuvRlHYORHeSk/VNE332rKuwNXHOTpNR3EYherJY+j/R9fP37JBAklPEKnM4gVH7XfLLfkAWOB4CWdvana2NmE2GH0jrpGaFUwYccqm+M0PbRXKFmsrxElZzb0gb6hqLk2TkgYzq+hJoSR1SMYz7fkG/VAzjvh9YhtM6+umnljg8efnixe4LQ1iw8DdUfBplpQ2p04Doc7+oIzVkeLhbq63pKU0fuzP43reFXL10idda1gZ6T871ajf0zB9wU9F/a+1Y8kTxJGsnwRosmm1iW1qxzeaOmK63pvYTwxauobt9xYcNfZtTpWcmYVvCHRwx4QalBDVU2pZT01vOYwKKOllWaL0hlmsRACWpNEWyNMP5IA8fv4haiXEhufeFkkuXmD/f+Gni++EEVxYsCOAgMFSgIRnzDLNH2Uu06oiSYTow4pL1sFo2zg7/T3dbRROH0GNq6pW5pYbi3vXU4yRDWenHJLyGr0QipyATrOFPsgktZNlrMYrjGZoXg8RTUbcKimaKhQeD1njtkDmzAvDVEml5pcyacRBM2TxsW0cuzZxEU118Ns2QFqg9LbN0VPZGmBjqJrqmY6RtqxXt2k71ssfGYEs3aJV6giaNWrBRPhdb/WfVn0Iw9cYr6Ul0d0YBKezlxcvNuxEVGRe/gr/LGBCxq0aSVnZlawcLQk8YmK2nJ4jGI+r/w8Hvur89Pf/h8Pwi6FgcKeN/rCu5ofUIzhVuAH/gtBWs5Cv/Ead6pY+XRwCwqlYf8btVGRbdwmPn5VXqnHmQmLeSFiPVyaIfpPLxpZkdQtB8jq1GBJFNPvtwCiDfCPF6HcvtSZ0MObjonpMsidZjfaptjJQG5EbHUjgrpMYkHMyHpgQwH1avlqPRGO0lpbnfrlded9AJqfOs9Jvmj1X683nwm/YPH77r/MZPirpSXFUuDaOJYkRaixkU9Prj4LFefrEqteSP4DelcvZZ8Ez1j0rpDfom3XUJ2ZallzZ/KAW11tSTT6ewRLEOGaJpoGdWvWQRVRXZyuruOOxqOfk0md5NjHRhmDhizUfQlXyXN1QFViEDMjr60QAvZV9HcYuSZiqzFFbBipNoO+tOOBXTBcWoLpoekChcLFh6wbtvFztYaPcX9Hv2/K4vEv1iE0VsEqmHt4TSCWBT0odbOcEgyMg+Dsd8OlPE6mFBSUlX6uwx4DtErrItLhke+kQz5WsaJs97MAQagUhRZRfVel+Cajm49IIt5805y1CMJn3W7HeBB3WVChbTuHZJsVWCk9TWkHmlYxwdRr318OS58g3Fnld61IRfYZMwwOKMss5b6o8ycagusLGWYo2b6HTCiOqP6/EYIkUPX/Wcr/TKcZMhvpnedZUsz5cBxDsKilodKL1PLwqK5bp1JchBKmaHOKpHBzi2fTIn+x0V6ouWnWx6C5Kr+VuK3aj0okE091WacErHNeR64WWvzS0xDVwFrRi+VcPOQfls+Xo4gwlDZpWrpicmJ5Hnqfcc+TKcd1FRCkzGSFIkjiqwwsKo7etfWGgbeV3MgeZGOfVeMZTeZlCsCyZZDJQM8EuuihC5G18bS0wNmAqBqdGxP+n1kk966hPdQSK5FKTjQuzomMnFEnM4TwYR1iiOu3j5NZw1XYgQxDV48HjL/B0d6l1iCYIA7YFeWRZFYOeP45gQbFEWGGnFt//j5EKdmti46ZdTWTflOyOoIlVgPv0AL1U0vK5+ZnCPxXLCWVPzq8/ae11qUGJUvbp++PqS4Wsrf4YX2+cEOR4XxLllGpcF0zaVqMyaIZLoVGm3jQ1tQ5t5aGSkVUPuTwVepN7q5dJln9W4lMUGWEuMgbLJnWuFWfMfzYsaBbleML1UWyHfioJp2XECM85QP13y0yhlLyno3aqkqSDIGlP8Qzi5Hoy4U5gK1GkY8Y20OtHQHfZvyNILsxKTrzVllKhI3nMkmPBFxRIldiqmnCCexJRjOxVDXs3iczIlfUTUp0iT+fAOGR+avx/i/mIEyKDfblxdM3Oi8L0gp1tts/qN137YOek4LDlJhQmydT4M47VKC3Esl3oyMVBpHLYaZV2Adbnot3KSRlyqpBF/mYnpyLud6h3XsjdgXvuwRWihLCK+kiVTkRews1M8nLSQZ2jxoBVGuSj0TJCS4Ks0UvKQQEP2lkDr5UNTeTdaj5/ScuInFgc/kTLDN/2zivkKVgZhPYMv2gLfvsP7UhRHXdsoKSM6/3RWeWiKMwb65irPFfobcynC0wJdgqrCpTcBzcJiKqnr9nVOKt1AaCrGVtxx/WGEsQxGiWy4708H5D1S1LWxe0HWR8HkiioZoK20zy6iKs3UkLW9YgjZ97AwhEcpcvAxTCnlrrlJ6tXmdIncweQRSepL5OQ6ihLjCFBeh5foqKk9wPQ1Mr5BztKDTXwXDRY3xZ3OF4sWGrdkvN5stIw9oGp0FWFqHQAyHUuheNTViaJWVQinTX/09sMZBc0W95RUYeGUml69RqVOVGn3goooUkfEqIry9i+CfW8C937Fu5iFFmPwhtP4eBfIdGktxt4VloakuVwM56zmTNLoA/fEGyAFSSKbg5ez1y+888vLfR29ynXh0MqMszS8x1xFQ6scOKrv0S2HDFnFxcfIFZnFkUQuUPVdKJRRYBXEUfW6GAdI9xmpTw0//dyq00rUB64DnAIWVhyPOC0UWcwr9y9qr+mPyfCOXdf9eRw2G7W9V/wYr5AFdPdRNc8qRbgEMHKrHVqjA3xVnQ0pRK2S16Y/nC+4UUEfg/CBuBeZ6Svxsvc3+MfO25OW6RhWlZt1ASC4BAzvifEhEJiJg9ECQ+Ra704umg5YxlWonqIsHTNdHkUXR4E6Cj0pQ5KAKQrUT48ULsZF7RTVgoz5MKkd7nYoMnR3mq8vqlfLBXLPLSOdhCGNrRGPuNSPEQZJ9epVuqfxFDbndBL1DSlOXSwSQQAjeZYR5UCTkNgRntOS0Wh6F5v1/hLdxYT3HsFzXl0G8/CuS7PV7U3D+aAk/lnD+bzsyW1kFKn+uKtswsCi+7erHvwy6i5nAz4caUhJF62kn1a2M2MiS+btuazcxMoeLkX6M5Dq8BYNOb8aHAQU0sL9wEAncEDfTBcqEI1kTonbtEczGl4Bu5tH1ze0VtM5jNKJi7hoGzFTzuHkY/5/bHh8dPJDSulwAwt5aJcR2M2UEZAnnFwJHnDWZUQrSc+M2CU1AnSNgXotKRowjgH610nNAPiV1ARI2PIoXQGihCyWEcUMQY3AqAehaRRNWOWJ35dlWGWPfz1jiuOPbK5xmYbsAlJL3544WjZxOqlsPMz5/tb9vVQ3sYrqJeq/5bgHAhQlA+MTyEwIlkoHJicPRvUnelfO0p0UEXlcOVYkpokozSh3U53+2yirjBaeZL5piSazAkzNeWvgDN+CcFs8TztqDcnvdrOx29HLyHBAbTdfd2Q1+U7mD8cOYqfXFSKpfzCueokJyu1aRy0y9aTekYUW2FQwfOmZDyUzpeI4rT2aJgFnvmt3smW8KA5TZsaRFZSqOcjUZt5yOaMktFTLPXFpFsDoXJ5DjtSUlLm/DV11ctJ8YuBwNFkOHXrCuy6JRUQEUlgmWTe4ul4CnF7Di2xqS1g2//7j4cfDd466EMau/SR1CR5VRp2mJIRJ1YzglDrw9OKHo7Oz5Ikk4CGcy4J74MjUQjUADi8uj06+46RFMkrzMWd6EaxTjdRTYakq9VHSAJ8wAMr9k0EBg/ZlrD7waV8VnMJvVbJPAYCJHLJD0HVAi8mfrre45axYJ8YFixEoDMt6XpAhlDPpsOi2nHTTEsyCIJXwaM25p/5I7UrmXc4N+f/LBpxS1jyTh6d3YeYb6s5eG21o6UQW4LsxWs66mGBt0p1nsmuqQquOT2KuKoIf5xc5YdDZJEv4PJUKytkPIBU7SqxQ3TD/EVEuqOoycfdNA7X7dg9SStSYucdUBVvkdFSdWmfmJWDW61z2R8noacZSsKafcvw+c/mywW2L5knI6FervlFoJc0AfQem8bBZRBuzfE9Bv0hjL2fQFgHNKjSag0rC9parVjOeS2nGRL3kVKt9Al/EMdC2iJkfSq+bcTuS6tkAY7E54E4IO77DHmES4cPekM01LmHjSUyJVRe6sDobLjIGZ9oD6RPIwSw1kkolPCsnypiWrgRSpkiFDeTiBBoN1L4izvtlTJ9Sxr+60Yx+SDZlNB+JmSnkO44A4iPZbWDKjZf4lTebTh4WsOaa3jGw4XtWEIpzI2pcvMXdlE7CWHLzoNoQDUHT5cL0rK66eKxJ/1Zelcik6guAx+67x6dvf2jm6kFMx1NWK9ISyqEZG/KslZX8qSe1Jf8GW3+63ty368SrW9+0A6e7tZl5h9YnY9vSMXM8Ey1jTtRNp5WkSucyUq3EXdvarrObMB6WOCoQEZILAhvpWBcDCw+FlnTeFy2XsDqHb2PWBhNVNDsmpTKCTrkE4bLHCSZIP5PNGTpElUopcKfO5D6TCEK9dw3+E6D3vxJxSYJKdj2wD8n3orBodlY5PVVZxVLapDtTGr+qwjJDC2YpsKXwdT6N5DFKMQZCRZWZrIqkE/daezAlmYn2VaccrLLrnkVPdI2gbL9YiGYylMS9LIZi3CiPN9haz2kQA85sAJ3npgyytHecdMfNCIx1pJZjlWempNbhM4QJJMZ/2AEJ/4gkacLKHVFirULpJEcc0qvxOau/CWyQk4eWl6ab71GAm/RcxPbCARJFY5hVklYxoLAkLQzdb7FPLDON7t3NcNJywHx/dH5x2X17+uHs+BDuoMFW4SKkj7hSF6DbLOzYOlP1cqR/O4UfcvolU27gr6p8TygFhV8TN9EJ6jaeLmHPb4AD5miys0SQQTUVfn2UxEcld6kSpcoVIYQdnOKc9W/odR3Z53I177a23fKJsjm9k185lV/JtR0lWqm1Kc9AKsO4ZEtEUaJS0t8yAj6TZCs/Ozg/OD620pZTvnLU5a+MZCmGjA8Q/PpOw/PepvwazEa6jGOiT8RUp02x8MtJmCoVwqyzqCR24VoT7Ya4H+QIrqvsbX21lU2f3VUs2RxkCESZXucQCPUhhqrBdoCCa9d11CM1s6E7ICHMwQUub3BDY172Q2G3pXF4r9xgWgbfFumEG9krxpQ2SSwCJjqbkfOuaVGOxaopVmUv3/ZcTYG/vIliSiwai+xKVlGVIgjOtCWVdeo9iLASs5FYURGTt1VT15n4E9degG0g2SQzk9XJHaSavFu0LNOIta0cO77hfOuUb+SBcuuIVR6z3PHxV81qdQy2R46COUKZD7sBVzweFiS/+5vW8FXJI3VHzaJ7Gq2qcmadbtoZi4k1B5vjy56TEeUqftDbZN7+1Ek8TExNbFIj1bgI0yWKms5Xbrio0ieGwcokpV/ayklz79qnyghh7lNxCijaoxtq8qwU+ymUHXcEtZGsZd2x09638y/ZnayaJhPAaurZVH/ug0yxoerwfkEJwlXz4GnqQqvolIFhUQr8VX6S/ST3fY5iMyl6JcfacqKZmWiVzFpU5ltHQSqBIem1XNUJcOUiXvueLk5CiboxDbRW8Gxzu+2yqJa2GYntDgjr6iCTd+TOwXETBmWixXCMtQFc92DEvq3LGnWUkujJl01Xvvj1/5cg2Ur+1PdV/geNmxN25iIfMPnxxJ60L1CXfIFatWQ2WUOnV0ZitkzdgHSlJ7wX2PEvUmpELfvUzYtEIfrrjAuKgLBCf8DNq0gA0t82UApiHyJkMMxxEAvVYVAAwVa2Y67jtL52owNIdUVn0AdVFZkmp2waNlze+erqbE63zdAUCEMMaLlv11nobT81ucjC0hOeLnSi+Fi6HNf66iNt3brj7tmFUJYnmbPSLtYoENAvawjSvn0tEZdT+IjuvbNWUKYaWlbhAgvSykV0s4jtE+1Huog0VtlSMDTrt9JkoynI40z88JTtKbYfblB22DqmGMOUfTwL54soHPlPZqKqtq9skQdrietSvliIUcHjyGZzFIWD2MrgIaXTOuQzgiPR1aY5EGV6Z5wTGeyZiBRuZqURJ4mKcSCBIdNvpoQfrVuUzktpzyyvoty2yl7DDOymvN5mZnEeLCVf0wnG7Tvm+2gSxTewlH8CHgUCF/z1KChtp1GSmvEmi0yc0zBf/ShCX+hpEsSzvMJUJNPqxQITbBydGqxT3arkuyrMo6QVWwwA4xJ8mw53R3d5tTUy5VbZmR6+Qp5ESxpXNCyklllyQ+paYlWGVkGtyy3DCb0bj5bXZrr+9l8dVP4yrPxdrfK6W+k8ZzeYMhXrKahhyWnpk/h4dJ1JofXzyyNUHhXCRqUEurTdL7rm+jBrXiQ0MSpdJBjpehdb5qVyKI60lKMvHJFqi4dB9zUGvU/e1F604FQbkkWSM14Ph/NqvlNsmPjmoW5K6iG00tOboN4yR5Eg31IDr0rUjOj/dvNdMd2JWySS5e10ORqYgZQqKGIwRJeu+YPyZW+iEraP+mASAhNHxkz4xwUR7c8vTk8EFgY5JcnlMy2NkiLYUg0wm0CPbxpprsYlGrecdRc2VrkVq9ryKJpQEUtGLGeqPix2mwo3zCXe1haMqktz2+3S2dLtYlL5bldMaOS/xTrFZ92gKcGNPwwfSL46Qrfx+XK24NDv6BooUOV/SvLr4ui7y8PzD2WBEmQjpREfdCAvcTZ7KUvHg8501HSEtC2mKJlUPV3Gw1DIoO2V4wKosAZmkJ1Vi5aRxqa+W7NQ+RyrmQqRopRJFFKuzF4bYRBs/V867JQG'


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
