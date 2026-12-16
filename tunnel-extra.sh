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

VERSION = '3.5.1.0'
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


class MainMenu(Exception):
    pass


def menu_input(label):
    value = input(label)
    if value.strip() == '00':
        raise MainMenu()
    return value


def menu_width():
    return max(24, min(86, shutil.get_terminal_size().columns - 1))


def divider(title=''):
    width = menu_width()
    if len(title) + 6 > width:
        title = title.split(' (', 1)[0].split(' — ', 1)[0]
    label = f'  ◆ {title}  ' if title else ''
    print(f'{B_BRIGHT}{label}{B_MAIN}{"─" * (width - len(label))}{C_RST}')


class Back(Exception):
    pass

ROOT = Path('/etc/tunnel-extra')
BIN = Path('/opt/tunnel-extra/bin')
SELF = Path('/usr/local/lib/tunnel-extra/tunnel-extra.sh')
UNITS = Path('/etc/systemd/system')
BUNDLE_RUNNER_SOURCE = '"""Run one tunnel bundle; child failure stops the whole bundle for systemd restart."""\nimport json\nimport os\nfrom pathlib import Path\nimport signal\nimport subprocess\nimport sys\nimport time\n\n\ndef main(path):\n    manifest = Path(path)\n    commands = json.loads(manifest.read_text())\n    if not isinstance(commands, list) or not commands:\n        raise ValueError(\'Empty tunnel bundle\')\n    for argv in commands:\n        if not isinstance(argv, list) or not argv or not all(isinstance(a, str) and a for a in argv):\n            raise ValueError(\'Invalid bundle command\')\n    if len(commands) == 1:\n        os.chdir(manifest.parent)\n        os.execvp(commands[0][0], commands[0])\n    children = []\n    stopping = False\n\n    def stop(signum, frame):\n        nonlocal stopping\n        stopping = True\n\n    for signum in (signal.SIGTERM, signal.SIGINT):\n        signal.signal(signum, stop)\n    try:\n        for argv in commands:\n            if stopping:\n                return 0\n            children.append(subprocess.Popen(argv, cwd=manifest.parent, start_new_session=True))\n        while not stopping:\n            for child in children:\n                status = child.poll()\n                if status is not None:\n                    print(f\'Tunnel component exited: status={status}\', file=sys.stderr)\n                    return status if 0 < status < 126 else 1\n            time.sleep(.1)\n        return 0\n    finally:\n        for child in children:\n            if child.poll() is None:\n                try:\n                    os.killpg(child.pid, signal.SIGTERM)\n                except ProcessLookupError:\n                    pass\n        deadline = time.monotonic() + 5\n        for child in children:\n            try:\n                child.wait(timeout=max(.01, deadline - time.monotonic()))\n            except subprocess.TimeoutExpired:\n                try:\n                    os.killpg(child.pid, signal.SIGKILL)\n                except ProcessLookupError:\n                    pass\n                child.wait()\n\n\nif __name__ == \'__main__\':\n    sys.exit(main(sys.argv[1]))\n'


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
    d = dict(d)
    d.pop('local_bbr3', None)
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
    data.pop('local_bbr3', None)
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
    want_cc = d.get('local_bbr3') and bbr_eligible(d)
    cc = bbr3_name() if want_cc else None
    if want_cc and not cc:
        raise ValueError('BBRv3 not verified on this kernel. Restore engine default in Optimize.')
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
        if cc:
            stream['sockopt'] = dict(tcpCongestion=cc)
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
        extra_kw = {'congestion': cc} if cc else {}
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
    if d['carrier'] in PRIVATE_KINDS:
        return 'tn-' + hashlib.sha256(d['name'].encode()).hexdigest()[:12]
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


def core_binary(require_cdn=False, require_udp=False, require_pp=False, require_split_xhttp=False, require_extra=False, require_cc=False):
    """tuntunnel-core: local build first, else the checksummed asset of this tuntunnel release."""
    arch = {'x86_64': 'amd64', 'aarch64': 'arm64'}.get(platform.machine())
    if not arch:
        raise RuntimeError('Unsupported CPU architecture.')
    flags = [flag for required, flag in ((require_cdn, '-cdn-support'), (require_udp, '-udp-support'),
                                         (require_pp, '-proxy-protocol-support'),
                                         (require_split_xhttp, '-split-xhttp-support'),
                                         (require_extra, '-extra-transports-support'), (require_cc, '-socket-cc-support')) if required]
    def supported(path):
        return path.is_file() and os.access(path, os.X_OK) and all(
            run([str(path), flag], check=False, timeout=5).returncode == 0 for flag in flags)
    suffix = ('-cdn' if require_cdn else '') + ('-udp' if require_udp else '') + ('-pp' if require_pp else '') + ('-split' if require_split_xhttp else '') + ('-ext' if require_extra else '') + ('-cc' if require_cc else '')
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
            binary = core_binary(require_cdn=bool(d.get('cdn')), require_cc=bool(item['config'].get('congestion')),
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


def go_memory_policy(d, live_mib=0):
    # Soft GC target per process, not a hard cgroup cap. Leave room above the live heap.
    if PROFILES[d['profile']]['engine'] == 'native':
        return ''
    count = max(1, sum(PROFILES.get(t.get('profile'), {}).get('engine') != 'native' for t in all_tunnels()))
    total = os.sysconf('SC_PHYS_PAGES') * os.sysconf('SC_PAGE_SIZE') >> 20
    budget = min(384, max(128, total // (4 * count)))
    return f'Environment=GOMEMLIMIT={max(budget, (live_mib * 3 + 1) // 2)}MiB'


def live_heap_mib(folder, role):
    path = folder / f'{role}.metrics.json'
    try:
        if 0 <= time.time() - path.stat().st_mtime < 60:
            size = int(json.loads(path.read_text())['runtime']['heap_bytes'])
            if 0 < size <= os.sysconf('SC_PHYS_PAGES') * os.sysconf('SC_PAGE_SIZE'):
                return (size + (1 << 20) - 1) >> 20
    except (OSError, ValueError, TypeError, KeyError):
        pass
    return 0


def _install(d, role, staged, binary):
    root_required()
    install_manager()
    folder = ROOT / 'tunnels' / d['name']
    heap = live_heap_mib(folder, role)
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
{go_memory_policy(d, heap)}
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
{go_memory_policy(d)}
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
    if d.get('local_bbr3'):
        print('Local TCP policy: BBRv3 requested' + ('' if bbr3_name() else ' (kernel support not verified)'))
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
    try:
        answer = menu_input('Install and start systemd service now? [y/N]  [00] Main Menu: ').strip().lower()
    except EOFError:
        answer = 'n'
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
    width = menu_width()
    if width >= 59 and shutil.get_terminal_size().lines >= 23:
        print(BANNER.rstrip().replace('\n\n', '\n'))
    else:
        print(f'{B_BRIGHT}  TunTunnel  {B_SOFT}v{VERSION}{C_RST}')
    divider()
    def info(key, value, extra):
        pad = width - 13 - len(re.sub(r'\033\[[0-9;]*m', '', value + extra))
        print(f'  {B_SOFT}{key:<9}{C_RST}{value}', end='')
        print((' ' * (pad + 2) if pad >= 0 else '\n           ') + extra)
    info('Host', f'{C_WHITE}{host}{C_RST}', f'{C_DIM}{distro} • linux/{arch}{C_RST}')
    info('Network', f'{B_BRIGHT}IPv4{C_RST} {pub_v4}', f'{B_BRIGHT}Private{C_RST} {priv_str}')
    info('Cores', '  '.join(cores), f'Active tunnels  {C_GREEN if active_cnt else C_WHITE}{active_cnt}/{len(items)}{C_RST}')
    return len(items)


def prompt(label, default=None, validator=None, allow_back=True, *, zero_is_value=False):
    suffix = f' {B_SOFT}[{default}]{C_RST}' if default not in (None, '') else ''
    while True:
        try:
            raw = menu_input(f'  {B_BRIGHT}• {label}{C_RST}{suffix}{B_BRIGHT}:{C_RST} ').strip()
        except EOFError:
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
        footer = '[0] Back  [00] Main Menu' + (f' | Current: [{current}]' if current else '')
        print(f'{C_RED}{footer[:width-1]}{C_RST}')
        hint = 'Invalid. ' if invalid else preview
        hint += f'Enter number (1-{len(keys)}): '
        try:
            raw = menu_input(hint[:max(1, width-6)]).strip()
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
    width = menu_width()
    if title != 'Main Menu':
        print()
    divider(title)
    digits = len(str(len(options)))
    rows = []
    for idx, (key, text) in enumerate(options, 1):
        if width < 58 and title in ('Main Menu', 'Manage Tunnels') and key != 'update':
            if len(re.sub(r'\033\[[0-9;]*m', '', text)) + digits + 7 > width:
                text = text.split(' (', 1)[0].split(B_SOFT, 1)[0].rstrip()
        label = f'[{idx}]'.ljust(digits + 2)
        rows.append(f'  {B_BRIGHT}{label}{C_RST} {B_CYAN}•{C_RST} {C_WHITE}{text}{C_RST}')
    if title == 'Private Network Management' and width >= 76:
        for left, right in zip(rows[::2], rows[1::2]):
            size = len(re.sub(r'\033\[[0-9;]*m', '', left))
            print(left + ' ' * max(1, width // 2 - size) + right)
        if len(rows) % 2:
            print(rows[-1])
    else:
        print(*rows, sep='\n')
    divider()
    if allow_back:
        home = '' if title == 'Main Menu' else f'    {B_CYAN}[00]{C_RST} Main Menu'
        print(f'  {C_RED}[0]{C_RST} {B_CYAN}•{C_RST} \033[38;5;252m{exit_label}{C_RST}{home}')
    valid_keys = {str(i): k for i, (k, _) in enumerate(options, 1)}
    for k, _ in options:
        valid_keys.setdefault(str(k).lower(), k)
    suffix = f' {B_SOFT}[{default}]{C_RST}' if default not in (None, '') else ''
    while True:
        try:
            raw = menu_input(f'  {B_BRIGHT}Select an option{C_RST}{suffix}{B_BRIGHT}:{C_RST} ').strip()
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
    ns = {'__name__': '__bench__', '__file__': str(SELF), 'input': menu_input}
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
            menu_input('Press Enter to return to benchmark menu...')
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


# Private networks are standalone interfaces, not port-forwarding profiles.
PRIVATE_KINDS = {
    'sit': ('SIT / 6to4 (IPv6 over IPv4)', 0, 1480),
    'ip6gre': ('GRE6 (IPv6 endpoints)', 0, 1440),
    'ip6gretap': ('GRE6TAP Ethernet (IPv6)', 0, 1420),
    'ip6ip6': ('IP6IP6 (IPv6 over IPv6)', 0, 1440),
    'geneve': ('GENEVE Ethernet', 6081, 1450),
    'isatap': ('ISATAP (IPv6 over IPv4)', 0, 1480),
    'eoip': ('EoIP Ethernet', 0, 1458),
    'l2tp-ip': ('L2TPv3 Ethernet over IP', 0, 1440),
    'l2tp-udp': ('L2TPv3 Ethernet over UDP', 55555, 1440),
    'easytier': ('EasyTier private network', 2070, 1380),
    'wireguard': ('WireGuard', 51820, 1420),
    'ipip-fou': ('IPIP over UDP (FOU)', 5555, 1472),
    'erspan': ('ERSPAN (IPv4 endpoints)', 0, 1440),
    'ip6erspan': ('IP6ERSPAN (IPv6 endpoints)', 0, 1400),
}
V6_INSIDE = ('sit', 'isatap', 'ip6ip6')


def private_args(r):
    kind = r['carrier']
    if kind not in PRIVATE_KINDS or name_ok(r['name']) != r['name'] or r['side'] not in ('iran', 'abroad'):
        raise ValueError('Invalid private network.')
    outer = [ipaddress.ip_address(r[key]) for key in ('iran_ip', 'abroad_ip')]
    version = 6 if kind.startswith('ip6') else 4
    if outer[0] == outer[1] or any(ip.version != version or ip.is_unspecified or ip.is_multicast or ip.is_loopback or ip.is_link_local or '%' in str(ip) for ip in outer):
        raise ValueError(f'Two distinct unicast IPv{version} host addresses required.')
    net = ipaddress.ip_network(r['subnet'])
    v6 = kind in V6_INSIDE
    if v6:
        if net.version != 6 or net.prefixlen != 64 or not net.subnet_of(ipaddress.ip_network('fc00::/7')):
            raise ValueError('Use a private IPv6 ULA /64 prefix.')
    elif net.version != 4 or net.prefixlen != 30 or not any(net.subnet_of(ipaddress.ip_network(c)) for c in ('10.0.0.0/8','172.16.0.0/12','192.168.0.0/16')):
        raise ValueError('Use an RFC1918 IPv4 /30 subnet.')
    if any(ip in net for ip in outer):
        raise ValueError('Private subnet overlaps a public endpoint.')
    if not 1 <= r['link_id'] <= 1023 or not (1280 if v6 else 576) <= r['mtu'] <= PRIVATE_KINDS[kind][2]:
        raise ValueError('Invalid link ID or MTU.')
    if PRIVATE_KINDS[kind][1]:
        port(r['port'])
    inner = [net[1], net[2]]
    if kind == 'isatap':
        inner = [net[(0x5efe << 32) | int(ip)] for ip in outer]
    if r['side'] == 'abroad':
        outer.reverse()
        inner.reverse()
    return (device(r), *map(str, outer + inner))


def native_extra(r, dev, local, peer, addr, other, up):
    c = r['carrier']
    key, port = str(r['link_id']), str(r['port'])
    fou = ['port', port, 'local', local, 'peer', peer, 'peer_port', port]
    if not up:
        cmds = [['ip', 'link', 'del', 'dev', dev]]
        if c == 'ipip-fou':
            cmds.append(['ip', 'fou', 'del', *fou])
        return cmds

    cmds = []
    kind = {'isatap': 'sit', 'ipip-fou': 'ipip', 'ip6ip6': 'ip6tnl'}.get(c, c)
    link = ['ip', 'link', 'add', 'dev', dev, 'type', kind]
    if c == 'geneve':
        link += ['id', key, 'remote', peer, 'dstport', port]
    elif c == 'isatap':
        link += ['local', local, 'isatap', 'ttl', '64']
    else:
        link += ['local', local, 'remote', peer]
        if c == 'ipip-fou':
            cmds.append(['ip', 'fou', 'add', *fou, 'ipproto', '4'])
            link += ['encap', 'fou', 'encap-sport', port, 'encap-dport', port]
        elif c == 'ip6ip6':
            link += ['mode', 'ip6ip6']
        elif c in ('ip6gre', 'ip6gretap'):
            link += ['key', key]
        elif c in ('erspan', 'ip6erspan'):
            link += ['seq', 'key', key, 'erspan_ver', '1', 'erspan', key]
    prefix = '/64' if ':' in addr else '/30'
    cmds += [link, ['ip', 'addr', 'add', addr + prefix, 'dev', dev],
             ['ip', 'link', 'set', 'dev', dev, 'mtu', str(r['mtu']), 'up']]
    return cmds


def secure_extra(r, dev, local, peer, addr, other, up):
    """Build commands for matching link IDs on separate endpoints.

    >>> down = secure_extra({"carrier": "l2tp-ip", "link_id": 1}, "tt0", "", "", "", "", False)
    >>> [cmd[3] for cmd in down]
    ['session', 'tunnel']
    """
    carrier = r["carrier"]
    if carrier == "wireguard":
        if not up:
            return [["ip", "link", "del", "dev", dev]]
        port = str(r["port"])
        commands = [
            ["ip", "link", "add", "name", dev, "type", "wireguard"],
            ["wg", "set", dev, "private-key", r["private_file"], "listen-port", port,
             "peer", r["peer_key"], "allowed-ips", other + "/32",
             "endpoint", peer + ":" + port, "persistent-keepalive", "25"],
        ]
    elif carrier in ("l2tp-ip", "l2tp-udp"):
        encap = carrier[5:]
        # Reserve separate ID ranges per encapsulation, including namespace-wide session IDs.
        tid = str((0x54540000 if encap == "ip" else 0x54541000) + int(r["link_id"]))
        if not up:
            return [["ip", "l2tp", "del", "session", "tunnel_id", tid, "session_id", tid],
                    ["ip", "l2tp", "del", "tunnel", "tunnel_id", tid]]
        tunnel = ["ip", "l2tp", "add", "tunnel", "tunnel_id", tid, "peer_tunnel_id", tid,
                  "encap", encap, "local", local, "remote", peer]
        if encap == "udp":
            port = str(r["port"])
            tunnel.extend(["udp_sport", port, "udp_dport", port, "udp_csum", "on"])
        commands = [tunnel, ["ip", "l2tp", "add", "session", "name", dev,
                             "tunnel_id", tid, "session_id", tid, "peer_session_id", tid]]
    else:
        raise ValueError("Unsupported carrier: " + carrier)
    commands.extend([["ip", "addr", "add", addr + "/30", "dev", dev],
                     ["ip", "link", "set", "dev", dev, "mtu", str(r["mtu"]), "up"]])
    return commands



def prepare_daemon(r, dev, local, peer, addr, other):
    import json
    import os
    import tempfile

    link = r['link_id']
    if r['carrier'] == 'eoip':
        config = f'[{dev}]\nid={link}\nbind={local}\ndst={peer}\n'
    else:
        with open(r['secret_file'], encoding='utf-8') as f:
            secret = f.read().strip()
        if not secret:
            raise ValueError('empty EasyTier secret')
        port = r['port']
        if r['side'] == 'abroad':
            endpoint = f'listeners = ["udp://{local}:{port}"]'
        else:
            endpoint = f'listeners = []\n[[peer]]\nuri = "udp://{peer}:{port}"'
        config = f'''ipv4 = "{addr}/30"
stun_servers = []
stun_servers_v6 = []
{endpoint}
[network_identity]
network_name = "tt-{link}"
network_secret = {json.dumps(secret, ensure_ascii=False)}
[flags]
dev_name = {json.dumps(dev)}
# EasyTier 2.6.4 subtracts 20 bytes for encryption.
mtu = {r['mtu'] + 20}
private_mode = true
enable_ipv6 = false
disable_upnp = true
disable_tcp_hole_punching = true
disable_udp_hole_punching = true
'''
    path = r['config_file']
    with tempfile.NamedTemporaryFile('w', encoding='utf-8', dir=os.path.dirname(path), delete=False) as f:
        try:
            f.write(config)
            f.flush()
            os.replace(f.name, path)
        finally:
            if os.path.exists(f.name):
                os.unlink(f.name)


def daemon_extra(r, dev, local, peer, addr, other, up):
    # Nonpersistent TAP/TUN disappears when parent stops foreground process.
    if not up:
        return []
    if r['carrier'] == 'easytier':
        return [['@spawn', 'easytier-core', '--disable-env-parsing', '-c', r['config_file']]]
    return [['@spawn', 'meoip', '-F', '-f', r['config_file']],
            ['ip', 'addr', 'replace', f'{addr}/30', 'dev', dev],
            ['ip', 'link', 'set', 'dev', dev, 'mtu', str(r['mtu']), 'up']]


def private_plan(r):
    args = private_args(r)
    kind = r['carrier']
    if kind in ('wireguard','l2tp-ip','l2tp-udp'):
        adapter = secure_extra
    elif kind in ('eoip','easytier'):
        adapter = daemon_extra
    else:
        adapter = native_extra
    return adapter, args


def private_secret(path):
    f = Path(path)
    if not f.is_absolute() or f.is_symlink() or not f.is_file() or f.stat().st_mode & 0o077 or f.stat().st_uid != os.geteuid():
        raise ValueError('Use an absolute path to a private, owner-only key file (0600).')
    return f


def check_private_keys(r):
    if r['carrier'] == 'wireguard':
        private = private_secret(r['private_file']).read_text().strip()
        for key in (private, r['peer_key']):
            if len(key) != 44 or not re.fullmatch('[A-Za-z0-9+/]{43}=', key) or not any(base64.b64decode(key)):
                raise ValueError('Invalid WireGuard key.')
    if r['carrier'] == 'easytier':
        secret = private_secret(r['secret_file']).read_text().strip()
        if len(secret) < 16 or not secret.isprintable():
            raise ValueError('Use a single-line network secret of at least 16 characters.')


def private_link(r, up):
    import signal
    import fcntl
    adapter, args = private_plan(r)
    dev, local, peer, addr, other = args
    kind = r['carrier']
    runtime = ROOT / 'networks' / '.runtime'
    runtime.mkdir(mode=0o700, parents=True, exist_ok=True)
    r = dict(r, config_file=str(runtime / (dev + '.toml')))
    record = runtime / (dev + '.state')
    boot = Path('/proc/sys/kernel/random/boot_id').read_text().strip()

    def ifindex():
        info = run(['ip','-j','link','show','dev',dev],check=False)
        return None if info.returncode else json.loads(info.stdout)[0]['ifindex']

    def started(pid):
        try:
            fields = Path(f'/proc/{pid}/stat').read_text().rsplit(')',1)[1].split()
            return None if fields[0] == 'Z' else fields[19]
        except FileNotFoundError:
            return None

    def stop(state):
        pid = state.get('pid')
        if pid and state.get('started') and started(pid) == state['started']:
            os.kill(pid, signal.SIGTERM)
            for _ in range(60):
                if child is not None:
                    child.poll()
                if started(pid) != state['started']:
                    break
                time.sleep(.05)
            else:
                if started(pid) == state['started']:
                    os.kill(pid, signal.SIGKILL)
        failures = []
        for cmd in adapter(r, *args, False):
            if cmd[:3] == ['ip','link','del'] and not ifindex():
                continue
            res = run(cmd,check=False)
            if res.returncode and not any(msg in res.stderr.lower() for msg in ('not found','no such','cannot find','does not exist')):
                failures.append(res.stderr.strip()[:150])
        if failures:
            raise RuntimeError('Network cleanup: ' + '; '.join(failures))
        Path(r['config_file']).unlink(missing_ok=True)
        record.unlink(missing_ok=True)

    child = None
    with (runtime / '.lock').open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        state = json.loads(record.read_text()) if record.exists() else {}
        if state.get('boot') != boot:
            state = {}
        idx = ifindex()
        if idx and idx != state.get('index'):
            raise RuntimeError('Interface belongs to another network; refusing to modify it.')
        if not up:
            if state:
                stop(state)
            return
        if idx:
            return
        if state:
            stop(state)
        check_private_keys(r)
        commands = adapter(r, *args, True)
        if kind == 'ipip-fou' and run(['ip','fou','show'],check=False).returncode:
            run(['modprobe','fou'])
        for cmd in commands:
            exe = cmd[1] if cmd[0] == '@spawn' else cmd[0]
            if not shutil.which(exe):
                raise RuntimeError(f'Missing dependency: {exe}')
        state = {'boot':boot}
        owned = False
        try:
            if kind in ('eoip','easytier'):
                prepare_daemon(r,*args)
            for cmd in commands:
                if cmd[0] == '@spawn':
                    child = subprocess.Popen(cmd[1:], stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
                    state.update(pid=child.pid, started=started(child.pid))
                    owned = True
                    for _ in range(160):
                        if child.poll() is not None:
                            raise RuntimeError(f'{kind} stopped at startup (exit {child.returncode}).')
                        if ifindex():
                            break
                        time.sleep(.05)
                    else:
                        raise RuntimeError(f'{kind} interface timed out.')
                else:
                    result = run(cmd,check=False)
                    if result.returncode:
                        raise RuntimeError(f'{kind}: {result.stderr.strip()[:200] or "setup failed"}')
                    owned = True
            state['index'] = ifindex()
            if not state['index']:
                raise RuntimeError('Network device not created.')
            write(record,json.dumps(state))
        except BaseException:
            if owned:
                stop(state)
            else:
                Path(r['config_file']).unlink(missing_ok=True)
            raise


def create_private(kind):
    title, default_port, mtu = PRIVATE_KINDS[kind]
    divider(title)
    print('  Match subnet, ID and port on both hosts.')
    print(f'  {C_RED}[0]{C_RST} Back    {B_CYAN}[00]{C_RST} Main Menu')
    side = choose('Current Server Location', [('iran','Iran'),('abroad','Foreign')])
    version = 6 if kind.startswith('ip6') else 4
    r = dict(carrier=kind, side=side, name=prompt('Network name','net1',validator=name_ok),
             iran_ip=prompt(f'Iran IPv{version}'), abroad_ip=prompt(f'Foreign IPv{version}'),
             subnet=prompt('Private subnet','fd42:203:88::/64' if kind in V6_INSIDE else '10.203.88.0/30'),
             link_id=100, port=default_port)
    if kind not in ('sit','ip6ip6','isatap','wireguard','ipip-fou'):
        r['link_id'] = prompt('Network ID (1-1023)', '100', validator=int)
    if default_port:
        r['port'] = prompt('Port', str(default_port), validator=port)
    r['mtu'] = prompt('MTU', str(mtu), validator=int)
    dev, local, peer, addr, other = private_args(r)
    if kind == 'wireguard':
        r['private_file'] = prompt('Local WireGuard private key FILE (0600)')
        r['peer_key'] = prompt('Peer public key')
    if kind == 'easytier':
        r['secret_file'] = prompt('Shared network secret FILE (0600)')
    check_private_keys(r)
    print(f'{title} | {dev} | {local} <-> {peer} | Private: {addr} <-> {other} | MTU {r["mtu"]}')
    if prompt('Apply and enable at boot on this host? [y/N]','n').lower() not in ('y','yes'):
        return
    root_required()
    name = r['name']
    unit = network_unit(name)
    record = ROOT / 'networks' / (name + '.json')
    if unit.exists() or record.exists() or not run(['ip','link','show','dev',dev], check=False).returncode:
        raise ValueError('Network name, service or device already exists.')
    net = ipaddress.ip_network(r['subnet'])
    for other_net in saved_networks():
        if net.overlaps(ipaddress.ip_network(other_net['subnet'], strict=False)):
            raise ValueError('Subnet overlaps an existing private network.')
    install_manager()
    write(record,json.dumps(r,indent=2))
    try:
        write(unit,f'''[Unit]
Description=TunTunnel {kind} network {name}
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
RemainAfterExit=yes
UMask=0077
ExecStart={SELF} net-up {name}
ExecStop={SELF} net-down {name}

[Install]
WantedBy=multi-user.target
''',0o644)
        run(['systemctl','daemon-reload'])
        run(['systemctl','enable','--now',unit.name])
    except (OSError, RuntimeError, subprocess.TimeoutExpired):
        run(['systemctl','disable','--now',unit.name],check=False)
        private_link(r,False)
        unit.unlink(missing_ok=True)
        record.unlink(missing_ok=True)
        run(['systemctl','daemon-reload'],check=False)
        raise RuntimeError(f'Network setup failed; check journalctl -u {unit.name}')
    print(f'Network {dev} is up. Local {addr}, peer {other}.')


def saved_networks():
    records = []
    for path in sorted((ROOT / 'networks').glob('*.json')):
        data = json.loads(path.read_text())
        if name_ok(data['name']) != path.stem or (data['carrier'] not in CARRIERS and data['carrier'] not in PRIVATE_KINDS):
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
    if rec['carrier'] in PRIVATE_KINDS:
        return private_link(rec,up)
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
        run(['systemctl','disable','--now',unit.name],check=data['carrier'] in PRIVATE_KINDS)
    if data['carrier'] in PRIVATE_KINDS:
        private_link(data,False)
    elif run(['ip','link','show','dev',device(data)],check=False).returncode == 0:
        run(['ip','link','del','dev',device(data)])
    if unit.exists():
        unit.unlink()
        run(['systemctl','daemon-reload'],check=False)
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
                    *((k,v[0]) for k,v in PRIVATE_KINDS.items()),
                ], default='1')
                if state['carrier'] in PRIVATE_KINDS:
                    try:
                        create_private(state['carrier'])
                        return
                    except Back:
                        continue
                    except (ValueError,RuntimeError,OSError) as exc:
                        print(f'  {C_RED}Error: {exc}{C_RST}')
                        continue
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
    if args is not None and any(getattr(args, k, None) is not None for k in ('profile', 'direction', 'tunnel_port', 'maps', 'network', 'pool', 'tune', 'restart_hours', 'iran_ip', 'abroad_ip', 'target', 'entry_bind', 'proxy_protocol', 'local_bbr3')):
        if getattr(args, 'local_bbr3', None) is not None:
            if args.local_bbr3:
                d['local_bbr3'] = True
            else:
                d.pop('local_bbr3', None)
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
    if not bbr_eligible(d):
        d.pop('local_bbr3', None)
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
        if getattr(args, 'local_bbr3', None) is not None:
            show(d, role, include_link=False)
        else:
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


def bbr_eligible(d):
    p = PROFILES[d['profile']]
    return not d.get('cdn') and (
        (p['engine'] == 'tuntunnel-core' and p.get('transport') in
         ('tcp','tcpmux','tcpraw','ws','wss','wsmux','wssmux','httpmux','httpsmux','quantum')) or
        (p['engine'] == 'xray' and p.get('transport') in ('grpc','ws','xhttp','reality-grpc','reality-xhttp')))


def is_bbr3(info):
    # Google BBR v3 inet_diag.h: nine u32 fields, mode, phase, padding, version.
    return len(info) >= 40 and info[39] == 3


def bbr3_name():
    for name in ('bbr', 'bbr3'):
        try:
            with socket.socket() as sock:
                sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_CONGESTION, name.encode())
                if is_bbr3(sock.getsockopt(socket.IPPROTO_TCP, 26, 128)):
                    return name
        except (OSError, AttributeError):
            continue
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
    options = [
        (key, key.replace('-', ' ').title() + (' [benchmark-tested]' if tested and tested.tune == key else ' [preset]'))
        for key in TUNES
    ]
    if bbr_eligible(d):
        active = bool(d.get('local_bbr3'))
        cc = bbr3_name()
        already = cc and Path('/proc/sys/net/ipv4/tcp_congestion_control').read_text().strip() == cc
        if active:
            status = 'Restore engine default'
        elif not cc:
            status = 'Unavailable on this kernel'
        elif already:
            status = 'Already the system default'
        else:
            status = 'Try on this host'
        options.append(('bbr3', f'BBRv3  |  {status}'))
    goal = choose(f"Optimize '{tname}' ({d['profile']}) — Select Profile", options, default=default_tune)
    if goal == 'bbr3':
        if not active and not cc:
            print('BBRv3 not verified. Standard BBR is not BBRv3. No changes made.')
            return
        if not active and already:
            print('New TCP connections already use BBRv3. No restart needed.')
            return
        print('Local TCP carrier only. Compare transfer speed and latency before keeping this change.')
        action = 'Restore engine default' if active else 'Enable BBRv3'
        if prompt(f'{action} and restart only {tname} on this host? [y/N]', 'n').lower() in ('y','yes'):
            edit_tunnel(tname, argparse.Namespace(local_bbr3=not active))
        return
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
    if prompt('Type UNINSTALL to confirm ([00] Main Menu)', '').strip() != 'UNINSTALL':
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
    for data in networks:
        if data.get('carrier') in PRIVATE_KINDS:
            private_link(data, False)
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
        t_cnt = show_system_header()
        try:
            choice = choose('Main Menu', [
                ('bench', f'Find Best Tunnel Method  {B_SOFT}(All transports){C_RST}'),
                ('config', 'Install / Configure Tunnel'),
                ('spoof_test', f'Spoof Tunnel Test  {B_SOFT}(Route & IP){C_RST}'),
                ('network', f'Create Private Network  {B_SOFT}({len(CARRIERS) + len(PRIVATE_KINDS)} methods){C_RST}'),
                ('manage', f'Tunnel Management  {B_SOFT}({t_cnt} configured){C_RST}'),
                ('update', update_label),
                ('uninstall', 'Uninstall'),
            ], allow_back=True, exit_label='Exit', allow_link=True)
        except MainMenu:
            continue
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
        except (Back, MainMenu):
            continue
        except subprocess.TimeoutExpired:
            print(f'  {C_RED}Operation timed out.{C_RST}')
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
        try:
            main()
        except MainMenu:
            wizard()
    except KeyboardInterrupt:
        print('\nCancelled.', file=sys.stderr)
        sys.exit(130)
    except (ValueError, RuntimeError, OSError, KeyError, subprocess.TimeoutExpired) as exc:
        print(str(exc) if isinstance(exc, (ValueError, RuntimeError)) else 'Execution error; check network, files, and service logs.', file=sys.stderr)
        sys.exit(1)
__TUNNEL_EXTRA_PY__
