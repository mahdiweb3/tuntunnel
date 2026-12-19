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

VERSION = '3.5.6.3'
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
QUICK_CORE = None
QUICK_PINS = ('5b2f41164a73ad2cad9734914fcf99ddbc10d3e7c0c9752f8b3e16e2e889d540',)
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

def run(argv, check=True, timeout=None):
    if timeout is None:
        stopping = argv[0] == 'systemctl' and (argv[1] in ('stop', 'restart') or argv[1:3] == ['disable', '--now'])
        timeout = 120 if stopping else 60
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
        if ip.version != 4 or ip.is_unspecified or ip.is_multicast or ip.is_reserved:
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
    if profile == 'gost-relay-tls' and any(m.get('network') in ('udp','both') for m in maps):
        data['framed_udp'] = True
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
    if type(d.get('framed_udp', False)) is not bool:
        raise ValueError('Invalid UDP framing flag.')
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
    if not isinstance(d.get('maps'), list) or not d['maps'] or len(d['maps']) > 64 + int(isinstance(d['maps'][-1], _WatchMap)):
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


class _WatchMap(dict):
    # Only internally generated mappings can override the address, never imported JSON.
    pass


def map_host(d, m, key):
    return '127.0.0.1' if isinstance(m, _WatchMap) else d[key]


def watch_key(d):
    return hashlib.sha256(('watch-v1:' + d['secret']).encode()).digest()


def watch_port(d, entry=False):
    used = {d['port'], d.get('adapter_port', d['port'] + 1)} | {m[k] for m in d['maps'] for k in ('entry','target')}
    base = int.from_bytes(watch_key(d)[:4], 'big') % 16000
    target = next_free_port(14999 + base, used)
    return next_free_port(target, used) if entry else target


def l3_watch(d):
    p = PROFILES[d['profile']]
    return p['engine'] in ('native','spoof') or p.get('transport') == 'tun'


def watch_mac(d, nonce, kind):
    import hmac
    return hmac.digest(watch_key(d), nonce + kind + bytes(4), 'sha256')


def watch_udp(d):
    return l3_watch(d) or all(m['network']=='udp' for m in d['maps'])


def watch_hosts(d):
    if PROFILES[d['profile']].get('transport') == 'tun':
        it = ipaddress.ip_network(d['subnet'], strict=False).hosts()
        return str(next(it)), str(next(it))
    return addresses(d) if l3_watch(d) else ('127.0.0.1', '127.0.0.1')


def watch_probe(d, timeout=8, exit_only=False):
    import ssl, http.client
    nonce = secrets.token_bytes(16)
    msg = nonce + watch_mac(d, nonce, b'q')
    expected = watch_mac(d, nonce, b'r')
    local, peer = watch_hosts(d)
    try:
        if PROFILES[d['profile']]['engine'] == 'split-xhttp':
            host = {'0.0.0.0':'127.0.0.1','::':'::1'}.get(d['entry_bind'], str(d['entry_bind']))
            port = d['maps'][0]['entry'] if d.get('proxy_protocol','off')=='off' else next_free_port(21000, {d['port'],d['adapter_port'],d['maps'][0]['entry'],d['maps'][0]['target'],d['download_port']})
            if d.get('proxy_protocol','off')!='off':
                host = '127.0.0.1'
            if exit_only:
                host, port = ('::1' if ':' in addresses(d)[1] else '127.0.0.1'), d['download_port']
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.load_verify_locations(cadata=d['certificate'])
            ctx.check_hostname = False  # Trust only the pair certificate, issued for tunnel-extra.local.
            conn = http.client.HTTPSConnection(host, port, context=ctx, timeout=timeout)
            try:
                conn.request('GET',d['xhttp_path']+'/.well-known/tt-check',headers={'X-TT-Check':msg.hex()})
                response = conn.getresponse()
                return response.status==200 and secrets.compare_digest(response.read(32),expected)
            finally:
                conn.close()
        if watch_udp(d):
            with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as sock:
                sock.settimeout(timeout)
                sock.bind((local,0))
                sock.connect((peer,watch_port(d,not l3_watch(d))))
                sock.send(msg)
                return secrets.compare_digest(sock.recv(33),expected)
        with socket.create_connection((local,watch_port(d,True)),timeout=timeout) as sock:
            sock.sendall(msg)
            with sock.makefile('rb') as r:
                return secrets.compare_digest(r.read(32),expected)
    except (OSError,http.client.HTTPException):
        return False


def watch_serve(d, stop, seen):
    local, peer = watch_hosts(d)
    udp = watch_udp(d)
    engine = PROFILES[d['profile']]['engine']
    pp = d.get('proxy_protocol','off') if engine=='tuntunnel-core' or (engine in CORE_WRAPPED and direction_for(d)=='direct') else 'off'
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM if udp else socket.SOCK_STREAM) as server:
        if not udp:
            server.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
        server.bind((peer, watch_port(d)))
        server.settimeout(1)
        if not udp:
            server.listen(8)
        while not stop.is_set():
            conn = addr = None
            try:
                if udp:
                    msg, addr = server.recvfrom(49)
                    if addr[0]!=local:
                        continue
                else:
                    conn,_ = server.accept()
                    conn.settimeout(2)
                    with conn.makefile('rb') as r:
                        if pp!='off':
                            if d['proxy_protocol']=='v1':
                                if not r.readline(108).startswith(b'PROXY '): continue
                            else:
                                hdr = r.read(16)
                                if len(hdr)!=16 or hdr[:12]!=b'\r\n\r\n\x00\r\nQUIT\n': continue
                                size = int.from_bytes(hdr[14:],'big')
                                if size>216: continue
                                r.read(size)
                        msg = r.read(48)
                if len(msg)!=48 or not secrets.compare_digest(msg[16:],watch_mac(d,msg[:16],b'q')):
                    continue
                reply = watch_mac(d,msg[:16],b'r')
                if conn is not None:
                    conn.sendall(reply)
                elif addr is not None:
                    server.sendto(reply,addr)
                seen.set()
            except (TimeoutError, socket.timeout, ConnectionError):
                pass
            finally:
                if conn is not None:
                    conn.close()


def watch_bundle(d, role, directory):
    validate(d)
    if l3_watch(d):
        return config_bundle(d, role, directory)
    if PROFILES[d['profile']]['engine'] == 'split-xhttp':
        items = config_bundle(d, role, directory)
        for item in items:
            if item['name'] == 'split-exit.json':
                item['config']['token'] = base64.b64encode(watch_key(d)).decode()
        return items
    port = watch_port(d)
    network = 'udp' if all(m['network']=='udp' for m in d['maps']) else 'tcp'
    probe = _WatchMap(entry=watch_port(d, True), target=port, network=network)
    items = config_bundle(dict(d, maps=d['maps']+[probe]), role, directory)
    for item in items:
        cfg = item['config']
        if item['engine']=='sing-box' and 'rules' in cfg.get('route', {}):
            rules = cfg['route']['rules']
            if rules[0].get('port') and port in rules[0]['port']:
                rules[0]['port'].remove(port)
                rules.insert(0,dict(rules[0],ip_cidr=['127.0.0.1/32'],port=[port]))
        if item['engine']=='xray':
            rules = cfg.get('routing',{}).get('rules',[])
            if rules and rules[0].get('outboundTag')=='backend' and str(port) in rules[0]['port'].split(','):
                rules[0]['port'] = ','.join(str(m['target']) for m in d['maps'])
                rules.insert(0,dict(rules[0],ip=['127.0.0.1'],port=str(port)))
    return items


def make_config(d, role, directory):
    validate(d)
    side_for(d, role)
    directory = Path(directory)
    opts = policy(d)
    want_cc = d.get('local_bbr3') and bbr_eligible(d)
    cc = bbr3_name() if want_cc else opts.get('congestion')
    if cc == 'default':
        cc = None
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
        transport = p.get('transport')
        # ponytail: omit default .local SNI on IP dials + add Chrome uTLS on TCP TLS so DPI cannot fingerprint/RST
        sb_tls = dict(enabled=True, min_version='1.3')
        if d['server_name'] != 'tunnel-extra.local':
            sb_tls.update(server_name=d['server_name'], certificate=d['certificate'].splitlines())
        else:
            sb_tls['insecure'] = True
        if transport not in ('hysteria2', 'tuic'):
            sb_tls['utls'] = dict(enabled=True, fingerprint='chrome')
        outbound = dict(type='trojan', tag='tunnel', server=remote, server_port=d['port'],
                        password=d['secret'], tls=sb_tls)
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
            if transport == 'http' and d['server_name'] != 'tunnel-extra.local':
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
        if opts:
            if transport == 'tuic':
                inbound.update(opts)
                outbound.update(opts)
            else:
                outbounds[-1].update(opts)
                if 'tcp_keep_alive' in opts:
                    inbounds[0].update(opts)
                if transport == 'shadowtls':
                    outbounds[0]['multiplex']['max_connections'] = tune(d)['mux']
        if role == 'server':
            return dict(log=dict(level='warn'), inbounds=inbounds, outbounds=[dict(type='direct', tag='backend')],
                        route=dict(rules=[dict(inbound=['tunnel'], ip_cidr=[d['target'] + ('/128' if ':' in d['target'] else '/32')],
                        port=sorted(set(m['target'] for m in d['maps'])), action='route', outbound='backend'),
                        dict(inbound=['tunnel'], action='reject')], final='backend'))
        entries = [dict(type='direct', tag='entry' + str(m['entry']), listen=map_host(d, m, 'entry_bind'),
                        listen_port=m['entry'], override_address=map_host(d, m, 'target'), override_port=m['target'],
                        **({} if m['network'] == 'both' else dict(network=m['network']))) for m in d['maps']]
        return dict(log=dict(level='warn'), inbounds=entries, outbounds=outbounds, route=dict(final='tunnel'))
    if p['engine'] == 'xray':
        kcp = p['transport'] == 'kcp'
        real = p['transport'].startswith('reality-')
        net = p['transport'].split('-', 1)[1] if real else p['transport']
        stream = dict(network=net, security='reality' if real else 'none' if kcp else 'tls')
        if cc or 'keepalive' in opts:
            stream['sockopt'] = {}
            if cc:
                stream['sockopt']['tcpCongestion'] = cc
            if 'keepalive' in opts:
                stream['sockopt']['tcpKeepAliveIdle'] = opts['keepalive']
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
            if role == 'server':
                stream['tlsSettings'] = dict(minVersion='1.3', certificates=[dict(certificateFile=cert, keyFile=key)])
            elif d['server_name'] != 'tunnel-extra.local':
                stream['tlsSettings'] = dict(minVersion='1.3', serverName=d['server_name'], fingerprint='chrome',
                                             certificates=[dict(usage='verify', certificateFile=cert, certificate=d['certificate'].splitlines())])
            else:
                # ponytail: omit default .local SNI on IP dials; pin cert SHA-256 + Chrome uTLS
                der = base64.b64decode(''.join(ln for ln in d['certificate'].splitlines() if not ln.startswith('-----')))
                stream['tlsSettings'] = dict(minVersion='1.3', pinnedPeerCertSha256=hashlib.sha256(der).hexdigest(), fingerprint='chrome')
            tr = p['transport']
            stream[tr + 'Settings'] = dict(serviceName='tunnel') if tr == 'grpc' else dict(path='/tunnel', **(dict(mode='auto') if tr == 'xhttp' else {}))
        if net == 'grpc' and role == 'client':
            stream['grpcSettings'].update(idle_timeout=60, health_check_timeout=20, permit_without_stream=True)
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
                    inbounds=[dict(tag='entry' + str(m['entry']), listen=map_host(d, m, 'entry_bind'), port=m['entry'],
                    protocol='dokodemo-door', settings=dict(address=map_host(d, m, 'target'), port=m['target'],
                    network='tcp,udp' if m['network'] == 'both' else m['network'])) for m in d['maps']],
                    outbounds=[dict(tag='tunnel', protocol=protocol, settings=dict(vnext=[dict(address=remote,
                    port=d['port'], users=[user])]), streamSettings=stream)])
    if p['engine'] == 'backpack':
        transport = p['transport']
        mappings = [f"{endpoint(map_host(d, m, 'entry_bind'), m['entry'])}={endpoint(map_host(d, m, 'target'), m['target'])}" for m in d['maps']]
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
        if opts:
            cfg.update(opts)
            if 'connection_pool' in cfg:
                cfg['connection_pool'] = d['pool']
        if transport in ('kcp', 'pck', 'xdi'):
            t = tune(d)
            fec = t.get('fec', 3)
            cfg.update(kcp_mtu=1200, kcp_interval=t.get('tick', 20), kcp_resend=2, kcp_nodelay=1, kcp_nocongestion=0,
                       kcp_sndwnd=t.get('window', 2048), kcp_rcvwnd=t.get('window', 2048), kcp_acknodelay=True,
                       kcp_datashards=10 if fec else 0, kcp_parityshards=fec)
        return cfg
    if p['engine'] == 'kariz':
        transport = p['transport']
        profile_mode = opts.get('profile', p.get('mode', 'ultraspeed'))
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
        if opts:
            cfg['tuning'] = dict(buffer_size=opts['buffer_size'])
        if role == 'server':
            cfg['tunnel']['listen'] = endpoint(listen, d['port'])
        else:
            cfg['tunnel']['remote'] = endpoint(remote, d['port'])
        if is_entry:
            cfg['forwards'] = [
                {'listen': endpoint(map_host(d, m, 'entry_bind'), m['entry']), 'target': endpoint(map_host(d, m, 'target'), m['target']), 'protocol': 'tcp+udp' if m['network'] == 'both' else m['network']}
                for m in d['maps']
            ]
        if transport == 'wss':
            cfg['tunnel']['tls'] = ({'cert': cert, 'key': key} if role == 'server' else {'sni': d['server_name'], 'pin_sha256': cert_pin(cert)})
        return cfg
    if p['engine'] == 'backhaul':
        transport = p['transport']
        mappings = [f"{endpoint(map_host(d, m, 'entry_bind'), m['entry'])}={endpoint(map_host(d, m, 'target'), m['target'])}" for m in d['maps']]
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
            if opts and transport == 'kcp':
                listener['metadata'] = opts
            if encrypted:
                listener['tls'] = dict(certFile=cert, keyFile=key)
            if transport == 'dtls':
                listener['metadata'] = dict(mtu='1200', flightInterval='1000ms')  # gost dtls rejects zero defaults
            metadata = dict(bind=direction == 'reverse', udpBufferSize='65535', nodelay=bool(d.get('framed_udp')))
            if 'connectTimeout' in opts:
                metadata.update({'readTimeout': opts['connectTimeout'], 'mux.maxStreamBuffer': opts['mux.maxStreamBuffer']})
            return dict(log=dict(level='warn'), services=[dict(name='tunnel', addr=endpoint(listen, d['port']),
                listener=listener, handler=dict(type='relay', auth=auth, metadata=metadata))])
        node = dict(name='peer', addr=endpoint(remote, d['port']), connector=dict(type='relay', auth=auth), dialer=dict(type=transport))
        if opts:
            node['dialer' if transport in ('kcp', 'quic') else 'connector']['metadata'] = opts
        if d.get('framed_udp') and direction == 'direct':
            node['connector']['metadata'] = dict(node['connector'].get('metadata', {}), nodelay=True)
        if encrypted:
            # ponytail: omit default SNI on IP dials (matches bench.py ?noverify=true); keep SNI+verify for custom domains
            node['dialer']['tls'] = (
                dict(caFile=cert, serverName=d['server_name'], secure=True)
                if d['server_name'] != 'tunnel-extra.local'
                else dict(caFile=cert, secure=False)
            )
        if transport == 'dtls':
            node['dialer']['metadata'] = dict(mtu='1200', flightInterval='1000ms')
        if transport == 'grpc' and d['server_name'] != 'tunnel-extra.local':
            node['dialer']['metadata'] = dict(host=d['server_name'])  # gRPC authority must match custom cert name, not dial IP
        services = []
        for m in d['maps']:
            for network in ('tcp', 'udp') if m['network'] == 'both' else (m['network'],):
                kind = ('r' if direction == 'reverse' else '') + network
                services.append(dict(name=f"entry-{m['entry']}-{network}", addr=endpoint(map_host(d, m, 'entry_bind'), m['entry']),
                    listener=dict(type=kind, **(dict(chain='tunnel') if direction == 'reverse' else {})),
                    handler=dict(type=kind, **(dict(chain='tunnel') if direction == 'direct' else {})),
                    forwarder=dict(nodes=[dict(name='backend', addr=endpoint(map_host(d, m, 'target'), m['target']))])))
                if network == 'udp':
                    for component in ('listener', 'handler'):
                        services[-1][component]['metadata'] = dict(readBufferSize='65535')
        return dict(log=dict(level='warn'), services=services, chains=[dict(name='tunnel', hops=[dict(name='peer', nodes=[node])])])
    if p['engine'] == 'rathole':
        transport = dict(type=p['transport'])
        if opts:
            transport['tcp'] = opts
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
                services[f"entry_{m['entry']}_{network}"] = dict(type=network, **({'bind_addr': endpoint(map_host(d, m, 'entry_bind'), m['entry'])} if role == 'server' else {'local_addr': endpoint(map_host(d, m, 'target'), m['target'])}))
        cfg = dict(default_token=d['secret'], transport=transport, services=services)
        cfg['bind_addr' if role == 'server' else 'remote_addr'] = endpoint(listen if role == 'server' else remote, d['port'])
        return {role: cfg}
    if p['engine'] == 'tuntunnel-core':
        token = base64.b64encode(hashlib.sha256(('tuntunnel-core:' + d['secret']).encode()).digest()).decode()
        maps = [dict(entry=endpoint(map_host(d, m, 'entry_bind'), m['entry']), target=endpoint(map_host(d, m, 'target'), m['target']),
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
                heartbeat_sec=opts.get('heartbeat_sec', 15), idle_timeout_sec=opts.get('idle_timeout_sec', 90), maps=[],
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
                            pool=pool, token=token, maps=maps, **opts, **pp_kw)
            return dict(peer=endpoint(remote, d['port']), connect=True, mode=direction, transport=tr,
                        cdn=d['cdn'], ws_path=ws_path, pool=pool, token=token, maps=maps, **opts, **pp_kw)
        extra_kw = {'congestion': cc} if cc else {}
        if 'keepalive' in opts:
            extra_kw['keepalive'] = opts['keepalive']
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
            listener=dict(type='udp', metadata=dict(keepalive=True, ttl='120s', readBufferSize='65535')),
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
    maps = [dict(entry=endpoint(map_host(d, m, 'entry_bind'), m['entry']), target=endpoint(map_host(d, m, 'target'), m['target']), network=m['network']) for m in d['maps']]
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
                max_streams=policy(d).get('max_streams', 512), rotate_min_sec=90, rotate_max_sec=150,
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
            max_streams=policy(d).get('max_streams', 512),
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
            pp_maps = [dict(entry=endpoint(map_host(d, m, 'entry_bind'), m['entry']), target=endpoint(abroad_addr, m['target']), network=m['network']) for m in d['maps']]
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
            pp_maps = [dict(entry=endpoint(map_host(d, m, 'entry_bind'), m['entry']), target=endpoint(abroad_tun, m['target']), network=m['network']) for m in d['maps']]
            items.append(dict(engine='tuntunnel-core', name='pp.json', config=dict(mode='pp', proxy_protocol=pp, maps=pp_maps)))
        return items
    if pp != 'off' and engine != 'tuntunnel-core' and side_for(d, role) == 'iran':
        forbidden = {d['port'], d.get('adapter_port', d['port'] + 1)} | {m['entry'] for m in d['maps']} | {m['target'] for m in d['maps']}
        inner_maps, pp_maps = [], []
        base = 21000
        for m in d['maps']:
            if isinstance(m, _WatchMap):
                inner_maps.append(m)
                continue
            internal = next_free_port(base, forbidden)
            forbidden.add(internal)
            base = internal
            inner_maps.append(dict(m, entry=internal))
            pp_maps.append(dict(entry=endpoint(map_host(d, m, 'entry_bind'), m['entry']), target=endpoint('127.0.0.1', internal), network=m['network']))
        inner_d = dict(d, entry_bind='127.0.0.1', maps=inner_maps, proxy_protocol='off')
        return config_bundle(inner_d, role, directory) + [
            dict(engine='tuntunnel-core', name='pp.json', config=dict(mode='pp', proxy_protocol=pp, maps=pp_maps))
        ]
    # Native GOST drops empty datagrams. Old links keep native UDP on both ends.
    if d['profile'] == 'gost-relay-tls' and d.get('framed_udp') and any(m['network'] != 'tcp' for m in d['maps']):
        used = {d['port']} | {m[k] for m in d['maps'] for k in ('entry', 'target')}
        ap = next_free_port(d['adapter_port'], used)
        cp = next_free_port(ap, used | {ap})
        inner = dict(d, entry_bind='127.0.0.1', target='127.0.0.1', maps=[dict(entry=ap, target=cp, network='tcp')])
        maps = [dict(entry=endpoint(map_host(d, m, 'entry_bind'), m['entry']),
                     target=endpoint(map_host(d, m, 'target'), m['target']), network=m['network']) for m in d['maps']]
        iran = side_for(d, role) == 'iran'
        core = dict(mode='direct', connect=iran, maps=maps, token=base64.b64encode(hashlib.sha256(('udp:' + d['secret']).encode()).digest()).decode())
        core['peer' if iran else 'listen'] = endpoint('127.0.0.1', ap if iran else cp)
        return [dict(engine='gost', name=f'{role}.json', config=make_config(inner, role, directory)),
                dict(engine='tuntunnel-core', name='core.json', config=core)]
    if not needs_adapter(d):
        suffix = 'toml' if engine in ('kariz', 'backhaul', 'rathole') else 'json'
        cfg = reliable_dtls_config(d, role, directory) if engine == 'gost' and p['transport'] == 'relay+dtls' else make_config(d, role, directory)
        return [dict(engine=engine, name=f'{role}.{suffix}', config=cfg,
                     **(dict(pin=GOST_DTLS_PIN) if engine == 'gost' and p['transport'].endswith('+dtls') else {}))]
    iran, abroad = addresses(d)
    ap = d.get('adapter_port', d['port'] + 1)
    if engine in ('sing-box', 'xray'):
        uid = str(uuid.uuid5(uuid.NAMESPACE_DNS, d['secret']))
        inner = dict(d, direction='direct', carrier='none', iran_ip=abroad, abroad_ip=iran, target='127.0.0.1',
                     entry_bind='127.0.0.1', maps=[dict(entry=ap, target=ap, network='both')])
        outer_cfg = make_config(inner, role, directory)
        if role == 'server':
            listen = '::' if ':' in iran else '0.0.0.0'
            portal_cfg = dict(
                log=dict(loglevel='warning'),
                inbounds=[dict(tag='portal-in', listen='127.0.0.1', port=ap, protocol='vless',
                               settings=dict(clients=[dict(id=uid, reverse=dict(tag='portal'))], decryption='none'))]
                         + [dict(tag='entry' + str(m['entry']), listen=map_host(d, m, 'entry_bind'), port=m['entry'],
                                 protocol='dokodemo-door', settings=dict(address=map_host(d, m, 'target'), port=m['target'],
                                 network='tcp,udp' if m['network'] == 'both' else m['network'])) for m in d['maps']],
                outbounds=[dict(tag='blocked', protocol='blackhole')],
                routing=dict(rules=[dict(type='field', inboundTag=['entry' + str(m['entry']) for m in d['maps']], outboundTag='portal')]),
            )
            return [dict(engine=engine, name='server.json', config=outer_cfg),
                    dict(engine='xray', name='adapter.json', config=portal_cfg)]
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
                ['ip', 'link', 'set', dev, 'mtu', str(int(d.get('mtu', 1280))),
                 *(['txqueuelen', str(policy(d)['txqueuelen'])] if tune(d) else []), 'up']]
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
            ['ip', 'link', 'set', dev, 'mtu', str(int(d.get('mtu', mtu))), 'txqueuelen', str(policy(d).get('txqueuelen', 10000)), 'up']]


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


def core_binary(require_cdn=False, require_udp=False, require_pp=False, require_split_xhttp=False, require_extra=False, require_cc=False, require_profile=False):
    """tuntunnel-core: local build first, else the checksummed asset of this tuntunnel release."""
    arch = {'x86_64': 'amd64', 'aarch64': 'arm64'}.get(platform.machine())
    if not arch:
        raise RuntimeError('Unsupported CPU architecture.')
    flags = [flag for required, flag in ((require_cdn, '-cdn-support'), (require_udp, '-udp-support'),
                                         (require_pp, '-proxy-protocol-support'),
                                         (require_split_xhttp, '-split-xhttp-support'), (require_split_xhttp, '-watch-support'),
                                         (require_extra, '-extra-transports-support'), (require_cc, '-socket-cc-support'), (require_profile, '-profile-support')) if required]
    def supported(path):
        return path.is_file() and os.access(path, os.X_OK) and all(
            run([str(path), flag], check=False, timeout=5).returncode == 0 for flag in flags)
    suffix = ('-cdn' if require_cdn else '') + ('-udp' if require_udp else '') + ('-pp' if require_pp else '') + ('-split' if require_split_xhttp else '') + ('-ext' if require_extra else '') + ('-cc' if require_cc else '') + ('-profile' if require_profile else '')
    target = BIN / f'tuntunnel-core-{VERSION}{suffix}'
    for cand in (_self_path().with_name(f'tuntunnel-core-linux-{arch}'),
                 _self_path().parent / '.tools' / 'tuntunnel-core', target, QUICK_CORE,
                 *(Path(p) for p in (shutil.which('tuntunnel-core'), '/usr/local/bin/tuntunnel-core') if p),
                 *sorted(BIN.glob('tuntunnel-core-*'), reverse=True)):
        if cand and supported(cand):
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
                if 'tuning' in c:
                    lines.extend(['[tuning]', f"buffer_size = {int(c['tuning']['buffer_size'])}"])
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
    for item in watch_bundle(d, role, directory):
        if item['engine'] == 'tuntunnel-core':
            binary = core_binary(require_cdn=bool(d.get('cdn')), require_cc=bool(item['config'].get('congestion')),
                                 require_profile='keepalive' in item['config'] or item['config'].get('congestion') == 'cubic',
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


def watch_unit(name):
    return f'tunnel-extra-watch@{name_ok(name)}.service'


def watch_status(name):
    unit = watch_unit(name)
    if not (UNITS / unit).exists():
        return None, 'not installed'
    if unit_props(unit).get('ActiveState') != 'active':
        return False, 'inactive'
    try:
        data = json.loads((ROOT / 'tunnels' / name / 'watch.json').read_text())
        age = int(time.time()) - data['checked']
        if not 0 <= age <= 90:
            return False, 'stale'
        if data['ok'] is True:
            return True, f"{data['scope']} verified {age}s ago"
        return False, f"{data['misses']} missed, {data['retries']} reconnects"
    except (OSError, ValueError, KeyError, TypeError):
        return None, 'waiting for first check'


def install_watch(d):
    name = d['name']
    write(UNITS / watch_unit(name), f"""[Unit]
Description=TunTunnel data path watchdog {name}
After={unit_name(name)}
StartLimitIntervalSec=0

[Service]
ExecStart={SELF} watch-run {name}
Restart=on-failure
RestartSec=10
TimeoutStopSec=5
UMask=0077
NoNewPrivileges=true
PrivateTmp=true
""", 0o644)


def watch_action(d, failures, retries, next_retry, now):
    threshold = 3 if d['role']=='client' else 5
    if failures < threshold or now < next_retry:
        return retries, next_retry
    unit = unit_name(d['name'])
    units = [unit]
    if d['carrier']!='none' and PROFILES[d['profile']]['engine']!='native':
        link = unit_name(d['name'],link=True)
        if retries or not (Path('/sys/class/net') / device(d)).exists():
            units.insert(0,link)
    if (UNITS / unit_name(d['name'],adapter=True)).exists():
        units.append(unit_name(d['name'],adapter=True))
    delay = min(1800, 120 * 2**min(retries,4))
    print(f'{unit}: {failures} missed checks; reconnect, cooldown {delay}s',flush=True)
    run(['systemctl','--no-block','try-restart',*units])
    return retries+1, now+delay


def watch_run(d):
    import threading
    validate(d)
    name = d['name']
    unit = unit_name(name)
    entry = side_for(d,d['role'])=='iran'
    split = PROFILES[d['profile']]['engine']=='split-xhttp'
    path = ROOT/'tunnels'/name/'watch.json'
    path.unlink(missing_ok=True)
    failures = retries = next_retry = 0
    stop, seen = threading.Event(), threading.Event()
    worker = None
    last = None
    while True:
        state = unit_props(unit).get('ActiveState')
        if state == 'inactive':
            return
        if state == 'failed' and time.monotonic() >= next_retry:
            run(['systemctl', '--no-block', 'start', unit], check=False)
            next_retry = time.monotonic() + min(1800, 120 * 2**min(retries, 4))
            retries += 1
        if state != 'active':
            time.sleep(5)
            continue
        if not entry and not split and (worker is None or not worker.is_alive()):
            worker = threading.Thread(target=watch_serve,args=(d,stop,seen),daemon=True)
            worker.start()
        if entry:
            ok = watch_probe(d)
        elif split:
            ok = watch_probe(d,exit_only=True)
        else:
            ok = seen.wait(35)
            seen.clear()
        if unit_props(unit).get('ActiveState')!='active':
            continue
        if ok:
            failures = retries = next_retry = 0
        else:
            failures += 1
            retries,next_retry = watch_action(d,failures,retries,next_retry,time.monotonic())
        label = 'verified' if ok else 'no verified reply'
        if ok != last:
            print(f'{unit}: {label}',flush=True)
            last = ok
        write(path,json.dumps(dict(checked=int(time.time()),ok=ok,misses=failures,retries=retries,
                                   scope='exit listener' if split and not entry else 'tunnel path')))
        if entry or split:
            time.sleep(25)


def check_entry_ports(d, role):
    import errno
    entry = side_for(d, role) == 'iran'
    if l3_watch(d):
        return
    binds = [(d['entry_bind'], m['entry'], m['network']) for m in d['maps']] if entry else []
    if PROFILES[d['profile']]['engine'] != 'split-xhttp':
        binds.append(('127.0.0.1', watch_port(d, entry), 'udp' if watch_udp(d) else 'tcp'))
    for host, number, network in binds:
        for proto, kind in (('tcp', socket.SOCK_STREAM), ('udp', socket.SOCK_DGRAM)):
            if network not in (proto, 'both'):
                continue
            with socket.socket(socket.AF_INET6 if ':' in host else socket.AF_INET, kind) as sock:
                if kind == socket.SOCK_STREAM:
                    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                try:
                    sock.bind((host, int(number)))
                except OSError as exc:
                    if exc.errno == errno.EADDRINUSE:
                        owners = [t['name'] for t in all_tunnels() if t['name'] != d['name']
                                  and t.get('role') in ('client', 'server') and side_for(t, t['role']) == 'iran'
                                  and any(m['entry'] == number and m['network'] in (proto, 'both') for m in t['maps'])]
                        hint = ' Also mapped by: ' + ', '.join(owners) + '.' if owners else ''
                        raise RuntimeError(f'{proto} {endpoint(host, number)} already in use.{hint} Choose another entry port or stop its owner first (ss -lntup).') from exc
                    raise


def copy_tunnel(src, dst):
    return shutil.copytree(src, dst, ignore=lambda folder, names: [
        name for name in names if (Path(folder) / name).is_socket()])


def install(d, role, staged, binary):
    root_required()
    prerequisites()
    folder = ROOT / 'tunnels' / d['name']
    names = [watch_unit(d['name']), unit_name(d['name'], adapter=True), unit_name(d['name']), unit_name(d['name'], link=True)]
    previous_units = {name: (UNITS / name).read_bytes() if (UNITS / name).exists() else None for name in names}
    active = {name: run(['systemctl', 'is-active', '--quiet', name], check=False).returncode == 0 for name in names}
    enabled = {name: run(['systemctl', 'is-enabled', '--quiet', name], check=False).returncode == 0 for name in names}
    with tempfile.TemporaryDirectory(prefix='te-rollback-') as tmp:
        saved = Path(tmp) / 'tunnel'
        if folder.exists():
            copy_tunnel(folder, saved)
        try:
            for name in names:
                if previous_units[name] is not None:
                    run(['systemctl', 'stop', name], check=False, timeout=120)
            check_entry_ports(d, role)
            _install(d, role, staged, binary)
            if load(d['name']) != dict(d, role=role):
                raise RuntimeError('Saved configuration differs from the requested settings.')
            for name in names:
                if name not in {unit_name(d['name']), watch_unit(d['name']),
                                unit_name(d['name'], adapter=True) if (folder / 'adapter.json').exists() and not (folder / 'bundle.json').exists() else '',
                                unit_name(d['name'], link=True) if d['carrier'] != 'none' else ''}:
                    run(['systemctl', 'disable', name], check=False)
                    (UNITS / name).unlink(missing_ok=True)
            run(['systemctl', 'daemon-reload'])
        except BaseException:
            for name in names:
                run(['systemctl', 'stop', name], check=False, timeout=120)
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
    install_watch(d)
    units = []
    if engine == 'native':
        service = UNITS / unit_name(d['name'])
        write(service, f'''[Unit]
Description=Tunnel Extra {d['name']} ({d['profile']} {role})
After=network-online.target
Wants=network-online.target {watch_unit(d['name'])}
StartLimitIntervalSec=0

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
        run(['systemctl', 'start', watch_unit(d['name'])])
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
Wants=network-online.target {watch_unit(d['name'])}
StartLimitIntervalSec=0
{requires}[Service]
Type=simple
UMask=0077
WorkingDirectory={folder}
ExecStart={command}
TimeoutStopSec=15
Restart=always
RestartSec=5
RestartSteps=5
RestartMaxDelaySec=2min
{f"RuntimeMaxSec={int(d['restart_hours'])}h" + chr(10) if role == 'client' and int(d.get('restart_hours') or 0) > 0 else ""}LimitNOFILE=1048576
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
PartOf={service.name}
StartLimitIntervalSec=0

[Service]
Type=simple
UMask=0077
WorkingDirectory={folder}
ExecStart={acommand}
Restart=always
RestartSec=5
RestartSteps=5
RestartMaxDelaySec=2min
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
    run(['systemctl', 'start', watch_unit(d['name'])])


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
    rh_txt = f" | Dialer auto-restart: every {int(d['restart_hours'])}h" if int(d.get('restart_hours') or 0) > 0 else ''
    print(f"Servers: Iran {d['iran_ip']} <-> Abroad {d['abroad_ip']}")
    print('Watchdog:', watch_status(d['name'])[1])
    tune_txt = f" | Tune: {d['tune']}" if d.get('tune') else ''
    print(f"Carrier: {d['carrier']} | Endpoints: {iran} <-> {abroad}:{d['port']} | Pool: {d.get('pool', 48)}{tune_txt}{pp_txt}{rh_txt}")
    if PROFILES[d['profile']]['engine'] == 'spoof':
        print(f"Spoof: send={d.get('spoof_send', 'tcp')} recv={d.get('spoof_recv', 'udp')} src_port={d.get('spoof_port', 443)} | IPs: {len(d.get('spoof_ips', []))}")
    if PROFILES[d['profile']]['engine'] == 'split-xhttp':
        print(f"Split-XHTTP: path={d.get('xhttp_path')} | uplink={d.get('split_uplink', 'reality')} | download={d.get('download_address')}:{d.get('download_port')} (SNI: {d.get('download_tls_name') or d.get('download_address')})")
        print(f"Client link: tuntunnel share {d['name']} <CLIENT_UUID>")
    for m in d['maps']:
        print(f"Forward: {d['entry_bind']}:{m['entry']} -> {d['target']}:{m['target']} ({m['network']})")
    if d.get('tune'):
        print('Profile settings: ' + policy_label(d))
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


def local_ips():
    links = json.loads(run(['ip', '-j', 'addr', 'show']).stdout)
    return {str(ipaddress.ip_address(a['local'])) for link in links for a in link.get('addr_info', [])}


def install_role(d, side, requested, dry_run=False):
    role = 'server' if side_for(d, 'server') == side else 'client'
    if requested not in ('auto', role):
        raise ValueError(f"{side} requires --role {role} for {direction_for(d)} mode.")
    if not dry_run:
        ips = local_ips()
        peer = 'abroad' if side == 'iran' else 'iran'
        if valid_ip(d[peer + '_ip']) in ips and valid_ip(d[side + '_ip']) not in ips:
            raise ValueError('Wrong host. Create on Iran; apply the Iran link on Foreign.')
    return role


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
    role = install_role(data, args.side, args.role, args.dry_run)
    if args.dry_run:
        print(setup_link(data))
        return
    print(f"Network: {data['carrier']} | Servers: Iran {data['iran_ip']} <-> Abroad {data['abroad_ip']}")
    if data['carrier'] != 'none':
        print('Private endpoints: ' + ' <-> '.join(addresses(data)))
    confirm_install(args.yes)
    if not (ROOT / 'tunnels' / data['name']).exists():
        check_entry_ports(data, role)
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
    role = install_role(data, args.side, args.role, args.dry_run)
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
    show(data, role, include_link=False)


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
                allowed = {'--side', '--profile', '--iran-ip', '--abroad-ip', '--maps', '--tune', '--pool', '--direction'}
                if argv and argv[-1] == '-y':
                    argv.pop()
                if len(argv) % 2 or not set(argv[::2]) <= allowed:
                    continue
                ns = parser().parse_args(['create', *argv])
                if ns.side != 'iran' or not ns.profile or not ns.iran_ip or not ns.abroad_ip:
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
    ips = local_ips()
    pair = setups[0][1]
    iran, abroad = valid_ip(pair.iran_ip), valid_ip(pair.abroad_ip)
    if any((valid_ip(ns.iran_ip), valid_ip(ns.abroad_ip)) != (iran, abroad) for _, ns, _ in setups):
        raise ValueError('Mixed server pairs in benchmark report.')
    if (iran in ips) == (abroad in ips):
        raise ValueError('Cannot identify local benchmark endpoint. Check the selected IPs on both hosts.')
    if abroad in ips:
        print(f'Foreign host {abroad}. Create on Iran ({iran}) first. Paste its link here or press 0 to return.')
        try:
            code = menu_input('Iran setup link: ').strip()
        except EOFError:
            return
        if code.lower() in ('', '0', 'b', 'back'):
            return
        data = decode_code(code)
        if (valid_ip(data['iran_ip']), valid_ip(data['abroad_ip'])) != (iran, abroad):
            raise ValueError('Setup link does not match this benchmark pair.')
        join(argparse.Namespace(code=code, side='abroad', role='auto', name=None, dry_run=False, yes=False))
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
            ns.restart_hours = prompt('Auto-restart every N hours on dialing side (0 = off, 1-168)', '0',
                                      validator=restart_interval, zero_is_value=True)
    except Back:
        return
    ns.side = 'iran'
    ns.yes = False
    create(ns)


def run_benchmark_setup():
    global QUICK_CORE
    before = {p.name: p.stat().st_mtime_ns for p, _ in saved_benchmarks()}
    with tempfile.TemporaryDirectory(prefix='tt-quick-') as cache:
        previous = os.environ.get('TT_QUICK_DIR')
        os.environ['TT_QUICK_DIR'] = cache
        try:
            _run_benchmark_engine()
        finally:
            if previous is None:
                os.environ.pop('TT_QUICK_DIR', None)
            else:
                os.environ['TT_QUICK_DIR'] = previous
        after = saved_benchmarks()
        if not after:
            return
        path = after[0][0]
        if before.get(path.name) == path.stat().st_mtime_ns:
            return
        core = Path(cache) / 'core'
        if core.is_file() and hashlib.sha256(core.read_bytes()).hexdigest() in QUICK_PINS:
            core.chmod(0o700)
            QUICK_CORE = core
        try:
            configure_from_benchmark(path.read_text(encoding='utf-8', errors='replace'))
        finally:
            QUICK_CORE = None


def find_best_tunnel_wizard():
    while True:
        saved = saved_benchmarks(limit=3)
        if not saved:
            run_benchmark_setup()
            return
        options = [('new', 'Run New Benchmark')] + [(str(i), f'Saved #{i}: {lbl}') for i, (_, lbl) in enumerate(saved, 1)]
        try:
            pick = choose('Benchmark — New or View Saved Results (last 3)', options)
        except Back:
            return
        if pick == 'new':
            run_benchmark_setup()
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
            try:
                ip, recv, sent, loss = ipaddress.IPv4Address(m[1]), int(m[2]), int(m[3]), float(m[4])
            except ValueError:
                continue
            if sent and recv <= sent and 0 <= loss <= 100 and not (ip.is_multicast or ip.is_unspecified or ip.is_reserved):
                rows.append(dict(ip=str(ip), recv=recv, sent=sent, loss=loss))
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
    path, pair = folder / 'spoof-ips.txt', folder / 'pair.json'
    previous, original = path.read_text() if path.exists() else None, pair.read_text()
    write(path, '\n'.join(d['spoof_ips']) + '\n')
    try:
        write(pair, json.dumps(d, indent=2))
        if os.geteuid() == 0 and shutil.which('systemctl'):
            run(['systemctl', 'try-restart', unit_name(name)], timeout=120)
    except Exception:
        if previous is None:
            path.unlink(missing_ok=True)
        else:
            write(path, previous)
        if pair.read_text() != original:
            write(pair, original)
        raise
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


def choose_iran_network(default):
    ips = []
    print('Select Tunnel Network (Iran)')
    for link in json.loads(run(['ip', '-j', 'addr', 'show']).stdout):
        if link.get('operstate') == 'DOWN':
            continue
        for addr in link.get('addr_info', []):
            if addr.get('scope') != 'global' or addr.get('tentative') or addr.get('dadfailed'):
                continue
            ips.append(valid_ip(addr['local']))
            print(f"  [{len(ips)}] {link['ifname']}  {ips[-1]}")

    def resolve(value):
        if value.isdecimal() and 1 <= int(value) <= len(ips):
            return ips[int(value)-1]
        return valid_ip(value)
    return prompt('Iran Server IP or network number', default, validator=resolve)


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
                state['iran_ip'] = choose_iran_network(state.get('iran_ip'))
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
                    restart_hours = prompt('Auto-restart every N hours on dialing side (0 = off, 1-168)', str(state.get('restart_hours', 0)), validator=restart_interval, zero_is_value=True)
                state['restart_hours'] = restart_hours
                create(argparse.Namespace(
                    name=state['name'], profile=state['profile'], direction=state['direction'],
                    iran_ip=state['iran_ip'], abroad_ip=state['abroad_ip'], tunnel_port=state['tunnel_port'],
                    maps=state['raw_maps'], network=state['network'], target='127.0.0.1', entry_bind='0.0.0.0',
                    pool=48, tune='balance-speed', carrier=state['carrier'], subnet=subnet, link_id=link_id, vxlan_port=vxlan_port, cdn=cdn,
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
        ['systemctl', 'show', unit, '-p', 'ActiveState,SubState,ActiveEnterTimestamp,MainPID,MemoryCurrent,CPUUsageNSec,NRestarts,LimitNOFILE'],
        capture_output=True, text=True, check=False
    )
    props = {}
    for line in (p.stdout or '').splitlines():
        if '=' in line:
            k, v = line.split('=', 1)
            props[k.strip()] = v.strip()
    return props


def status_table(name=None, *, probe=True):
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
    if probe:
        health_check(name, detailed=False)


def transport_protocol(d):
    p = PROFILES.get(d['profile'], {})
    if p.get('engine') == 'native':
        return 'ipip'
    if p.get('raw'):
        return 'raw'
    if p.get('udp') or p.get('transport') in ('hysteria2', 'kcp', 'quic', 'paqet'):
        return 'udp'
    return 'tcp'


def forward_checks(d, side):
    if PROFILES[d['profile']]['engine'] == 'split-xhttp':
        return [('UNVERIFIED', 'Split-XHTTP requires a configured client')]
    entry = side == 'iran'
    host = d['entry_bind'] if entry else d['target']
    host = {'0.0.0.0': '127.0.0.1', '::': '::1'}.get(host, host)
    results = []
    deadline = time.monotonic() + 4
    for m in d['maps']:
        port = m['entry' if entry else 'target']
        label = ('Entry ' if entry else 'Backend ') + endpoint(host, port)
        if m['network'] in ('udp', 'both'):
            results.append(('UNVERIFIED', label + ' UDP needs an application reply'))
        if m['network'] == 'udp':
            continue
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            results.append(('UNVERIFIED', 'Remaining TCP mappings skipped: time limit'))
            break
        try:
            with socket.create_connection((host, port), timeout=min(1.5, remaining)) as conn:
                if not entry:
                    results.append(('UNVERIFIED', label + ' accepts TCP; check end-to-end from Iran'))
                    continue
                conn.settimeout(max(.01, min(.65, deadline - time.monotonic())))
                try:
                    reply = conn.recv(1)
                except socket.timeout:
                    results.append(('UNVERIFIED', label + ' accepted TCP but no banner; service may need client data'))
                    continue
                if reply:
                    results.append(('RESPONSE', label + ' returned application bytes'))
                else:
                    results.append(('UNVERIFIED', label + ' closed without data; check peer and backend'))
        except OSError as exc:
            results.append(('FAILED', f'{label} TCP: {exc}'))
    return results


def health_check(name=None, fix=False, *, detailed=True):
    items = [load(name)] if name else all_tunnels()
    if not items:
        print('No tunnels configured.')
        return True
    counts = {'✓': 0, '!': 0, '✗': 0}
    def row(label, value, mark='·', tip=''):
        if mark in counts:
            counts[mark] += 1
        color = {'✓': C_GREEN, '!': C_YELLOW, '✗': C_RED}.get(mark, B_CYAN)
        print(f'  {color}{mark}{C_RST} {label:<21} {value}')
        if tip:
            print(f'      {tip}')

    if detailed:
        divider('Health Check / System')
        row('TunTunnel', f'v{VERSION} | {os.environ.get("TE_SOURCE") or sys.argv[0]}')
        row('Privileges', 'root' if not os.geteuid() else 'limited visibility', '!' if os.geteuid() else '✓')
        systemd = Path('/run/systemd/system').is_dir() and shutil.which('systemctl')
        row('systemd', systemd or 'not available', '✓' if systemd else '✗')
        def kernel(key):
            try:
                return Path('/proc/sys/net', key).read_text().strip()
            except OSError:
                return ''
        cc = kernel('ipv4/tcp_congestion_control')
        row('Congestion control', cc or 'unknown', '✓' if cc else '!')
        buffers = [kernel('core/' + k + 'mem_max') for k in ('r', 'w')]
        row('Socket buffers', 'RX/TX max: ' + ' / '.join(f'{int(v)/1048576:.2f} MiB' if v.isdigit() else '?' for v in buffers))
        span = kernel('ipv4/ip_local_port_range').split()
        reserved = kernel('ipv4/ip_local_reserved_ports').split(',')
        def overlaps(port):
            return (len(span) == 2 and int(span[0]) <= port <= int(span[1]) and not any(
                int(r.split('-')[0]) <= port <= int(r.split('-')[-1]) for r in reserved if r))
        row('Ephemeral ports', '-'.join(span) or 'unknown')
        row('System time', datetime.datetime.now().astimezone().strftime('%Y-%m-%d %H:%M:%S %Z'))
    try:
        listeners = subprocess.run(['ss', '-Hlnut'], capture_output=True, text=True, timeout=4)
        ss_out = listeners.stdout if not listeners.returncode else None
    except (OSError, subprocess.TimeoutExpired):
        ss_out = None
    overall_ok = not counts['✗']
    for d in items:
        tname = d['name']
        role = d.get('role', 'server')
        unit = unit_name(tname)
        issues, fixes = [], []
        size = len(d.get('secret') or '')
        if size < 16:
            issues.append('Missing or invalid local connection secret')
        state = subprocess.run(['systemctl', 'is-active', unit], capture_output=True, text=True, check=False).stdout.strip()
        if state != 'active':
            issues.append(f'service {unit} is {state or "inactive"}')
            if fix and os.geteuid() == 0:
                run(['systemctl', 'restart', unit], check=False)
                fixes.append(f'restarted {unit}')
        separate_adapter = needs_adapter(d) and not (ROOT / 'tunnels' / tname / 'bundle.json').exists()
        if separate_adapter:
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
        proto = transport_protocol(d)
        iran, abroad = addresses(d)
        side = side_for(d, role)
        peer = abroad if side == 'iran' else iran
        direction = d.get('direction', 'direct')
        reach, mark = f'{proto.upper()} peer not verified', '!'
        if role == 'server' and proto in ('tcp', 'udp'):
            if ss_out is None:
                reach = 'Listener unknown: ss unavailable'
            elif any(len(cols) >= 5 and cols[0] == proto and cols[4].endswith(f":{d['port']}")
                     for cols in map(str.split, ss_out.splitlines())):
                reach, mark = f"Local {proto.upper()} port {d['port']} listening (host check)", '✓'
            else:
                issues.append(f"{proto.upper()} tunnel port {d['port']} not listening")
                reach = ''
        elif role == 'client' and proto == 'tcp':
            if d.get('cdn'):
                reach = 'CDN configured; direct peer TCP check skipped'
            else:
                start = time.monotonic()
                try:
                    with socket.create_connection((peer, d['port']), timeout=2.5):
                        reach, mark = f'TCP connected in {(time.monotonic()-start)*1000:.1f} ms (handshake only)', '✓'
                except OSError as exc:
                    issues.append(f"peer {peer}:{d['port']} TCP unreachable ({exc})")
                    reach = ''
        elif proto == 'ipip':
            try:
                if subprocess.run(['ping', '-c1', '-W2', peer], capture_output=True, timeout=3).returncode == 0:
                    reach, mark = 'Peer replied to ICMP', '✓'
                else:
                    reach = 'No ICMP reply; check route or ICMP filtering'
            except (OSError, subprocess.TimeoutExpired):
                reach = 'ICMP check unavailable'
        invocation = subprocess.run(['systemctl', 'show', '-p', 'InvocationID', '--value', unit], capture_output=True, text=True, check=False).stdout.strip()
        logs = ''
        if invocation and invocation != '0' * 32:
            logs = subprocess.run(['journalctl', '-u', unit, f'_SYSTEMD_INVOCATION_ID={invocation}', '-n', '40', '--no-pager'], capture_output=True, text=True, check=False).stdout or ''
        errors = ('fatal', 'panic', 'permission denied', 'address already in use',
                  'connection refused', 'connection reset', 'no route to host', 'network is unreachable',
                  'authentication failed', 'handshake failed', 'certificate has expired', 'i/o timeout', 'timed out')
        hint = next((msg for line in reversed(logs.splitlines()) for msg in errors if msg in line.lower()), None)
        checks = forward_checks(d, side_for(d, role)) if d.get('maps') else []
        watched, detail = watch_status(tname)
        if watched is False:
            issues.append('Watchdog: ' + detail)
        failures = sum(result == 'FAILED' for result, _ in checks)
        if issues or failures:
            status_str = 'FAILED' if issues or failures == len(checks) else 'ISSUES FOUND'
            overall_ok = False
        elif checks and all(result == 'RESPONSE' for result, _ in checks):
            status_str = 'RESPONSE'
        else:
            status_str = 'UNVERIFIED'
        print(f"\n[{status_str}] Tunnel: {tname} ({d['profile']}, {direction}, {role})")
        if watched is not False:
            row('Watchdog', detail, '✓' if watched else '·')
        if detailed:
            pr = unit_props(unit)
            row('Service', f"{unit}: {state or 'unknown'}/{pr.get('SubState','?')}", '✓' if state == 'active' else '·')
            row('Since', pr.get('ActiveEnterTimestamp') or 'unknown')
            row('PID / Restarts', f"{pr.get('MainPID','?')} / {pr.get('NRestarts','?')}")
            mem, cpu = pr.get('MemoryCurrent',''), pr.get('CPUUsageNSec','')
            row('RAM / CPU time', (f'{int(mem)/1048576:.1f} MiB' if mem.isdigit() else '?') + ' / ' +
                (f'{int(cpu)/1e9:.2f} s' if cpu.isdigit() else '?'))
            row('Open file limit', pr.get('LimitNOFILE') or 'unknown')
            row('Engine / Pool', f"{PROFILES[d['profile']]['engine']} / {d.get('pool','?')}")
            if d.get('tune'):
                row('Profile policy', d['tune'] + ': ' + policy_label(d))
            row('Local side', f'{side} | {role} | {direction}')
            row('Peer', endpoint(peer, d['port']))
            row('Carrier', d['carrier'] if d['carrier'] == 'none' else f"{d['carrier']} ({dev})")
            if separate_adapter:
                row('Adapter', f'{au}: {astate}', '✓' if astate == 'active' else '·')
            row('Secret length', f'{size} characters (local only)', '✓' if size >= 16 else '·')
            ports = {d['port']} if role == 'server' and proto in ('tcp','udp') else set()
            for m in d.get('maps', []):
                if side == 'iran':
                    ports.add(m['entry'])
                row('Forward', f"{endpoint(d['entry_bind'],m['entry'])} to {endpoint(d['target'],m['target'])} ({m['network']})")
            risky = sorted(p for p in ports if overlaps(p))
            if ss_out is not None:
                udp_ports = {int(cols[4].rsplit(':', 1)[-1]) for cols in map(str.split, ss_out.splitlines())
                             if len(cols) >= 5 and cols[0] == 'udp' and cols[4].rsplit(':', 1)[-1].isdigit()}
                for m in d.get('maps', []):
                    if m['network'] not in ('udp', 'both'):
                        continue
                    local = side == 'iran'
                    if not local and d['target'] not in ('127.0.0.1', '::1'):
                        continue
                    port = m['entry' if local else 'target']
                    bound = port in udp_ports
                    row('Local UDP socket', f'{port}: ' + ('bound on host' if bound else 'no listener seen'),
                        '✓' if bound else '!', '' if bound else 'Check the UDP mapping and local service.')
            if risky:
                row('Port overlap', ', '.join(map(str, risky)), '!', 'Consider reserving these listener ports in ip_local_reserved_ports.')
        if reach:
            row('Reachability', reach, mark)
        for result, detail in checks:
            row('Forward / ' + result, detail, {'FAILED':'✗','UNVERIFIED':'!','RESPONSE':'✓'}[result],
                'Check the target service and mapped port.' if result == 'FAILED' else '')
        if hint:
            row('Recent log clue', hint + ' (may be historical)', '!',
                'Compare credentials on both ends.' if 'authentication' in hint else 'Check Logs for the event time and context.')
        for iss in issues:
            tip = 'Check the listener, peer address, route and firewall.' if 'unreachable' in iss else (
                'Check port conflicts and the engine configuration.' if 'not listening' in iss else
                'Check the interface and route.' if 'interface' in iss else 'Review Logs and service configuration before restarting.')
            row('Problem', iss, '✗', tip)
        for fx in fixes:
            row('Repair', fx)
    if detailed:
        divider('Summary')
        print(f"  {counts['✓']} passed | {counts['!']} warnings | {counts['✗']} problems")
        if counts['✗']:
            print('  Resolve the red items and run Health Check again.')
        elif counts['!']:
            print('  Review warnings. Unverified paths need an application test.')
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
    previous_profile = d['profile']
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
            d.pop('local_bbr3', None)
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
    if d['profile'] != previous_profile:
        d.pop('framed_udp', None)
        if d['profile'] == 'gost-relay-tls' and any(m['network'] != 'tcp' for m in d['maps']):
            d['framed_udp'] = True
    if not bbr_eligible(d):
        d.pop('local_bbr3', None)
    validate(d)
    if args is not None and getattr(args, 'dry_run', False):
        print(setup_link(d))
        return
    print(f"Applying {d['profile']} to {name}; waiting for service restart...", flush=True)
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
        print(f"Saved locally: {name} ({d['profile']}). Check the peer configuration.", flush=True)
        show(d, role, include_link=False)

def restart_all():
    root_required()
    items = all_tunnels()
    if not items:
        print('No tunnels configured.')
        return
    failed = []
    for d in items:
        try:
            manage('restart', d['name'])
        except (RuntimeError, OSError, subprocess.TimeoutExpired) as exc:
            failed.append(d['name'])
            print(f"{d['name']}: {exc}")
    if failed:
        raise RuntimeError('Restart failed: ' + ', '.join(failed))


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


def supported_cc(name):
    try:
        with socket.socket() as sock:
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_CONGESTION, name.encode())
            return sock.getsockopt(socket.IPPROTO_TCP, socket.TCP_CONGESTION, 32).rstrip(b'\0') == name.encode()
    except (OSError, AttributeError):
        return False


def policy(d):
    goal = d.get('tune')
    if not goal:
        return {}
    p = PROFILES[d['profile']]
    engine, tr = p['engine'], p.get('transport')
    t = tune(d)
    fast = goal in ('ultra-speed', 'balance-speed')
    interval = {'gaming': 10, 'balance': 30, 'balance-speed': 20, 'ultra-speed': 15}[goal]
    if engine in ('native', 'spoof'):
        return dict(txqueuelen={'gaming': 512, 'balance': 1024, 'balance-speed': 4096, 'ultra-speed': 10000}[goal])
    if engine == 'split-xhttp':
        return dict(max_streams=128 * max(1, t['mux'] // 2))
    if tr == 'tun':
        return dict(heartbeat_sec=interval, idle_timeout_sec=max(90, interval * 4))
    if bbr_eligible(d):
        names = ('bbr', 'cubic') if fast else ('cubic', 'bbr')
        cc = (bbr3_name() if fast else None) or next((n for n in names if supported_cc(n)), None)
        settings = dict(congestion=cc or 'default')
        settings['keepalive'] = interval
        return settings
    if engine == 'tuntunnel-core':
        return dict(keepalive=interval)
    if engine == 'kariz':
        return dict(profile={'gaming':'gaming', 'ultra-speed':'ultraspeed'}.get(goal, 'balanced'),
                    buffer_size=max(8192, t['mux'] * 4096))
    if engine == 'rathole':
        return dict(nodelay=True, keepalive_secs=interval, keepalive_interval=5)
    if engine == 'gost':
        if tr == 'relay+kcp':
            return {'kcp.sndwnd': t['window'], 'kcp.rcvwnd': t['window']}
        if tr == 'relay+quic':
            return dict(keepAlive=True, ttl=f'{interval}s')
        return {'connectTimeout': f'{interval}s', 'mux.maxStreamBuffer': max(524288, t['mux'] * 131072)}
    if engine == 'sing-box':
        if tr == 'tuic':
            return dict(congestion_control='bbr' if fast else 'cubic', heartbeat=f'{interval}s')
        if tr == 'hysteria2':
            return dict(connect_timeout=f'{interval}s')
        return dict(tcp_keep_alive=f'{interval}s')
    if engine == 'backpack':
        return dict(mux_con=t['mux'], mux_streambuffer=max(524288, t['mux'] * 131072))
    if engine == 'xray' and tr == 'kcp':
        return dict(tti=t['tick'])
    return {}


def policy_label(d):
    params = policy(d)
    p = PROFILES[d['profile']]
    t = tune(d)
    if t and (p.get('mux') or p.get('transport') == 'shadowtls'):
        params['mux'] = t['mux']
    if t and p['engine'] == 'backpack' and p['transport'] in ('kcp', 'pck', 'xdi'):
        params.update(window=t['window'], fec=t['fec'], tick=t['tick'])
    if t and p.get('transport') == 'quantum':
        params.update(frame=t['quantum_size'], flush_ms=t['quantum_flush_ms'])
    return ', '.join(f'{k}={v}' for k,v in params.items())


def optimize_tunnel_wizard(tname, matched=None):
    d = load(tname)
    tested = next((ns for pid, ns, _ in matched[1]
                   if pid == d['profile'] and (ns.direction or profile_direction(pid)) == direction_for(d)), None) if matched else None
    default_tune = (tested.tune if tested else None) or d.get('tune') or 'balance-speed'
    options = [(key, key.replace('-', ' ').title() + ' | ' + policy_label(dict(d, tune=key))) for key in TUNES]
    goal = choose(f"Optimize '{tname}' ({d['profile']}) — Select Profile", options, default=default_tune)
    measured = tested and tested.tune == goal
    best_pool = max(d.get('pool', 48), tested.pool) if measured else d.get('pool', 48)
    print('Benchmark-tested base; local settings not measured.' if measured else 'Preset; not a measured result.')
    print('Use the same profile at both ends. TCP congestion control depends on each host.')
    if not confirm_tunnel_change(d, f"Apply {goal} to '{tname}'"):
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
                ('logs', 'Logs (live, Ctrl+C to return)'),
                ('status', 'Status (Service & Forwarding)'),
                ('health', 'Health Check (Diagnostics)'),
                ('delete', 'Delete Tunnel'),
            ]
            if not (UNITS / watch_unit(tname)).exists():
                opts.insert(-1, ('watch-enable', 'Enable watchdog (run on both hosts)'))
            act = choose(f"Tunnel: {tname} [{d['profile']} | {d.get('direction','direct')} | service: {st}]", opts)
            if act == 'info':
                show(d, d.get('role', 'server'), status=st, include_link=False)
            elif act == 'watch-enable':
                if prompt('Restart this tunnel and enable checks? Enable on both hosts. [y/N]', 'n').lower() in ('y', 'yes'):
                    manage(act, tname)
            elif act == 'status':
                status_table(tname)
            elif act == 'health':
                health_check(tname)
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
                ('health', 'Health Check (All Tunnels)'),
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
            elif act == 'health':
                health_check()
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
            update_label += f' {C_RED}(New version available: {latest}){C_RST} {B_SOFT}(installed: v{VERSION}){C_RST}'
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
        status_table(probe=False)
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
    if action == 'watch-run':
        root_required()
        watch_run(d)
    elif action == 'watch-enable':
        root_required()
        if not (UNITS / watch_unit(name)).exists():
            print('Enable the watchdog on both hosts; mismatched versions cannot verify the path.')
            edit_tunnel(name, argparse.Namespace(restart_hours=d.get('restart_hours', 0), dry_run=False, watch=True))
    elif action == 'code':
        if side_for(d, d.get('role', 'server')) == 'iran':
            print(setup_link(d))
        else:
            print('Setup link is issued on the Iran server only.')
    elif action == 'status':
        status_table(d['name'])
    elif action == 'test':
        link_test(d['name'])
    elif action == 'logs':
        print('Showing full live logs (press Ctrl+C to return)...', flush=True)
        try:
            subprocess.run(['journalctl', '-u', unit_name(d['name']), '-n', 'all', '-f', '--no-pager'], check=False)
        except KeyboardInterrupt:
            print()
    elif action in ('start', 'restart', 'stop'):
        root_required()
        if action == 'stop' and (UNITS/watch_unit(name)).exists():
            run(['systemctl','stop',watch_unit(name)])
        units = [unit_name(d['name'])]
        adapter = unit_name(d['name'], adapter=True)
        if (UNITS / adapter).exists():
            units.append(adapter)
        run(['systemctl', action, *units])
        if action != 'stop':
            if (UNITS / watch_unit(name)).exists():
                run(['systemctl', 'start', watch_unit(name)])
            for unit in units:
                run(['systemctl', 'is-active', '--quiet', unit])
            status_table(d['name'])
        else:
            print(f"Tunnel {d['name']} stopped.")
    elif action == 'remove':
        root_required()
        backup = ROOT / 'backups' / (d['name'] + '-' + datetime.datetime.now().strftime('%Y%m%d-%H%M%S-%f'))
        backup.parent.mkdir(parents=True, exist_ok=True)
        copy_tunnel(ROOT / 'tunnels' / d['name'], backup)
        units = [u for u in (watch_unit(name), unit_name(name, adapter=True), unit_name(name), unit_name(name, link=True)) if (UNITS / u).exists()]
        for u in units:
            shutil.copy2(UNITS / u, backup / u)
        for u in units:
            run(['systemctl', 'disable', '--now', u])
        for u in units:
            (UNITS / u).unlink()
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
    c.add_argument('--tune', choices=list(TUNES), default='balance-speed', help='Transport profile (default: balance-speed)')
    c.add_argument('--restart-hours', type=int, default=0, help='Auto-restart interval in hours applied on dialing side (0 = off, 1-168)')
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
    for name in ('logs', 'start', 'restart', 'stop', 'remove', 'code', 'test', 'watch-run', 'watch-enable'):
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
