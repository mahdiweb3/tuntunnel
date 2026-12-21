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
import contextlib
import fcntl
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

VERSION = '3.5.7.3'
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
QUICK_PINS = ('0721d9d9e3d0f84614457c7f64458fa7f9f9b811f31eb4dbfa6dd86fba17deb6', '5b2f41164a73ad2cad9734914fcf99ddbc10d3e7c0c9752f8b3e16e2e889d540')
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


def needs_monitor(name, d):
    service = UNITS / unit_name(name)
    return not (UNITS / watch_unit(name)).exists() or (
        PROFILES[d['profile']]['engine'] != 'native' and service.is_file()
        and 'IPAccounting=yes' not in service.read_text().splitlines())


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
        if 'traffic' in data:
            return data['ok'], f"{data['scope']} {age}s ago | {traffic_text(data)}"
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
    for helper in units:
        if helper != unit and unit_props(helper).get('ActiveState') == 'failed':
            run(['systemctl','--no-block','start',helper])
    run(['systemctl','--no-block','try-restart',*units])
    return retries+1, now+delay


def traffic_sample(d, props, prev, now):
    sample = dict(at=now, source=props.get('InvocationID'), rx=None, tx=None)
    try:
        if PROFILES[d['profile']]['engine'] == 'native':
            base = Path('/sys/class/net') / device(d)
            sample['source'] = (base / 'ifindex').read_text().strip()
            counts = [int((base / 'statistics' / key).read_text()) for key in ('rx_bytes','tx_bytes')]
        else:
            counts = [int(props[key]) for key in ('IPIngressBytes','IPEgressBytes')]
    except (KeyError, OSError, ValueError, TypeError):
        return sample
    sample['bytes'] = counts
    if prev and prev.get('bytes') and sample['source'] == prev['source'] and now > prev['at']:
        delta = [a-b for a,b in zip(counts,prev['bytes'])]
        if min(delta) >= 0:
            sample['rx'], sample['tx'] = [round(n*8e-6/(now-prev['at']),4) for n in delta]
    return sample


def traffic_text(data):
    stat = data.get('traffic') or {}
    speed = 'RX/TX pending or unavailable' if stat.get('rx') is None else f"RX {stat['rx']} TX {stat['tx']} Mbps"
    probe = f" | probe {data['probe_ms']} ms" if data.get('probe_ms') is not None else ''
    return f"{speed}{probe} | {data.get('analysis','waiting')} | missed {data.get('misses',0)} | retries {data.get('retries',0)}"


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
    last = sample = baseline = None
    slow = healthy = 0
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
        started = time.monotonic()
        if entry:
            ok = watch_probe(d)
        elif split:
            ok = watch_probe(d,exit_only=True)
        else:
            ok = seen.wait(35)
            seen.clear()
        now = time.monotonic()
        props = unit_props(unit)
        if props.get('ActiveState')!='active':
            continue
        sample = traffic_sample(d, props, sample, now)
        latency = round((now-started)*1000,1) if ok and (entry or split) else None
        if ok:
            failures = 0
            healthy += 1
            if healthy >= 3:
                retries = next_retry = 0
            if latency is not None:
                if baseline is not None and latency > max(150, baseline*3):
                    slow += 1
                else:
                    slow = 0
                baseline = latency if baseline is None else baseline*.9 + latency*.1
            label = 'high latency' if slow >= 3 else 'verified'
            if sample['rx'] == sample['tx'] == 0:
                label = 'idle, verified'
        else:
            healthy = slow = 0
            failures += 1
            flowing = any((sample[key] or 0) >= .01 for key in ('rx','tx'))
            label = 'probe failed, traffic present' if flowing else 'no verified reply'
            before = retries
            # Allow extra probes before interrupting an active transfer.
            if not flowing or (failures >= 6 and min(sample['rx'], sample['tx']) < .01):
                retries,next_retry = watch_action(d,failures,retries,next_retry,now)
            if retries > before:
                label = 'reconnect requested'
            elif now < next_retry:
                label = 'awaiting recovery'
        if label != last:
            print(f'{unit}: {label}',flush=True)
            last = label
        write(path,json.dumps(dict(checked=int(time.time()),ok=ok,misses=failures,retries=retries,
                                   traffic=sample,analysis=label,probe_ms=latency,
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
IPAccounting=yes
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
            menu_input('[0] Back to Benchmark Menu (Enter): ')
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
        print(f'Foreign host {abroad} | Iran: {iran}')
        try:
            code = menu_input('Iran setup link | [0] Back: ').strip()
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
    try:
        pick = choose('Quick-Setup Top Transport (Iran server)', opts, exit_label='Back to Benchmark Menu')
    except Back:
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
        ['systemctl', 'show', unit, '-p', 'ActiveState,SubState,ActiveEnterTimestamp,MainPID,MemoryCurrent,CPUUsageNSec,NRestarts,LimitNOFILE,ControlGroup,InvocationID,IPIngressBytes,IPEgressBytes'],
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
    sockets = subprocess.run(['ss', '-Hntup', 'state', 'established'], capture_output=True, text=True, check=False)
    owners = [set(re.findall(r'pid=(\d+),', line)) for line in sockets.stdout.splitlines()]
    print(f"{'NAME':14} {'PROFILE':17} {'PID':8} {'MEM(MB)':9} {'CPU(s)':9} {'CONNS':7} {'RESTARTS':9} {'CARRIER RX/TX'}")
    print('-' * 98)
    for d in items:
        unit = unit_name(d['name'])
        pr = unit_props(unit)
        pid = pr.get('MainPID', '0')
        mem_b = int(pr.get('MemoryCurrent') or 0) if (pr.get('MemoryCurrent') or '').isdigit() else 0
        cpu_ns = int(pr.get('CPUUsageNSec') or 0) if (pr.get('CPUUsageNSec') or '').isdigit() else 0
        restarts = pr.get('NRestarts', '0')
        pids = set()
        for service in (unit, unit_name(d['name'], adapter=True)):
            if service != unit and not (UNITS / service).exists():
                continue
            props = pr if service == unit else unit_props(service)
            if props.get('MainPID', '0') != '0':
                pids.add(props['MainPID'])
                group = props.get('ControlGroup', '')
                if group.startswith('/') and group != '/':
                    try:
                        pids.update((Path('/sys/fs/cgroup') / group.lstrip('/') / 'cgroup.procs').read_text().split())
                    except OSError:
                        pass
        conns = sum(bool(pids & used) for used in owners) if sockets.returncode == 0 and not os.geteuid() else '-'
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
        print('  Traffic monitor:', watch_status(d['name'])[1])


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
            if non_native and d.get('role') == 'client':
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
        binary = stage_bundle(d, role, staged)
        tune_host = getattr(args, 'tune_host', False)
        with network_update(d['tune']) if tune_host else contextlib.nullcontext():
            install(d, role, staged, binary)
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
        if tmr.exists():
            run(['systemctl', 'disable', '--now', tmr.name])
        tmr.unlink(missing_ok=True)
        svc.unlink(missing_ok=True)
        run(['systemctl', 'daemon-reload'])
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
OnActiveSec={int(hours)}h
OnUnitActiveSec={int(hours)}h

[Install]
WantedBy=timers.target
""", 0o644)
    run(['systemctl', 'daemon-reload'])
    run(['systemctl', 'enable', tmr.name])
    run(['systemctl', 'restart', tmr.name])
    run(['systemctl', 'is-active', '--quiet', tmr.name])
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


NET_CONF = Path('/etc/sysctl.d/99-tuntunnel.conf')


def read_net(key):
    return ' '.join((Path('/proc/sys') / key.replace('.', '/')).read_text().split())


def network_plan(goal):
    mib, queue, low = {'gaming': (16, 4096, 16), 'balance': (16, 4096, 64),
                       'balance-speed': (32, 8192, 128), 'ultra-speed': (64, 16384, 256)}[goal]
    size = mib << 20
    plan = {'net.ipv4.tcp_notsent_lowat': str(low << 10), 'net.ipv4.tcp_window_scaling': '1',
            'net.ipv4.tcp_moderate_rcvbuf': '1', 'net.ipv4.tcp_sack': '1'}
    available = read_net('net.ipv4.tcp_available_congestion_control').split()
    order = ('bbr3', 'bbr', 'cubic') if mib > 16 else ('cubic', 'bbr')
    plan['net.ipv4.tcp_congestion_control'] = next((v for v in order if v in available), read_net('net.ipv4.tcp_congestion_control'))
    floors = {'net.core.somaxconn': queue, 'net.core.netdev_max_backlog': queue,
              'net.ipv4.tcp_max_syn_backlog': queue, 'net.ipv4.tcp_mtu_probing': 1}
    for side in ('r', 'w'):
        floors[f'net.core.{side}mem_max'] = size
        floors[f'net.ipv4.tcp_{side}mem'] = size
        floors[f'net.ipv4.udp_{side}mem_min'] = 16384
    for key, floor in floors.items():
        try:
            parts = read_net(key).split()
        except FileNotFoundError:
            print('Unavailable:', key)
            continue
        parts[-1] = str(max(int(parts[-1]), floor))
        plan[key] = ' '.join(parts)
    return plan


@contextlib.contextmanager
def network_update(goal):
    root_required()
    backup = ROOT / 'backups/network-original.conf'
    backup.parent.mkdir(parents=True, exist_ok=True)
    with (ROOT / 'network.lock').open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        plan = network_plan(goal)
        old = {k: read_net(k) for k in plan}
        prior = NET_CONF.read_text() if NET_CONF.exists() else None
        if prior is not None and not prior.startswith('# TunTunnel: '):
            raise RuntimeError(f'Unmanaged file: {NET_CONF}')
        def config(values):
            return ''.join(f'{k} = {v}\n' for k, v in values.items())
        if not backup.exists():
            write(backup, config(old))
        changed = []
        try:
            for k, v in plan.items():
                if old[k] != v:
                    run(['sysctl', '-qw', f'{k}={v}'])
                    changed.append(k)
                if read_net(k) != v:
                    raise RuntimeError(f'Network setting did not apply: {k}')
            write(NET_CONF, f'# TunTunnel: {goal}\n' + config(plan), 0o644)
            yield
        except BaseException:
            for k in reversed(changed):
                if run(['sysctl', '-qw', f'{k}={old[k]}'], check=False).returncode:
                    print(f'Rollback failed: {k}; see {backup}', file=sys.stderr)
            if prior is None:
                NET_CONF.unlink(missing_ok=True)
            else:
                write(NET_CONF, prior, 0o644)
            raise
        print(f'Network verified: {goal}, {len(plan)} settings. Original: {backup}')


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
    print('Persistent network settings affect ALL services on this host. Run separately on the peer.')
    for key, value in network_plan(goal).items():
        previous = read_net(key)
        if previous != value:
            print(f'  {key}: {previous} => {value}')
    if not confirm_tunnel_change(d, f"Apply {goal} to '{tname}' and this host's network"):
        return
    edit_tunnel(tname, argparse.Namespace(tune=goal, pool=best_pool, tune_host=True, dry_run=False))


def confirm_tunnel_change(d, message):
    return prompt(f'{message}? Restarts the local tunnel. Match settings on the peer. [y/N]', 'n').lower() in ('y', 'yes')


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
            if PROFILES[d['profile']]['engine'] != 'native' and d.get('role') == 'client':
                opts.append(('auto_restart', f"Auto-Restart ({d.get('restart_hours', 0)}h)"))
            opts += [
                ('logs', 'Logs (live, Ctrl+C to return)'),
                ('status', 'Status (Service & Forwarding)'),
                ('health', 'Health Check (Diagnostics)'),
                ('delete', 'Delete Tunnel'),
            ]
            if needs_monitor(tname, d):
                opts.insert(-1, ('watch-enable', 'Enable traffic analysis & watchdog (both hosts)'))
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
        except (RuntimeError, ValueError, OSError, subprocess.TimeoutExpired) as exc:
            print(f'  {C_RED}Error: {exc}{C_RST}')
            return


def manage_tunnels_wizard():
    while True:
        try:
            act = choose('Manage Tunnels', [
                ('tunnels', 'Manage Tunnels (Info, Edit, Optimize, Service)'),
                ('optimize', 'Optimize Tunnel (Apply best parameters)'),
                ('status', 'Status (Live tunnel table)'),
                ('metrics', 'Tunnel Metrics & Traffic Analysis (RX/TX, health, recovery)'),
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
        except (RuntimeError, ValueError, OSError, subprocess.TimeoutExpired) as exc:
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
    managed_net = NET_CONF.exists() and NET_CONF.read_text().startswith('# TunTunnel: ')
    backup_dir = Path('/var/backups/tuntunnel')
    backup_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    backup = backup_dir / ('tuntunnel-' + datetime.datetime.now().strftime('%Y%m%d-%H%M%S-%f') + '.tar.gz')
    # Backup must succeed before stopping services or deleting anything.
    with os.fdopen(os.open(backup, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), 'wb') as stream:
        with tarfile.open(fileobj=stream, mode='w:gz') as archive:
            if managed_net:
                archive.add(NET_CONF, arcname=str(NET_CONF).lstrip('/'))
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
    if managed_net:
        NET_CONF.unlink()
        print('Network profile removed. Runtime settings remain until reboot.')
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
        if needs_monitor(name, d):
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
            drop = UNITS / (u + '.d')
            if drop.is_dir():
                shutil.move(str(drop), str(backup / drop.name))
            (UNITS / u).unlink()
        if d['carrier'] != 'none':
            link_action(d, d.get('role', 'server'), up=False)
        shutil.rmtree(ROOT / 'tunnels' / d['name'])
        run(['systemctl', 'daemon-reload'])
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
