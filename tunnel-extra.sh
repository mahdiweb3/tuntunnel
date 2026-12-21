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

VERSION = '3.5.7.4'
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


def ensure_monitor(d, *, starting=False):
    name = d['name']
    service = UNITS / unit_name(name)
    watch = watch_unit(name)
    if not service.is_file():
        return
    text = service.read_text()
    missing = not (UNITS / watch).is_file()
    changes = []
    if not any(watch in line.split('=', 1)[1].split() for line in text.splitlines() if line.startswith('Wants=')):
        changes.append(f'[Unit]\nWants={watch}')
    if PROFILES[d['profile']]['engine'] != 'native' and 'IPAccounting=yes' not in text.splitlines():
        changes.append('[Service]\nIPAccounting=yes')
    if missing:
        # Legacy bundles lack probe mappings. Avoid reconnect loops until the next config apply.
        install_watch(d, passive=not l3_watch(d))
    if changes:
        backup = ROOT / 'backups' / 'pre-monitor' / service.name
        if not backup.exists():
            write(backup, text)
        write(service, text.rstrip() + '\n' + '\n'.join(changes) + '\n', 0o644)
    if missing or changes:
        run(['systemctl', 'daemon-reload'])
    if not starting and unit_props(service.name).get('ActiveState') == 'active':
        if changes and not missing:
            run(['systemctl', 'restart', watch])
        elif unit_props(watch).get('ActiveState') != 'active':
            run(['systemctl', 'start', watch])


def sync_monitors():
    if os.geteuid() != 0:
        return
    for d in all_tunnels():
        try:
            ensure_monitor(d)
        except (RuntimeError, ValueError, OSError, KeyError, subprocess.TimeoutExpired) as exc:
            print(f"Monitoring {d['name']}: {exc}", file=sys.stderr)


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


def install_watch(d, *, passive=False):
    name = d['name']
    write(UNITS / watch_unit(name), f"""[Unit]
Description=TunTunnel data path watchdog {name}
After={unit_name(name)}
StartLimitIntervalSec=0

[Service]
{"Environment=TT_TRAFFIC_ONLY=1" if passive else ""}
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
        if os.environ.get('TT_TRAFFIC_ONLY') == '1':
            sample = traffic_sample(d, unit_props(unit), sample, time.monotonic())
            write(path, json.dumps(dict(checked=int(time.time()), ok=None, traffic=sample,
                                        analysis='traffic only', scope='legacy service')))
            time.sleep(25)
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


def parse_saved_setups(text):
    """Read current and legacy setup commands without executing shell text."""
    out = []
    parser_ = parser()
    for ln in (text or '').splitlines():
        s = ln.strip().removeprefix('Tested: ')
        if s.startswith('tuntunnel create '):
            try:
                argv = shlex.split(s)[2:]
                allowed = {'--side', '--profile', '--iran-ip', '--abroad-ip', '--maps', '--tune', '--pool', '--direction'}
                if argv and argv[-1] == '-y':
                    argv.pop()
                if len(argv) % 2 or not set(argv[::2]) <= allowed:
                    continue
                ns = parser_.parse_args(['create', *argv])
                if ns.side != 'iran' or not ns.profile or not ns.iran_ip or not ns.abroad_ip:
                    continue
            except (ValueError, SystemExit):
                continue
            out.append((ns.profile, ns, s))

    return out


def configure_from_benchmark(text):
    """Use the displayed row number, including partial results and legacy Tested entries."""
    setups = parse_saved_setups(text)
    table = re.findall(r'^│\s*([0-9]+)\s*│\s*([^│]+?)\s*│', text, re.M)
    if table:
        if any(int(number) != i for i, (number, _) in enumerate(table, 1)):
            raise ValueError('Invalid benchmark row numbering.')
        by_profile = {pid: (pid, ns, cmd) for pid, ns, cmd in setups}
        setups = [by_profile.get(pid) for _, pid in table]
    if not any(setups):
        try:
            menu_input('[0] Back to Benchmark Menu (Enter): ')
        except (EOFError, KeyboardInterrupt):
            pass
        return
    ips = local_ips()
    pair = next(item[1] for item in setups if item)
    iran, abroad = valid_ip(pair.iran_ip), valid_ip(pair.abroad_ip)
    if any((valid_ip(ns.iran_ip), valid_ip(ns.abroad_ip)) != (iran, abroad) for _, ns, _ in filter(None, setups)):
        raise ValueError('Mixed server pairs in benchmark report.')
    if (iran in ips) == (abroad in ips):
        raise ValueError('Cannot identify local benchmark endpoint. Check the selected IPs on both hosts.')
    if abroad in ips:
        print(f'Foreign host {abroad} | Iran: {iran}')
        try:
            code = menu_input('Select a row on Iran, then paste its setup link here | [0] Back: ').strip()
        except EOFError:
            return
        if code.lower() in ('', '0', 'b', 'back'):
            return
        data = decode_code(code)
        if (valid_ip(data['iran_ip']), valid_ip(data['abroad_ip'])) != (iran, abroad):
            raise ValueError('Setup link does not match this benchmark pair.')
        join(argparse.Namespace(code=code, side='abroad', role='auto', name=None, dry_run=False, yes=False))
        return
    while True:
        try:
            pick = menu_input(f'Quick Setup | Transport # [1-{len(setups)}] | [0] Back: ').strip()
        except (KeyboardInterrupt, EOFError):
            return
        if pick.lower() in ('0', 'b', 'back'):
            return
        if pick.isdecimal() and len(pick) <= len(str(len(setups))) and 1 <= int(pick) <= len(setups):
            if setups[int(pick) - 1]:
                break
            print('Missing setup data for this row. Run a new benchmark.')
            continue
        print('Enter a transport number from the final table.')
    pid, ns, _ = setups[int(pick) - 1]
    print(f'#{pick} {pid} | {ns.direction or profile_direction(pid)} | {ns.tune} | pool {ns.pool}')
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
                ('ips', f"Server IPs ({d['iran_ip']} <-> {d['abroad_ip']})"),
                ('pool', f"Connection Pool ({d.get('pool', 48)})"),
            ]
            if non_native and cur_net != 'udp':
                e_opts.append(('pp', f"Proxy Protocol ({d.get('proxy_protocol', 'off')})"))
            if non_native and d.get('role') == 'client':
                e_opts.append(('restart_hours', f"Auto-Restart ({int(d.get('restart_hours') or 0)}h)"))
            e_opts.append(('save', 'Save & Apply Changes' + (' *' if d != original else '')))
            e_opts += [
                ('start', 'Start Service'), ('stop', 'Stop Service'), ('restart', 'Restart Service'),
            ]
            try:
                field = choose(f"Edit Tunnel: {name}", e_opts, exit_label='Cancel')
            except Back:
                return
            try:
                if field in ('start', 'stop', 'restart'):
                    if d != original:
                        print('Service actions use saved settings. Pending changes are not applied.')
                    manage(field, name)
                    continue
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
            setups = [item for item in parse_saved_setups(body)
                      if pair((item[1].iran_ip, item[1].abroad_ip)) == expected]
        except (OSError, ValueError):
            continue
        if purpose == 'optimize':
            setups = [item for item in setups if item[0] == d['profile']
                      and (item[1].direction or profile_direction(item[0])) == direction_for(d)]
        elif purpose == 'switch':
            setups = compatible_transports(d, setups)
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
                ('edit', 'Edit Tunnel (Settings & Service)'),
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
                ('logs', 'Logs (live, Ctrl+C to return)'),
                ('health', 'Health Check (Diagnostics)'),
                ('status', 'Status (Service & Forwarding)'),
                ('delete', 'Delete Tunnel'),
            ]
            act = choose(f"Tunnel: {tname} [{d['profile']} | {d.get('direction','direct')} | service: {st}]", opts)
            if act == 'info':
                show(d, d.get('role', 'server'), status=st, include_link=False)
            elif act == 'logs':
                manage('logs', tname)
            elif act == 'health':
                health_check(tname)
            elif act == 'status':
                status_table(tname)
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
                ('metrics', 'Tunnel Metrics & Traffic Analysis (RX/TX, health, recovery)'),
                ('restart_all', 'Restart All (Every tunnel at once)'),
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
            elif act == 'health':
                health_check()
            elif act == 'metrics':
                tunnel_metrics()
            elif act == 'restart_all':
                restart_all()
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
    sync_monitors()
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
    sync_monitors()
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
        if action == 'stop':
            if (UNITS / watch_unit(name)).exists():
                run(['systemctl', 'stop', watch_unit(name)])
        else:
            ensure_monitor(d, starting=True)
        units = [unit_name(d['name'])]
        adapter = unit_name(d['name'], adapter=True)
        if (UNITS / adapter).exists():
            units.append(adapter)
        run(['systemctl', action, *units])
        if action != 'stop':
            if (UNITS / watch_unit(name)).exists():
                run(['systemctl', 'start', watch_unit(name)])
                run(['systemctl', 'is-active', '--quiet', watch_unit(name)])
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
    for name in ('logs', 'start', 'restart', 'stop', 'remove', 'code', 'test', 'watch-run'):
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
