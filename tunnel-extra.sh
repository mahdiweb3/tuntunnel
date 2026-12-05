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
from urllib.parse import urlsplit
import uuid
import zipfile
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

VERSION = '2.8.2'
PROXY_PROTOCOLS = ('off', 'v1', 'v2')
SPOOF_TRANSPORTS = ('tcp', 'udp', 'icmp')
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

    # Compatibility: existing links and tunnel edits still resolve these engines.
    **{'backhaul-' + prefix + t: dict(engine='backhaul', transport=t, direction=direction)
       for prefix, direction in (('', 'reverse'), ('direct-', 'direct'))
       for t in ('tcp', 'tcpmux', 'ws', 'wsmux', 'wssmux')},
    # --- Kariz Native ---
    **{'kariz-' + prefix + t: dict(engine='kariz', transport=t, direction=direction)
       for prefix, direction in (('', 'direct'), ('reverse-', 'reverse'))
       for t in ('tcp', 'tcpmux', 'ws', 'wss')},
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
    **{'bp-direct-' + t: dict(engine='backpack', transport=t, direction='direct') for t in ('tcp', 'ws')},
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
    **{'bp-' + t: dict(engine='backpack', transport=t) for t in ('tcp', 'tcpmux', 'ws', 'wss', 'wssmux')},
    'bp-quic': dict(engine='backpack', transport='quic', udp=True),
    'faketcp-aes': dict(engine='backpack', transport='pck', raw=True),
    'faketcp-pck': dict(engine='backpack', transport='pck', raw=True),
    'kcp-aes': dict(engine='backpack', transport='kcp', udp=True),
    'icmp-aes': dict(engine='backpack', transport='xdi', raw=True),


    'native-ipip': dict(engine='native', transport='ipip', direction='direct'),
    'spoof-wg': dict(engine='spoof', transport='spoof-wg', raw=True, direction='direct'),
    **{'tt-' + t: dict(engine='tuntunnel-core', transport=t, direction='direct')
       for t in ('tcp', 'tcpraw', 'tcpmux', 'ws', 'wss', 'wsmux', 'wssmux')},
    **{'tt-reverse-' + t: dict(engine='tuntunnel-core', transport=t, direction='reverse')
       for t in ('tcp', 'tcpraw', 'tcpmux', 'ws', 'wss', 'wsmux', 'wssmux')},
}
CREATE_PROFILES = {
    name: p for name, p in PROFILES.items()
    if not (p['engine'] in ('backhaul', 'backpack', 'kariz') and
            p['transport'] in ('tcp', 'tcpraw', 'tcpmux', 'ws', 'wsmux', 'wss', 'wssmux'))
}
GOST_DTLS_PIN = 'v3.2.6'  # gost 3.3.x DTLS dialer fails (pre-connected WriteTo); 3.2.6 verified
# reverse-only engines: direct mode = engine dialled Iran->abroad + tuntunnel-core reverse bridge on top
CORE_WRAPPED = ('backhaul', 'rathole', 'backpack')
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


def new_pair(name, profile, iran, abroad, tunnel_port, maps, carrier='none', subnet='10.203.88.0/30', direction=None, adapter_port=None, link_id=None, vxlan_port=4789, proxy_protocol='off', spoof_ips=None, spoof_send='tcp', spoof_recv='udp', spoof_port=443):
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
    secret = str(uuid.uuid4()) if engine == 'xray' else secrets.token_urlsafe(24)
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
    name_ok(str(d.get('name', '')))
    for key in ('iran_ip', 'abroad_ip', 'target', 'entry_bind'):
        ipaddress.ip_address(str(d.get(key, '')))
    port(d.get('port', 0), 'Tunnel port')
    port(d.get('adapter_port', d.get('port', 30443) + 1), 'Adapter port')
    port(d.get('vxlan_port', 4789), 'VXLAN port')
    if not 1 <= int(d.get('pool', 48)) <= 256:
        raise ValueError('Pool size must be between 1 and 256.')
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

    if p['engine'] in CORE_WRAPPED and direction_for(d) == 'direct' and any(m['network'] != 'tcp' for m in d['maps']):
        raise ValueError(f"{p['engine']} direct mode runs through tuntunnel-core and carries TCP mappings only.")
    if p['engine'] == 'native':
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
    if p['engine'] == 'backhaul' and any(m['network'] != 'tcp' for m in d['maps']):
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
    p = PROFILES.get(profile, {})
    return p.get('direction', 'reverse' if p.get('engine') in ('backpack', 'backhaul', 'rathole') else 'direct')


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
            outbound['multiplex'] = dict(enabled=True, protocol=p['mux'], max_connections=d['pool'],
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
            stream['kcpSettings'] = dict(mtu=1350, tti=20, uplinkCapacity=100, downlinkCapacity=100,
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
                           log_level='warn', nodelay=True, keepalive=60, mux_con=8, mux_version=2, mux_framesize=32768,
                           mux_recievebuffer=16777216, mux_streambuffer=1048576)
            else:
                cfg = dict(role='server', transport=transport, token=d['secret'], bind_addr=endpoint(listen, d['port']),
                           skip_optz=True, log_level='warn', nodelay=True, keepalive=60,
                           mux_con=8, mux_version=2, mux_framesize=32768, mux_recievebuffer=16777216, mux_streambuffer=1048576,
                           channel_size=2048, heartbeat=20, web_port=0)
        else:
            if role == 'server':
                cfg = dict(role='server', transport=transport, token=d['secret'], bind_addr=endpoint(listen, d['port']),
                           ports=mappings, accept_udp=has_udp, skip_optz=True, log_level='warn', nodelay=True, keepalive=60,
                           mux_con=8, mux_version=2, mux_framesize=32768, mux_recievebuffer=16777216, mux_streambuffer=1048576,
                           channel_size=2048, heartbeat=20, web_port=0)
            else:
                cfg = dict(role='client', transport=transport, token=d['secret'], remote_addr=endpoint(remote, d['port']),
                           connection_pool=max(1, min(d['pool'], 32)), retry_interval=1, dial_timeout=5, skip_optz=True,
                           log_level='warn', nodelay=True, keepalive=60, mux_con=8, mux_version=2, mux_framesize=32768,
                           mux_recievebuffer=16777216, mux_streambuffer=1048576)
            if transport == 'stealth':
                local_ip = abroad if direction == 'reverse' else iran
                cfg['local_addr'] = '127.0.0.1' if ipaddress.ip_address(remote).is_loopback else local_ip
        if transport in ('kcp', 'pck', 'xdi'):
            cfg.update(kcp_mtu=1200, kcp_interval=20, kcp_resend=2, kcp_nodelay=1, kcp_nocongestion=0,
                       kcp_sndwnd=2048, kcp_rcvwnd=2048, kcp_acknodelay=True, kcp_datashards=10, kcp_parityshards=3)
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
        pool = d.get('pool', 16) if 'mux' in tr else 0
        pp_kw = {'proxy_protocol': d['proxy_protocol']} if d.get('proxy_protocol', 'off') != 'off' else {}
        if d.get('cdn'):
            ws_path = cdn_url(d['cdn']).path
            if role == 'server':
                return dict(listen=endpoint('127.0.0.1', d['port']), connect=False, mode=direction,
                            transport='wsmux' if 'mux' in tr else 'ws', ws_path=ws_path,
                            pool=pool, token=token, maps=maps, **pp_kw)
            return dict(peer=endpoint(remote, d['port']), connect=True, mode=direction, transport=tr,
                        cdn=d['cdn'], ws_path=ws_path, pool=pool, token=token, maps=maps, **pp_kw)
        if role == 'server':
            cfg = dict(listen=endpoint(listen, d['port']), connect=False, mode=direction, transport=tr, pool=pool, token=token, maps=maps, **pp_kw)
            if tr in ('wss', 'wssmux'):
                cfg['cert'], cfg['key'] = cert, key
            return cfg
        cfg = dict(peer=endpoint(remote, d['port']), connect=True, mode=direction, transport=tr, pool=pool, token=token, maps=maps, **pp_kw)
        if tr in ('wss', 'wssmux'):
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
    maps = [dict(entry=endpoint(d['entry_bind'], m['entry']), target=endpoint(d['target'], m['target'])) for m in d['maps']]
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
    return [create_cmd, ['ip', 'addr', 'replace', f'{addr}/{prefix}', 'dev', dev], ['ip', 'link', 'set', dev, 'mtu', str(int(d.get('mtu', mtu))), 'up']]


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


def core_binary(require_cdn=False, require_udp=False, require_pp=False):
    """tuntunnel-core: local build first, else the checksummed asset of this tuntunnel release."""
    arch = {'x86_64': 'amd64', 'aarch64': 'arm64'}.get(platform.machine())
    if not arch:
        raise RuntimeError('Unsupported CPU architecture.')
    flags = [flag for required, flag in ((require_cdn, '-cdn-support'), (require_udp, '-udp-support'),
                                         (require_pp, '-proxy-protocol-support')) if required]
    def supported(path):
        return path.is_file() and os.access(path, os.X_OK) and all(
            run([str(path), flag], check=False, timeout=5).returncode == 0 for flag in flags)
    suffix = ('-cdn' if require_cdn else '') + ('-udp' if require_udp else '') + ('-pp' if require_pp else '')
    target = BIN / f'tuntunnel-core-{VERSION}{suffix}'
    for cand in (_self_path().with_name(f'tuntunnel-core-linux-{arch}'),
                 _self_path().parent / '.tools' / 'tuntunnel-core', target):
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
                                 require_udp=any(m.get('network') in ('udp', 'both') for m in item['config']['maps']),
                                 require_pp=item['config'].get('proxy_protocol', 'off') in ('v1', 'v2'))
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
LimitNOFILE=1048576
NoNewPrivileges=true
PrivateTmp=true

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


def show(d, role):
    iran, abroad = addresses(d)
    direction = d.get('direction', 'direct')
    here_side = side_for(d, role)
    peer_side = 'abroad' if here_side == 'iran' else 'iran'
    peer_label = 'Kharej (Abroad Server)' if peer_side == 'abroad' else 'Iran Server'
    link = setup_link(d)
    print(f"\nTunnel: {d['name']} | Profile: {d['profile']} ({PROFILES[d['profile']]['engine']}) | Direction: {direction} | Role: {role}")
    pp_txt = f" | Proxy Protocol: {d['proxy_protocol']}" if d.get('proxy_protocol', 'off') != 'off' else ''
    print(f"Carrier: {d['carrier']} | Endpoints: {iran} <-> {abroad}:{d['port']}{pp_txt}")
    if PROFILES[d['profile']]['engine'] == 'spoof':
        print(f"Spoof: send={d.get('spoof_send', 'tcp')} recv={d.get('spoof_recv', 'udp')} src_port={d.get('spoof_port', 443)} | IPs: {len(d.get('spoof_ips', []))}")
    for m in d['maps']:
        print(f"Forward: {d['entry_bind']}:{m['entry']} -> {d['target']}:{m['target']} ({m['network']})")
    print(f'Service: {unit_name(d["name"])} (active)')
    if here_side == 'iran':
        print('\nForeign setup link (contains credentials; share privately):\n' + link)
    else:
        print('\nForeign configuration ready. No setup link here; paste the Iran link on this server.')


def confirm_install(yes):
    if yes:
        return
    answer = input('Install and start systemd service now? [y/N]: ').strip().lower()
    if answer not in ('y', 'yes'):
        raise RuntimeError('Cancelled by user.')


def create(args):
    if args.iran_ip == args.abroad_ip and not ipaddress.ip_address(args.iran_ip).is_loopback:
        raise ValueError('Iran IP and Foreign IP must not be identical.')
    eng = CREATE_PROFILES[args.profile]['engine']
    direction = getattr(args, 'direction', None)
    eff_dir = direction or profile_direction(args.profile)
    net = 'tcp' if (eng == 'backhaul' or (eng in CORE_WRAPPED and eff_dir == 'direct')) else args.network
    maps = parse_maps(args.maps, net)
    carrier = 'wg' if eng == 'spoof' else ('ipip' if eng == 'native' and args.carrier == 'none' else args.carrier)
    spoof_raw = getattr(args, 'spoof_ip_file', None) or getattr(args, 'spoof_ips', None)
    data = new_pair(args.name, args.profile, args.iran_ip, args.abroad_ip, args.tunnel_port, maps,
                    carrier=carrier, subnet=args.subnet, direction=direction,
                    proxy_protocol=getattr(args, 'proxy_protocol', 'off') or 'off',
                    spoof_ips=parse_spoof_ips(spoof_raw) if (eng == 'spoof' and spoof_raw) else None,
                    spoof_send=getattr(args, 'spoof_send', None) or 'tcp',
                    spoof_recv=getattr(args, 'spoof_recv', None) or 'udp',
                    spoof_port=getattr(args, 'spoof_port', None) or 443)
    for field in ('entry_bind', 'target', 'server_name', 'camouflage', 'cdn', 'pool', 'mtu', 'link_id', 'vxlan_port',
                  'adapter_port', 'iran_private', 'abroad_private', 'proxy_protocol'):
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


def prompt(label, default=None, validator=None, allow_back=True):
    suffix = f' {B_SOFT}[{default}]{C_RST}' if default not in (None, '') else ''
    while True:
        try:
            raw = input(f'  {B_BRIGHT}• {label}{C_RST}{suffix}{B_BRIGHT}:{C_RST} ').strip()
        except EOFError:
            if default not in (None, ''):
                raw = str(default)
            else:
                raise Back()
        if allow_back and raw.lower() in ('b', 'back', '0'):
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
        valid_keys[str(k).lower()] = k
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


def find_best_tunnel_wizard():
    src = zlib.decompress(base64.b64decode(BENCH_ZLIB_B64)).decode()
    ns = {'__name__': '__bench__', '__file__': str(SELF)}
    exec(compile(src, 'tunnel_bench.py', 'exec'), ns)
    old_argv, old_subprocess = sys.argv[:], os.environ.get('TE_SUBPROCESS')
    os.environ['TE_SUBPROCESS'] = '1'
    try: sys.argv = ['tunnel-bench']; ns['main']()
    except (SystemExit, KeyboardInterrupt): pass
    finally:
        sys.argv = old_argv
        if old_subprocess is None:
            os.environ.pop('TE_SUBPROCESS', None)
        else:
            os.environ['TE_SUBPROCESS'] = old_subprocess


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
                opts = [(k, f"{k} ({v['engine']})") for k, v in CREATE_PROFILES.items()
                        if state['direction'] != 'reverse' or v['engine'] not in ('native', 'spoof')]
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
                if eng == 'backhaul' or (eng in CORE_WRAPPED and state['direction'] == 'direct'):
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
                    carrier = choose('Private Overlay Carrier', [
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
                pp = 'off'
                if profile['engine'] != 'native' and state['network'] != 'udp':
                    pp = choose('Proxy Protocol (optional, forward real client IP to backend)', [
                        ('off', 'Off (default)'),
                        ('v2', 'Proxy Protocol v2 (binary header — Kariz/BackPack/HAProxy/Xray)'),
                        ('v1', 'Proxy Protocol v1 (text header)'),
                    ], default=state.get('proxy_protocol', 'off'))
                state['proxy_protocol'] = pp
                create(argparse.Namespace(
                    name=state['name'], profile=state['profile'], direction=state['direction'],
                    iran_ip=state['iran_ip'], abroad_ip=state['abroad_ip'], tunnel_port=state['tunnel_port'],
                    maps=state['raw_maps'], network=state['network'], target='127.0.0.1', entry_bind='0.0.0.0',
                    pool=48, carrier=state['carrier'], subnet=subnet, link_id=link_id, vxlan_port=vxlan_port, cdn=cdn,
                    proxy_protocol=pp, spoof_ips=spoof_ips, spoof_ip_file=None,
                    spoof_send=spoof_send, spoof_recv=spoof_recv, spoof_port=spoof_port,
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


def list_networks():
    records = saved_networks()
    print('\nNetworks Created by TunTunnel (this host)')
    print(f'{"Name":<20} {"Type":<7} {"Interface":<16} {"Subnet":<19} Status')
    for data in records:
        status = run(['ip', 'link', 'show', 'dev', device(data)], check=False)
        print(f'{data["name"]:<20} {data["carrier"].upper():<7} {device(data):<16} {data["subnet"]:<19} {"Present" if status.returncode == 0 else "Missing"}')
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
                        link_action(data, role, up=True)
                        try:
                            write(record, json.dumps(saved, indent=2))
                        except OSError:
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
    if args is not None and any(getattr(args, k, None) is not None for k in ('profile', 'direction', 'tunnel_port', 'maps', 'network', 'pool', 'iran_ip', 'abroad_ip', 'target', 'entry_bind', 'proxy_protocol')):
        if getattr(args, 'profile', None):
            d['profile'] = args.profile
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
        print(f"\n=== Edit Tunnel: {name} (Press Enter to keep current value, 0/b to cancel) ===")
        d['profile'] = choose('Select Transport Method', [(k, f"{k:18} ({v['engine']})") for k, v in PROFILES.items()], default=d['profile'])
        d['direction'] = choose('Tunnel Direction', [('reverse', 'Reverse Tunnel'), ('direct', 'Direct Tunnel')], default=d.get('direction', 'reverse'))
        d['iran_ip'] = prompt('Iran Server IP', d['iran_ip'], validator=valid_ip)
        d['abroad_ip'] = prompt('Foreign Server IP', d['abroad_ip'], validator=valid_ip)
        d['port'] = prompt('Tunnel Port', str(d['port']), validator=lambda v: port(v, 'Tunnel port'))
        net = choose('Forwarded Protocol', [('both', 'TCP + UDP'), ('tcp', 'TCP only'), ('udp', 'UDP only')], default=cur_net)
        maps_raw = prompt('Port Mappings (entry=target,comma-separated)', cur_maps, validator=lambda v: v if parse_maps(v, net) else v)
        d['maps'] = parse_maps(maps_raw, net)
        used_ports = {d['port']} | {m['entry'] for m in d['maps']} | {m['target'] for m in d['maps']}
        d['adapter_port'] = next_free_port(d['port'], used_ports)
        d['pool'] = prompt('Connection Pool (1-256)', str(d.get('pool', 48)), validator=valid_pool)
        if PROFILES[d['profile']]['engine'] != 'native' and net != 'udp':
            d['proxy_protocol'] = choose('Proxy Protocol', [('off', 'Off'), ('v2', 'Proxy Protocol v2'), ('v1', 'Proxy Protocol v1')], default=d.get('proxy_protocol', 'off'))
        else:
            d['proxy_protocol'] = 'off'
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


def single_tunnel_menu(tname):
    while True:
        try:
            d = load(tname)
            st = subprocess.run(['systemctl', 'is-active', unit_name(tname)], capture_output=True, text=True, check=False).stdout.strip() or 'inactive'
            opts = [
                ('edit', 'Edit (ports, transport, direction, IPs, pool)'),
            ]
            if PROFILES.get(d['profile'], {}).get('engine') == 'spoof':
                opts.append(('spoof_ips', f"Manage Spoof IP List ({len(d.get('spoof_ips', []))} IPs — View/Add/Remove/Replace)"))
            opts += [
                ('start', 'Start service'),
                ('stop', 'Stop service'),
                ('restart', 'Restart service'),
                ('logs', 'Live / Recent Logs (last 80 lines)'),
                ('link', 'Setup Link (tuntunnel:// for peer server)'),
                ('health', 'Health Check & Auto-Fix'),
                ('test', 'Link Test (ICMP + TCP latency)'),
                ('delete', 'Delete tunnel permanently'),
            ]
            act = choose(f"Tunnel: {tname} [{d['profile']} | {d.get('direction','direct')} | {st}]", opts)
            if act == 'edit':
                edit_tunnel(tname)
            elif act == 'spoof_ips':
                manage_spoof_ips_wizard(tname)
            elif act in ('start', 'stop', 'restart'):
                manage(act, tname)
            elif act == 'logs':
                manage('logs', tname)
            elif act == 'link' and side_for(d, d.get('role', 'server')) != 'iran':
                print('\nSetup link is issued on the Iran server only.')
            elif act == 'link':
                print(f"\nSetup Link:\n  {setup_link(d)}\n\nOne-line apply on peer server:\n  sudo tuntunnel link apply '{setup_link(d)}'\n\nLegacy TE1 code:\n  {encode_code(d)}")
            elif act == 'health':
                health_check(tname, fix=True)
            elif act == 'test':
                link_test(tname)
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
                ('tunnels', 'Manage Tunnels (Edit, Start/Stop, Logs, Setup Link, Delete)'),
                ('apply', 'Set Up From A Link (Paste tuntunnel:// or TE1: link)'),
                ('status', 'Status (Live tunnel table)'),
                ('health', 'Health Check (Diagnose problems & auto-fix)'),
                ('test', 'Link Test (Latency, loss & TCP port probe)'),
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
            elif act == 'apply':
                side = choose('This Server Side', [('abroad', 'Abroad / Foreign Server'), ('iran', 'Iran Server')], default='1')
                code = prompt('Paste tuntunnel:// or TE1: Setup Link', validator=lambda v: v if decode_code(v) else v)
                join(argparse.Namespace(code=code, side=side, role='auto', name=None, dry_run=False, yes=False))
            elif act == 'status':
                status_table()
            elif act == 'health':
                health_check(fix= (os.geteuid() == 0))
            elif act == 'test':
                tname = select_tunnel_prompt('Select Tunnel for Link Test')
                link_test(tname)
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
    if not re.fullmatch(r'v?(?:0|[1-9][0-9]{0,8})(?:\.(?:0|[1-9][0-9]{0,8})){2}', value):
        raise ValueError('Enter a version such as 2.8.1 or v2.8.1.')
    return value if value.startswith('v') else 'v' + value


def update(tag=None):
    root_required()
    latest = tag is None
    if latest:
        repo = 'https://api.github.com/repos/mahdiweb3/tuntunnel/releases/latest'
        with urllib.request.urlopen(repo, timeout=30) as response:
            tag = json.load(response)['tag_name']
    tag = release_version(tag)
    selected = tuple(map(int, tag[1:].split('.')))
    current = tuple(map(int, VERSION.split('.')))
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
        package = Path(temp) / asset
        package.write_bytes(archive)
        with zipfile.ZipFile(package) as bundle:
            member = bundle.getinfo('tunnel-extra.sh')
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
            mode = choose('Update TunTunnel', [('latest', 'Latest version'), ('manual', 'Manual version')])
        except (Back, KeyboardInterrupt):
            return
        try:
            tag = prompt('Version (e.g. 2.8.1)', validator=release_version) if mode == 'manual' else None
        except (Back, KeyboardInterrupt):
            continue
        try:
            if update(tag):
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
                ('update', 'Update TunTunnel'),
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
    sub = ap.add_subparsers(dest='command')
    sub.add_parser('uninstall', help='Back up and uninstall TunTunnel on this host')
    c = sub.add_parser('create', help='Create tunnel pair and connection code')
    c.add_argument('--name', default='main')
    c.add_argument('--profile', required=True, choices=list(CREATE_PROFILES))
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
    for name in ('list', 'restart-all', 'update'):
        sub.add_parser(name)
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
    elif args.command in ('link-up', 'link-down'):
        root_required()
        data = load(args.name)
        role = args.role or data.get('role', 'server')
        if data['carrier'] != 'none':
            link_action(data, role, args.command == 'link-up')
    elif args.command == 'uninstall':
        uninstall()
    elif args.command == 'update':
        if sys.stdin.isatty():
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
