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

VERSION = '2.8.0'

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


def new_pair(name, profile, iran, abroad, tunnel_port, maps, carrier='none', subnet='10.203.88.0/30', direction=None, adapter_port=None, link_id=None, vxlan_port=4789):
    if profile not in PROFILES:
        raise ValueError('Unknown transport profile.')
    engine = PROFILES[profile]['engine']
    if engine == 'native' and carrier == 'none':
        carrier = 'ipip'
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
    )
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
    if d.get('carrier') not in ('none', *CARRIERS):
        raise ValueError('Carrier type is invalid.')
    if d['carrier'] != 'none':
        endpoints = [ipaddress.ip_address(d[k]) for k in ('iran_ip', 'abroad_ip')]
        if endpoints[0] == endpoints[1] or any(ip.version != 4 or ip.is_unspecified or ip.is_multicast for ip in endpoints):
            raise ValueError('Overlay requires two distinct unicast IPv4 endpoints.')
        if d['carrier'] != 'ipip':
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
    if p['engine'] == 'tuntunnel-core' and any(m['network'] != 'tcp' for m in d['maps']):
        raise ValueError('tuntunnel-core carries TCP mappings only.')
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
    if p['engine'] == 'backhaul' and any(m['network'] != 'tcp' for m in d['maps']):
        raise ValueError('Backhaul profiles support TCP mappings only.')
    if p['engine'] == 'xray':
        try:
            uuid.UUID(d['secret'])
        except (ValueError, TypeError, AttributeError) as exc:
            raise ValueError('Xray secret must be a UUID.') from exc
    if d.get('adapter_port') == d['port'] or any(m['entry'] == d['port'] for m in d['maps']):
        raise ValueError('Tunnel, adapter and entry listeners must use distinct ports.')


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
        maps = [dict(entry=endpoint(d['entry_bind'], m['entry']), target=endpoint(d['target'], m['target'])) for m in d['maps']]
        tr = p['transport']
        pool = d.get('pool', 16) if 'mux' in tr else 0
        if d.get('cdn'):
            ws_path = cdn_url(d['cdn']).path
            if role == 'server':
                return dict(listen=endpoint('127.0.0.1', d['port']), connect=False, mode=direction,
                            transport='wsmux' if 'mux' in tr else 'ws', ws_path=ws_path,
                            pool=pool, token=token, maps=maps)
            return dict(peer=endpoint(remote, d['port']), connect=True, mode=direction, transport=tr,
                        cdn=d['cdn'], ws_path=ws_path, pool=pool, token=token, maps=maps)
        if role == 'server':
            cfg = dict(listen=endpoint(listen, d['port']), connect=False, mode=direction, transport=tr, pool=pool, token=token, maps=maps)
            if tr in ('wss', 'wssmux'):
                cfg['cert'], cfg['key'] = cert, key
            return cfg
        cfg = dict(peer=endpoint(remote, d['port']), connect=True, mode=direction, transport=tr, pool=pool, token=token, maps=maps)
        if tr in ('wss', 'wssmux'):
            der = base64.b64decode(''.join(ln for ln in d['certificate'].splitlines() if not ln.startswith('-----')))
            cfg['pin'] = hashlib.sha256(der).hexdigest()
        return cfg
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
    if role == 'client':  # Iran: entries + core listener reached only through the engine
        core = dict(listen=endpoint('127.0.0.1', cp), connect=False, mode='reverse', token=token, maps=maps)
    else:  # abroad: core dials the engine-exposed loopback port, serves targets
        core = dict(peer=endpoint('127.0.0.1', ap), connect=True, mode='reverse', token=token, maps=maps)
    return [engine_item, dict(engine='tuntunnel-core', name='core.json', config=core)]


def config_bundle(d, role, directory):
    validate(d)
    p = PROFILES[d['profile']]
    engine = p['engine']
    if engine == 'native':
        return []
    if engine in CORE_WRAPPED and direction_for(d) == 'direct':
        return core_wrapped_bundle(d, role, directory)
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
    native = PROFILES.get(d.get('profile'), {}).get('engine') == 'native'
    if up:
        validate(d)
    if up and native:
        if not shutil.which('iptables'):
            raise RuntimeError('native-ipip port mappings require iptables.')
        if Path('/proc/sys/net/ipv4/ip_forward').read_text().strip() != '1':
            raise RuntimeError('native-ipip port mappings require net.ipv4.ip_forward=1.')
    try:
        _link_action(d, role, up)
    except Exception:
        if up and native:
            _link_action(d, role, False)
        raise


def _link_action(d, role, up):
    dev = device(d)
    ipt = shutil.which('iptables')
    if ipt:
        run([ipt, '-t', 'mangle', '-D', 'POSTROUTING', '-p', 'tcp',
             '--tcp-flags', 'SYN,RST', 'SYN', '-o', dev, '-j', 'TCPMSS', '--clamp-mss-to-pmtu'], check=False)
        if PROFILES.get(d.get('profile'), {}).get('engine') == 'native':
            chain, tag = _native_nat_cleanup(d['name'], ipt)
    run(['ip', 'link', 'del', dev], check=False)
    if up:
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
            if PROFILES.get(d.get('profile'), {}).get('engine') == 'native':
                iran_addr, abroad_addr = addresses(d)
                is_iran = side_for(d, role) == 'iran'
                peer_addr = abroad_addr if is_iran else iran_addr
                if not is_iran and ipaddress.ip_address(d['target']).is_loopback:
                    run(['sysctl', '-qw', f'net.ipv4.conf.{dev}.route_localnet=1'])
                run([ipt, '-t', 'nat', '-N', chain])
                backend_rules = set()
                for m in d['maps']:
                    for proto in (('tcp', 'udp') if m['network'] == 'both' else (m['network'],)):
                        if is_iran:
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
                        elif (proto, m['target']) not in backend_rules:
                            backend_rules.add((proto, m['target']))
                            run([ipt, '-t', 'nat', '-A', 'PREROUTING', '-i', dev, '-s', iran_addr, '-d', abroad_addr, '-p', proto, '--dport', str(m['target']),
                                 '-m', 'comment', '--comment', tag, '-j', chain])
                            run([ipt, '-t', 'nat', '-A', chain, '-p', proto, '--dport', str(m['target']),
                                 '-j', 'DNAT', '--to-destination', f"{d['target']}:{m['target']}"])
                run([ipt, '-t', 'mangle', '-A', 'FORWARD', '-o', dev, '-p', 'tcp',
                     '--tcp-flags', 'SYN,RST', 'SYN', '-m', 'comment', '--comment', tag,
                     '-j', 'TCPMSS', '--clamp-mss-to-pmtu'], check=False)


def core_binary(require_cdn=False):
    """tuntunnel-core: local build first, else the checksummed asset of this tuntunnel release."""
    arch = {'x86_64': 'amd64', 'aarch64': 'arm64'}.get(platform.machine())
    if not arch:
        raise RuntimeError('Unsupported CPU architecture.')
    if require_cdn:
        target = BIN / f'tuntunnel-core-{VERSION}-cdn'
        for cand in (_self_path().with_name(f'tuntunnel-core-linux-{arch}'),
                     _self_path().parent / '.tools' / 'tuntunnel-core', target):
            if not cand.is_file() or not os.access(cand, os.X_OK):
                continue
            if run([str(cand), '-cdn-support'], check=False, timeout=5).returncode != 0:
                continue
            if cand.resolve() != target.resolve():
                BIN.mkdir(parents=True, exist_ok=True)
                with tempfile.TemporaryDirectory(dir=BIN) as tmp:
                    pending = Path(tmp) / target.name
                    shutil.copy2(cand, pending)
                    os.replace(pending, target)
            return target
    else:
        target = BIN / f'tuntunnel-core-{VERSION}'
        if target.is_file() and os.access(target, os.X_OK):
            return target
        for cand in (_self_path().with_name(f'tuntunnel-core-linux-{arch}'),
                     _self_path().parent / '.tools' / 'tuntunnel-core', BIN / f'tuntunnel-core-{VERSION}-cdn'):
            if cand.is_file() and os.access(cand, os.X_OK):
                BIN.mkdir(parents=True, exist_ok=True)
                shutil.copy2(cand, target)
                target.chmod(0o755)
                return target
    asset = f'tuntunnel-core-linux-{arch}'
    blob = sums = None
    for ver in ((f'v{VERSION}',) if require_cdn else (f'v{VERSION}', 'v2.7.1')):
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
        if require_cdn and run([str(pending), '-cdn-support'], check=False, timeout=5).returncode != 0:
            raise RuntimeError('Release core does not support CDN mode.')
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
        binary = core_binary(require_cdn=True) if item['engine'] == 'tuntunnel-core' and d.get('cdn') else download_engine(item['engine'], pin=item.get('pin'))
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
    print(f"Carrier: {d['carrier']} | Endpoints: {iran} <-> {abroad}:{d['port']}")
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
    maps = parse_maps(args.maps, 'tcp' if eng == 'tuntunnel-core' else args.network)
    direction = getattr(args, 'direction', None)
    carrier = 'ipip' if eng == 'native' and args.carrier == 'none' else args.carrier
    data = new_pair(args.name, args.profile, args.iran_ip, args.abroad_ip, args.tunnel_port, maps,
                    carrier=carrier, subnet=args.subnet, direction=direction)
    for field in ('entry_bind', 'target', 'server_name', 'camouflage', 'cdn', 'pool', 'mtu', 'link_id', 'vxlan_port',
                  'adapter_port', 'iran_private', 'abroad_private'):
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
    here = Path(os.environ.get('TE_SOURCE', str(SELF))).resolve().parent
    candidates = (here / 'tunnel_bench.py', SELF.parent / 'tunnel_bench.py', Path('/root/tunnel-bench/tunnel_bench.py'))
    bench_py = next((p for p in candidates if p.exists()), None)
    src = bench_py.read_text() if bench_py else zlib.decompress(base64.b64decode(BENCH_ZLIB_B64)).decode()
    ns = {'__name__': '__bench__', '__file__': str(bench_py or SELF)}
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
                        if state['direction'] != 'reverse' or v['engine'] != 'native']
                res = choose('Select Transport Method (All Transports — or paste tuntunnel:// setup link)', opts, default='1', allow_link=True)
                if isinstance(res, tuple) and res[0] == '__link__':
                    join(argparse.Namespace(code=res[1], side='abroad', role='auto', name=None, dry_run=False, yes=False))
                    return
                state['profile'] = res
                step = 4
            elif step == 3:
                res = choose('Abroad Server Setup', [
                    ('join', 'Set up from a link (Paste tuntunnel:// or TE1: link)'),
                    ('create', 'Manual configuration (Direction, transport, IPs, ports)'),
                ], default='1', allow_link=True)
                if isinstance(res, tuple) and res[0] == '__link__':
                    join(argparse.Namespace(code=res[1], side='abroad', role='auto', name=None, dry_run=False, yes=False))
                    return
                state['mode'] = res
                step = 4 if res == 'join' else 1
            elif step == 4:
                if state['mode'] == 'join':
                    code = prompt('Setup Link (tuntunnel://... or TE1:...)')
                    name = prompt('Local tunnel name (leave default to keep link name)', 'keep')
                    join(argparse.Namespace(code=code, side=state['side'], role='auto',
                                            name=None if name == 'keep' else name, dry_run=False, yes=False))
                    return
                state['name'] = prompt('Tunnel name', 'main', validator=name_ok)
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
                net_default = 'tcp' if (eng in ('backhaul', 'tuntunnel-core') or
                                        eng in CORE_WRAPPED and state['direction'] == 'direct') else 'both'
                raw_maps = prompt('Port mappings (entry=target, e.g. 443=443,2053=2053)', state.get('raw_maps', '443=443'))
                parse_maps(raw_maps, net_default)
                state['raw_maps'] = raw_maps
                state['network'] = net_default
                step = 9
            elif step == 9:
                if PROFILES[state['profile']]['engine'] == 'native':
                    state['carrier'] = 'ipip'
                else:
                    state['carrier'] = choose('Private Overlay Carrier', [
                        ('none', 'None (Direct over server IPs)'),
                        ('gre', 'GRE Private Network'),
                        ('gretap', 'GRETAP Ethernet Network'),
                        ('vxlan', 'VXLAN Private Network'),
                        ('ipip', 'IPIP Private Network'),
                    ], default='1')
                step = 10
            elif step == 10:
                subnet = '10.203.88.0/30'
                link_id = 100
                vxlan_port = 4789
                if state['carrier'] != 'none':
                    subnet = prompt('Private /30 subnet', '10.203.88.0/30', validator=valid_subnet)
                    if state['carrier'] != 'ipip':
                        link_id = prompt('GRE key / VXLAN VNI', '100', validator=valid_link_id)
                    if state['carrier'] == 'vxlan':
                        vxlan_port = prompt('VXLAN UDP port', '4789', validator=port)
                profile = PROFILES[state['profile']]
                cdn = None
                if state['carrier'] == 'none' and profile['engine'] == 'tuntunnel-core' and profile['transport'] in CORE_WS:
                    if prompt('Use a WebSocket CDN? [y/N]', 'n').lower() in ('y', 'yes'):
                        cdn = prompt('CDN URL (wss://host/path)', validator=lambda value: cdn_url(value).geturl())
                create(argparse.Namespace(
                    name=state['name'], profile=state['profile'], direction=state['direction'],
                    iran_ip=state['iran_ip'], abroad_ip=state['abroad_ip'], tunnel_port=state['tunnel_port'],
                    maps=state['raw_maps'], network=state['network'], target='127.0.0.1', entry_bind='0.0.0.0',
                    pool=48, carrier=state['carrier'], subnet=subnet, link_id=link_id, vxlan_port=vxlan_port, cdn=cdn,
                    side=state['side'], role='auto', dry_run=False, yes=False
                ))
                return
        except Back:
            step = {3: 0, 1: 0, 4: 0 if state.get('mode') == 'join' else 2}.get(step, step - 1)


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
                    list_networks()
                    continue
                if state['carrier'] == 'delete':
                    delete_network()
                    continue
                step = 1
            elif step == 1:
                state['side'] = choose('Current Server Location', [
                    ('iran', 'Iran Server (1st host in subnet)'),
                    ('abroad', 'Foreign Server (2nd host in subnet)'),
                ], default='1')
                step = 2
            elif step == 2:
                state['name'] = prompt('Network name', 'net1', validator=name_ok)
                step = 3
            elif step == 3:
                state['iran_ip'] = prompt('Iran public IP', state.get('iran_ip'), validator=valid_ip)
                step = 4
            elif step == 4:
                def check_abroad(v):
                    ip = valid_ip(v)
                    if ip == state.get('iran_ip'):
                        raise ValueError('Foreign IP must differ from Iran IP.')
                    return ip
                state['abroad_ip'] = prompt('Foreign public IP', state.get('abroad_ip'), validator=check_abroad)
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
                    vxlan_port = prompt('VXLAN UDP port', '4789', validator=port)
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
                    root_required()
                    record = ROOT / 'networks' / f"{data['name']}.json"
                    if record.exists() or run(['ip', 'link', 'show', 'dev', device(data)], check=False).returncode == 0:
                        raise RuntimeError('Network name or interface already exists. Choose another name.')
                    saved = {key: data[key] for key in ('name', 'carrier', 'iran_ip', 'abroad_ip', 'subnet', 'link_id', 'vxlan_port')}
                    link_action(data, role, up=True)
                    try:
                        write(record, json.dumps(saved, indent=2))
                    except OSError:
                        link_action(data, role, up=False)
                        raise
                    print(f"Network {device(data)} is up with address {addresses(data)[0 if state['side']=='iran' else 1]}.")
                return
        except Back:
            step -= 1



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
    if args is not None and any(getattr(args, k, None) is not None for k in ('profile', 'direction', 'tunnel_port', 'maps', 'network', 'pool', 'iran_ip', 'abroad_ip', 'target', 'entry_bind')):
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
            d['adapter_port'] = 65500 if d['port'] >= 65534 else d['port'] + 1
        if getattr(args, 'maps', None) or getattr(args, 'network', None):
            d['maps'] = parse_maps(getattr(args, 'maps', None) or cur_maps, getattr(args, 'network', None) or cur_net)
        if getattr(args, 'pool', None):
            d['pool'] = valid_pool(args.pool)
        if getattr(args, 'target', None):
            d['target'] = valid_ip(args.target)
        if getattr(args, 'entry_bind', None):
            d['entry_bind'] = valid_ip(args.entry_bind)
    else:
        print(f"\n=== Edit Tunnel: {name} (Press Enter to keep current value, 0/b to cancel) ===")
        d['profile'] = choose('Select Transport Method', [(k, f"{k:18} ({v['engine']})") for k, v in PROFILES.items()], default=d['profile'])
        d['direction'] = choose('Tunnel Direction', [('reverse', 'Reverse Tunnel'), ('direct', 'Direct Tunnel')], default=d.get('direction', 'reverse'))
        d['iran_ip'] = prompt('Iran Server IP', d['iran_ip'], validator=valid_ip)
        d['abroad_ip'] = prompt('Foreign Server IP', d['abroad_ip'], validator=valid_ip)
        d['port'] = prompt('Tunnel Port', str(d['port']), validator=lambda v: port(v, 'Tunnel port'))
        d['adapter_port'] = 65500 if d['port'] >= 65534 else d['port'] + 1
        net = choose('Forwarded Protocol', [('both', 'TCP + UDP'), ('tcp', 'TCP only'), ('udp', 'UDP only')], default=cur_net)
        maps_raw = prompt('Port Mappings (entry=target,comma-separated)', cur_maps, validator=lambda v: v if parse_maps(v, net) else v)
        d['maps'] = parse_maps(maps_raw, net)
        d['pool'] = prompt('Connection Pool (1-256)', str(d.get('pool', 48)), validator=valid_pool)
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
            act = choose(f"Tunnel: {tname} [{d['profile']} | {d.get('direction','direct')} | {st}]", [
                ('edit', 'Edit (ports, transport, direction, IPs, pool)'),
                ('start', 'Start service'),
                ('stop', 'Stop service'),
                ('restart', 'Restart service'),
                ('logs', 'Live / Recent Logs (last 80 lines)'),
                ('link', 'Setup Link (tuntunnel:// for peer server)'),
                ('health', 'Health Check & Auto-Fix'),
                ('test', 'Link Test (ICMP + TCP latency)'),
                ('delete', 'Delete tunnel permanently'),
            ])
            if act == 'edit':
                edit_tunnel(tname)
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


def update():
    root_required()
    repo = 'https://api.github.com/repos/mahdiweb3/tuntunnel/releases/latest'
    with urllib.request.urlopen(repo, timeout=30) as response:
        tag = json.load(response)['tag_name']
    if not re.fullmatch(r'v\d+\.\d+\.\d+', tag):
        raise RuntimeError('Invalid release version.')
    if tuple(map(int, tag[1:].split('.'))) <= tuple(map(int, VERSION.split('.'))):
        print(f'TunTunnel v{VERSION} is already up to date (latest release: {tag}).')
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
    print('Configuration preserved; running tunnels were not restarted. Run tuntunnel again.')
    return True


def wizard():
    while True:
        show_system_header()
        t_cnt = len(all_tunnels())
        try:
            choice = choose('Main Menu', [
                ('bench', f'Find Best Tunnel Method  {B_SOFT}(Auto-Benchmark All Transports){C_RST}'),
                ('config', 'Install / Configure Tunnel'),
                ('network', f'Create Private Network  {B_SOFT}(GRE / VXLAN / IPIP){C_RST}'),
                ('manage', f'Tunnel Management  {B_SOFT}({t_cnt} configured){C_RST}'),
                ('update', 'Update TunTunnel'),
                ('uninstall', 'Uninstall'),
            ], allow_back=True, exit_label='Exit', allow_link=True)
        except Back:
            print(f'  {B_BRIGHT}Exiting TunTunnel.{C_RST}')
            return
        if isinstance(choice, tuple) and choice[0] == '__link__':
            join(argparse.Namespace(code=choice[1], side='abroad', role='auto', name=None, dry_run=False, yes=False))
        elif choice == 'bench':
            find_best_tunnel_wizard()
        elif choice == 'config':
            configure_tunnel_wizard()
        elif choice == 'network':
            create_network_wizard()
        elif choice == 'manage':
            manage_tunnels_wizard()
        elif choice == 'update':
            if update():
                return
        elif choice == 'uninstall':
            if uninstall():
                return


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
    ed.add_argument('--dry-run', action='store_true')
    ar = sub.add_parser('auto-refresh', help='Configure periodic restart timer')
    ar.add_argument('--hours', type=int)
    ar.add_argument('--off', action='store_true')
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
    elif args.command in ('link-up', 'link-down'):
        root_required()
        data = load(args.name)
        role = args.role or data.get('role', 'server')
        if data['carrier'] != 'none':
            link_action(data, role, args.command == 'link-up')
    elif args.command == 'uninstall':
        uninstall()
    elif args.command == 'update':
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
