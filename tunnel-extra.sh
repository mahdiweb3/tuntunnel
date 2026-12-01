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
            update_menu()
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
