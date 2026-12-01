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

VERSION = '2.7.6'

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
