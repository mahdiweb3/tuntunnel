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
