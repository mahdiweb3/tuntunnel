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

VERSION = '2.8.1'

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
