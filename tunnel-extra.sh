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

VERSION = '2.7.5'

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

    # --- Backhaul ---
    'backhaul-tcp': dict(engine='backhaul', transport='tcp', direction='reverse'),
    'backhaul-tcpmux': dict(engine='backhaul', transport='tcpmux', direction='reverse'),
    'backhaul-ws': dict(engine='backhaul', transport='ws', direction='reverse'),
    'backhaul-wsmux': dict(engine='backhaul', transport='wsmux', direction='reverse'),
    'backhaul-wssmux': dict(engine='backhaul', transport='wssmux', direction='reverse'),
    'backhaul-direct-tcp': dict(engine='backhaul', transport='tcp', direction='direct'),
    'backhaul-direct-tcpmux': dict(engine='backhaul', transport='tcpmux', direction='direct'),
    'backhaul-direct-ws': dict(engine='backhaul', transport='ws', direction='direct'),
    'backhaul-direct-wsmux': dict(engine='backhaul', transport='wsmux', direction='direct'),
    'backhaul-direct-wssmux': dict(engine='backhaul', transport='wssmux', direction='direct'),

    # --- Kariz Native ---
    'kariz-tcp': dict(engine='kariz', transport='tcp', direction='direct'),
    'kariz-tcpmux': dict(engine='kariz', transport='tcpmux', direction='direct'),
    'kariz-ws': dict(engine='kariz', transport='ws', direction='direct'),
    'kariz-wss': dict(engine='kariz', transport='wss', direction='direct'),
    'kariz-quic': dict(engine='kariz', transport='quic', udp=True, direction='direct'),
    'kariz-kcp': dict(engine='kariz', transport='kcp', udp=True, direction='direct'),
    'kariz-paqet': dict(engine='kariz', transport='paqet', raw=True, direction='direct'),
    'kariz-reverse-tcp': dict(engine='kariz', transport='tcp', direction='reverse'),
    'kariz-reverse-tcpmux': dict(engine='kariz', transport='tcpmux', direction='reverse'),
    'kariz-reverse-ws': dict(engine='kariz', transport='ws', direction='reverse'),
    'kariz-reverse-wss': dict(engine='kariz', transport='wss', direction='reverse'),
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
    'bp-direct-tcp': dict(engine='backpack', transport='tcp', direction='direct'),
    'bp-direct-faketcp': dict(engine='backpack', transport='pck', raw=True, direction='direct'),
    'bp-direct-kcp': dict(engine='backpack', transport='kcp', udp=True, direction='direct'),
    'bp-direct-ws': dict(engine='backpack', transport='ws', direction='direct'),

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
    'bp-tcpmux': dict(engine='backpack', transport='tcpmux'),
    'bp-wssmux': dict(engine='backpack', transport='wssmux'),
    'bp-quic': dict(engine='backpack', transport='quic', udp=True),
    'bp-ws': dict(engine='backpack', transport='ws'),
    'bp-tcp': dict(engine='backpack', transport='tcp'),
    'faketcp-pck': dict(engine='backpack', transport='pck', raw=True),
    'kcp-aes': dict(engine='backpack', transport='kcp', udp=True),
    'icmp-aes': dict(engine='backpack', transport='xdi', raw=True),

    **{'dagger-' + n: dict(engine='dagger', transport=n)
       for n in ('tcp', 'ws', 'wss', 'http', 'xhttp', 'quantum', 'quantum+')},
}
GOST_DTLS_PIN = 'v3.2.6'  # gost 3.3.x DTLS dialer fails (pre-connected WriteTo); 3.2.6 verified
# reverse-only engines: direct mode = engine dialled Iran->abroad + tuntunnel-core reverse bridge on top
CORE_WRAPPED = ('backhaul', 'rathole', 'backpack')
RELEASES = {
    'sing-box': ('SagerNet/sing-box', 'v1.14.4'),
    'xray': ('XTLS/Xray-core', 'v26.11.9'),
    'dagger': ('itsFLoKi/daggerConnect', 'v1.4'),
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
    if d.get('carrier') not in ('none', 'gre', 'vxlan', 'ipip'):
        raise ValueError('Carrier type is invalid.')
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
    if p['engine'] == 'dagger' and direction_for(d) == 'direct':
        raise ValueError(f"{p['engine']} has no native direct forwarding in this setup; choose a native direct engine.")
    if p['engine'] in CORE_WRAPPED and direction_for(d) == 'direct' and any(m['network'] != 'tcp' for m in d['maps']):
        raise ValueError(f"{p['engine']} direct mode runs through tuntunnel-core and carries TCP mappings only.")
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
    hosts = list(ipaddress.ip_network(d['subnet'], strict=False).hosts())
    return str(hosts[0]), str(hosts[1])


def profile_direction(profile):
    p = PROFILES.get(profile, {})
    return p.get('direction', 'reverse' if p.get('engine') in ('dagger', 'backpack', 'backhaul', 'rathole') else 'direct')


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
    if p['engine'] != 'dagger':
        raise ValueError('No native configuration available for selected engine.')
    transport = p['transport']
    common = dict(mode=role, transport=transport, psk=d['secret'], log_level='info', profile_id=d['name'])
    if role == 'server':
        common['listeners'] = [dict(addr=endpoint(listen, d['port']), transport=transport,
            maps=[dict(bind=endpoint(d['entry_bind'], m['entry']), target=endpoint(d['target'], m['target'])) for m in d['maps']])]
        common['socks5'] = dict(enabled=False, bind='127.0.0.1:1080')
        if transport == 'wss':
            common['cert_file'], common['key_file'] = cert, key
        return common
    common['paths'] = [dict(transport=transport, addr=endpoint(remote, d['port']), connection_pool=d['pool'],
                            aggressive_pool=False, retry_interval=2, dial_timeout=10)]
    common['forwarders'] = [f"{m['entry']}:{d['target']}:{m['target']}/{m['network']}" for m in d['maps']]
    if transport == 'wss':
        common['tls'] = dict(insecure=False, server_name=d['server_name'], ca_file=cert)
    return common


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
    return f"{d['carrier']}-{d['name'][:9]}"


def link_commands(d, role):
    validate(d)
    dev = device(d)
    is_iran = side_for(d, role) == 'iran'
    local = d['iran_ip'] if is_iran else d['abroad_ip']
    remote = d['abroad_ip'] if is_iran else d['iran_ip']
    try:
        r_out = subprocess.run(['ip', '-4', 'route', 'get', remote], capture_output=True, text=True, check=False).stdout
        m_src = re.search(r'src\s+([0-9.]+)', r_out)
        if m_src:
            local = m_src.group(1)
    except Exception:
        pass
    iran_addr, abroad_addr = addresses(d)
    addr = iran_addr if is_iran else abroad_addr
    prefix = ipaddress.ip_network(d['subnet'], strict=False).prefixlen
    if d['carrier'] == 'gre':
        create_cmd = ['ip', 'tunnel', 'add', dev, 'mode', 'gre', 'local', local, 'remote', remote, 'ttl', '255', 'key', str(d['link_id'])]
        mtu = '1472'
    elif d['carrier'] == 'ipip':
        create_cmd = ['ip', 'tunnel', 'add', dev, 'mode', 'ipip', 'local', local, 'remote', remote, 'ttl', '255']
        mtu = '1480'
    else:
        create_cmd = ['ip', 'link', 'add', dev, 'type', 'vxlan', 'id', str(d['link_id']), 'local', local, 'remote', remote, 'dstport', str(d['vxlan_port']), 'nolearning']
        mtu = '1450'
    return [create_cmd, ['ip', 'addr', 'replace', f'{addr}/{prefix}', 'dev', dev], ['ip', 'link', 'set', dev, 'mtu', mtu, 'up']]


def link_action(d, role, up=True):
    dev = device(d)
    if shutil.which('iptables'):
        run(['iptables', '-t', 'mangle', '-D', 'POSTROUTING', '-p', 'tcp',
             '--tcp-flags', 'SYN,RST', 'SYN', '-o', dev, '-j', 'TCPMSS', '--clamp-mss-to-pmtu'], check=False)
    run(['ip', 'link', 'del', dev], check=False)
    if up:
        for cmd in link_commands(d, role):
            run(cmd)
        if shutil.which('iptables'):
            run(['iptables', '-t', 'mangle', '-A', 'POSTROUTING', '-p', 'tcp',
                 '--tcp-flags', 'SYN,RST', 'SYN', '-o', dev, '-j', 'TCPMSS', '--clamp-mss-to-pmtu'], check=False)


def core_binary():
    """tuntunnel-core: local build first, else the checksummed asset of this tuntunnel release."""
    arch = {'x86_64': 'amd64', 'aarch64': 'arm64'}.get(platform.machine())
    if not arch:
        raise RuntimeError('Unsupported CPU architecture.')
    target = BIN / f'tuntunnel-core-{VERSION}'
    if target.is_file() and os.access(target, os.X_OK):
        return target
    for cand in (_self_path().parent / '.tools' / 'tuntunnel-core', Path('/usr/local/bin/tuntunnel-core')):
        if cand.is_file() and os.access(cand, os.X_OK):
            BIN.mkdir(parents=True, exist_ok=True)
            shutil.copy2(cand, target)
            target.chmod(0o755)
            return target
    asset = f'tuntunnel-core-linux-{arch}'
    base = f'https://github.com/mahdiweb3/tuntunnel/releases/download/v{VERSION}'
    with urllib.request.urlopen(f'{base}/{asset}', timeout=120) as resp:
        blob = resp.read()
    with urllib.request.urlopen(f'{base}/SHA256SUMS', timeout=30) as resp:
        sums = resp.read(1024 * 1024).decode(errors='ignore')
    if not any(asset in line and hashlib.sha256(blob).hexdigest() in line.lower() for line in sums.splitlines()):
        raise RuntimeError('tuntunnel-core SHA-256 checksum mismatch.')
    BIN.mkdir(parents=True, exist_ok=True)
    pending = target.with_suffix('.pending')
    pending.write_bytes(blob)
    pending.chmod(0o755)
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
        _self_path().parent / '.tools' / ('DaggerLauncher' if engine == 'dagger' else engine),
        Path('/usr/local/bin') / ('DaggerConnect' if engine == 'dagger' else engine),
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
    else:
        if arch != 'amd64':
            raise RuntimeError('Dagger release supplies no verified ARM64 binary.')
        asset = member = 'DaggerLauncher'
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
    if engine == 'dagger':
        return [binary, '-c', config]
    return [binary, '-C', config]


def stage_bundle(d, role, directory):
    commands = []
    primary = None
    for item in config_bundle(d, role, directory):
        binary = download_engine(item['engine'], pin=item.get('pin'))
        primary = primary or binary
        cfg = directory / item['name']
        write(cfg, json.dumps(item['config'], indent=2) if isinstance(item['config'], dict) else item['config'])
        argv = engine_argv(item['engine'], binary, cfg)
        check_config(item['engine'], binary, Path(argv[-1]))
        commands.append([str(x) for x in argv])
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
    maps = parse_maps(args.maps, 'tcp' if PROFILES[args.profile]['engine'] == 'dagger' else args.network)
    direction = getattr(args, 'direction', None)
    data = new_pair(args.name, args.profile, args.iran_ip, args.abroad_ip, args.tunnel_port, maps,
                    carrier=args.carrier, subnet=args.subnet, direction=direction)
    for field in ('entry_bind', 'target', 'server_name', 'camouflage', 'pool', 'mtu', 'link_id', 'vxlan_port',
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
                opts = [(k, f"{k} ({v['engine']})") for k, v in PROFILES.items()]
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
                net_default = 'tcp' if eng == 'dagger' else 'both'
                raw_maps = prompt('Port mappings (entry=target, e.g. 443=443,2053=2053)', state.get('raw_maps', '443=443'))
                parse_maps(raw_maps, net_default)
                state['raw_maps'] = raw_maps
                state['network'] = net_default
                step = 9
            elif step == 9:
                state['carrier'] = choose('Private Overlay Carrier', [
                    ('none', 'None (Direct over server IPs)'),
                    ('gre', 'GRE Private Network'),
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
                    link_id = prompt('GRE key / VXLAN VNI', '100', validator=valid_link_id)
                    if state['carrier'] == 'vxlan':
                        vxlan_port = prompt('VXLAN UDP port', '4789', validator=port)
                create(argparse.Namespace(
                    name=state['name'], profile=state['profile'], direction=state['direction'],
                    iran_ip=state['iran_ip'], abroad_ip=state['abroad_ip'], tunnel_port=state['tunnel_port'],
                    maps=state['raw_maps'], network=state['network'], target='127.0.0.1', entry_bind='0.0.0.0',
                    pool=48, carrier=state['carrier'], subnet=subnet, link_id=link_id, vxlan_port=vxlan_port,
                    side=state['side'], role='auto', dry_run=False, yes=False
                ))
                return
        except Back:
            step = {3: 0, 1: 0, 4: 0 if state.get('mode') == 'join' else 2}.get(step, step - 1)


def saved_networks():
    records = []
    for path in sorted((ROOT / 'networks').glob('*.json')):
        data = json.loads(path.read_text())
        if name_ok(data['name']) != path.stem or data['carrier'] not in ('gre', 'vxlan', 'ipip'):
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
                state['link_id'] = prompt('Tunnel Key / VNI', state.get('link_id', '100'), validator=valid_link_id)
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
                    link_action(data, role, up=True)
                    saved = {key: data[key] for key in ('name', 'carrier', 'iran_ip', 'abroad_ip', 'subnet', 'link_id', 'vxlan_port')}
                    write(record, json.dumps(saved, indent=2))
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
        if data.get('carrier') in ('gre', 'vxlan', 'ipip'):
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
    c.add_argument('--profile', required=True, choices=list(PROFILES))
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
    c.add_argument('--carrier', default='none', choices=['none', 'gre', 'vxlan', 'ipip'])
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
