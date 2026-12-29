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

VERSION = '3.8.1.0'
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
QUICK_PINS = ('1df2f70f1d4d74d239aa6cb787fa5f4e351ee651809dd00fde037587154a737d', 'd8e5f9e1ca10f8196672aedcf37a85b731bfff95ee9f81b338029093433de31e')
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

"""Shared catalog and fixed-endpoint carriers for CLI and two-host benchmarks."""
import base64
import hashlib
import ssl
import subprocess


def extended_profiles():
    gost = 'wt h3 h3-masque ssh phts h2c mtcp mtls mws mwss ohttp ohttps otls utls'.split()
    for tr in gost + ['anytls', 'snell', 'naive-h2', 'naive-h3', 'ssh-ws', 'masque-udp', 'masque-ip']:
        engine = ('gost' if tr in gost else 'tuntunnel-core' if tr.startswith(('ssh-', 'masque-')) else 'sing-box')
        for direction in ('direct', 'reverse'):
            rev = direction == 'reverse'
            name = ('gost-reverse-' if rev else 'gost-relay-') + tr if tr in gost else tr + ('-reverse' if rev else '')
            yield dict(id=name, engine=engine, transport=tr, direction=direction, extended=True,
                       udp=tr in ('wt', 'h3', 'h3-masque', 'naive-h3', 'masque-ip', 'masque-udp'))


def ssh_public(pem):
    pub = subprocess.check_output(['openssl','x509','-pubkey','-noout'], input=pem.encode())
    return subprocess.check_output(['ssh-keygen','-i','-m','PKCS8','-f','/dev/stdin'], input=pub).decode().strip()


def extended_bundle(p, server, bind, remote, port, adapter, dest, maps, secret, cert, key, pem, hostname, goal, pp='off'):
    def addr(host, number):
        return f'[{host}]:{number}' if ':' in host else f'{host}:{number}'
    tr, engine = p['transport'], p['engine']
    interval = {'gaming':10, 'balance':30, 'balance-speed':20, 'ultra-speed':15}.get(goal, 30)
    loop = '127.0.0.1'
    pin = hashlib.sha256(ssl.PEM_cert_to_DER_cert(pem)).hexdigest()
    core = dict(mode=p['direction'], connect=not server, maps=maps, keepalive=interval,
                token=base64.b64encode(hashlib.sha256(('bridge:' + secret).encode()).digest()).decode(),
                proxy_protocol=pp)
    cfg: dict
    node: dict = {}
    items = []
    if engine == 'tuntunnel-core':
        core['transport'] = tr
        if server:
            core.update(listen=addr(bind, port), cert=cert, key=key)
        else:
            core.update(peer=addr(remote, port), pin=pin, cert=cert)
    else:
        local = addr(loop, adapter)
        target = addr(loop, dest)
        # Only the core knows the final targets.
        if server:
            core.update(listen=target)
        else:
            core.update(peer=local)
        if engine == 'gost':
            # Fixed forwarding, never expose a general-purpose relay on the public listener.
            secure = tr in ('wt','h3','h3-masque','phts','mtls','mwss','ohttps','utls')
            if (not secure and tr != 'ssh') or tr in ('wt','ohttps'):
                core.update(transport='wss')
                core.update(dict(cert=cert,key=key) if server else dict(pin=pin))
            listener = dict(type='tls' if tr=='utls' else tr)
            dialer = dict(type=tr)
            if secure:
                listener['tls'] = dict(certFile=cert,keyFile=key)
                dialer['tls'] = dict(caFile=cert,serverName=hostname,secure=True)
            if tr=='wt':
                for side in (listener,dialer): side['tls']['options']=dict(alpn=['h3'])
            if tr == 'ssh':
                listener.update(metadata=dict(privateKeyFile=key),auth=dict(username='tunnel',password=secret))
                dialer.update(metadata=dict(hostKey=ssh_public(pem),keepalive=True,ttl=f'{interval}s'),auth=dict(username='tunnel',password=secret))
            service = dict(name='bridge', addr=addr(bind,port) if server else local,
                           listener=listener if server else dict(type='tcp'), handler=dict(type='tcp'),
                           forwarder=dict(nodes=[dict(name='core',addr=target)]))
            cfg = dict(log=dict(level='warn'),services=[service])
            if not server:
                service['handler']['chain']='tunnel'
                node = dict(name='peer',addr=addr(remote,port),connector=dict(type='forward'),dialer=dialer)
                cfg['chains']=[dict(name='tunnel',hops=[dict(name='remote',nodes=[node])])]
            if tr == 'h3-masque':
                auth = dict(username='bridge',password=secret)
                if server:
                    listener.update(type='http3')
                    service.pop('forwarder')
                    service.update(handler=dict(type='masque',auth=auth),bypass='only-core')
                    cfg['bypasses']=[dict(name='only-core',whitelist=True,matchers=[target])]
                else:
                    node.update(connector=dict(type='masque',auth=auth))
        else:
            kind = 'naive' if tr.startswith('naive-') else tr
            if kind=='naive':
                core.update(transport='tcpmux',pool=2)
            incoming = dict(type=kind,listen=bind,listen_port=port)
            outgoing = dict(type=kind,server=remote,server_port=port,tag='peer',tcp_keep_alive=f'{interval}s')
            if kind == 'snell':
                for block in (incoming,outgoing):
                    block.update(version=6,psk=secret)
            else:
                incoming.update(tls=dict(enabled=True,certificate_path=cert,key_path=key))
                outgoing.update(tls=dict(enabled=True,server_name=hostname,certificate=pem.splitlines()),password=secret)
                if kind == 'anytls':
                    incoming.update(users=[dict(name='bridge',password=secret)])
                else:
                    incoming.update(users=[dict(username='bridge',password=secret)],network='udp' if tr=='naive-h3' else 'tcp')
                    outgoing['tls']['server_name']=remote
                    outgoing.update(username='bridge',quic=tr=='naive-h3')
            if server:
                cfg=dict(inbounds=[incoming],outbounds=[dict(type='direct',tag='core')],
                         route=dict(rules=[dict(ip_cidr=['127.0.0.1/32'],port=[dest],network='tcp',action='route',outbound='core'),dict(action='reject')]))
            else:
                cfg=dict(inbounds=[dict(type='direct',listen=loop,listen_port=adapter,network='tcp',override_address=loop,override_port=dest)],outbounds=[outgoing])

        items.append(dict(name='bridge.json',engine=engine,config=cfg))
    return items + [dict(name='core.json',engine='tuntunnel-core',config=core)]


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
PROFILES.update((p['id'], p) for p in extended_profiles())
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


def needs_framing(d):
    p = PROFILES[d['profile']]
    return (not p.get('extended') and p['engine'] in ('gost','sing-box','xray','rathole','backpack')
            and any(m['network'] != 'tcp' for m in d['maps']))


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
    if needs_framing(data):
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


def make_certificate(directory, pair=None):
    san = 'DNS:tunnel-extra.local'
    if pair and PROFILES[pair['profile']].get('transport','').startswith('naive-'):
        san += ',IP:' + str(ipaddress.ip_address(addresses(pair)[direction_for(pair)=='direct']))
    run(['openssl', 'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256',
         '-nodes', '-days', '180' if ',IP:' in san else '3650', '-subj', '/CN=tunnel-extra.local',
         '-addext', 'subjectAltName='+san,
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
    nonce = b'TT2' + secrets.token_bytes(13)
    msg = nonce + watch_mac(d, nonce, b'q')
    expected = watch_mac(d, nonce, b'r')
    def verified(reply):
        if secrets.compare_digest(reply,watch_mac(d,nonce,b'b')):
            return None  # peer reached, backend listener missing
        return secrets.compare_digest(reply,expected)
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
                return verified(sock.recv(33))
        with socket.create_connection((local,watch_port(d,True)),timeout=timeout) as sock:
            sock.sendall(msg)
            with sock.makefile('rb') as r:
                return verified(r.read(32))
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
                missing = msg.startswith(b'TT2') and watch_ports(d,False)
                reply = watch_mac(d,msg[:16],b'b' if missing else b'r')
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
            elif transport in ('tcp', 'tls', 'ws', 'wss', 'grpc', 'h2', 'pht'):
                listener['metadata'] = dict(listener.get('metadata', {}), keepAlive=True)
            metadata = dict(bind=direction == 'reverse', keepAlive=True, readTimeout='120s', udpBufferSize='65535', nodelay=bool(d.get('framed_udp')))  # ponytail: 120s avoids 20s idle drops that leave stale reverse binds
            if 'connectTimeout' in opts:
                metadata['mux.maxStreamBuffer'] = opts['mux.maxStreamBuffer']
            return dict(log=dict(level='warn'), services=[dict(name='tunnel', addr=endpoint(listen, d['port']),
                listener=listener, handler=dict(type='relay', auth=auth, metadata=metadata))])
        node = dict(name='peer', addr=endpoint(remote, d['port']), connector=dict(type='relay', auth=auth), dialer=dict(type=transport))
        if opts:
            node['dialer' if transport in ('kcp', 'quic') else 'connector']['metadata'] = opts
        if transport in ('tcp', 'tls', 'ws', 'wss', 'grpc', 'h2', 'pht'):
            node['dialer']['metadata'] = dict(node['dialer'].get('metadata', {}), keepAlive=True)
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
            node['dialer']['metadata'] = dict(node['dialer'].get('metadata', {}), host=d['server_name'])  # gRPC authority must match custom cert name, not dial IP
        services = []
        for m in d['maps']:
            for network in ('tcp', 'udp') if m['network'] == 'both' else (m['network'],):
                kind = ('r' if direction == 'reverse' else '') + network
                services.append(dict(name=f"entry-{m['entry']}-{network}", addr=endpoint(map_host(d, m, 'entry_bind'), m['entry']),
                    listener=dict(type=kind, **(dict(chain='tunnel') if direction == 'reverse' else {})),
                    handler=dict(type=kind, **(dict(chain='tunnel') if direction == 'direct' else {})),
                    forwarder=dict(nodes=[dict(name='backend', addr=endpoint(map_host(d, m, 'target'), m['target']))])))
                if direction == 'reverse':
                    services[-1]['listener']['metadata'] = dict(services[-1]['listener'].get('metadata', {}), keepAlive=True, ttl='120s')
                if network == 'udp':
                    for component in ('listener', 'handler'):
                        services[-1][component]['metadata'] = dict(services[-1][component].get('metadata', {}), readBufferSize='65535')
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
    if p.get('extended'):
        iran, abroad = addresses(d)
        remote = iran if direction_for(d) == 'reverse' else abroad
        bind = remote if d['carrier'] != 'none' or ipaddress.ip_address(remote).is_private else ('::' if ':' in remote else '0.0.0.0')
        used = {d['port']} | {m[k] for m in d['maps'] for k in ('entry','target')}
        ap = d['adapter_port']
        if ap in used:
            raise ValueError('Adapter port conflicts with a mapping.')
        dest = next_free_port(ap, used)
        cert = directory / 'cert.pem'
        pem = d.get('certificate') or cert.read_text()
        if role == 'client' and not cert.exists():
            write(cert,pem)
        maps = [dict(entry=endpoint(map_host(d,m,'entry_bind'),m['entry']), target=endpoint(map_host(d,m,'target'),m['target']),network=m['network']) for m in d['maps']]
        return extended_bundle(dict(p,direction=direction_for(d)),role=='server',bind,remote,d['port'],ap,dest,maps,d['secret'],
                               str(cert),str(directory/'key.pem'),pem,d['server_name'],d.get('tune'),d.get('proxy_protocol','off'))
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
    # Preserve empty and large datagrams. Old pairs retain native UDP.
    if d.get('framed_udp') and needs_framing(d):
        used = {d['port']} | {m[k] for m in d['maps'] for k in ('entry', 'target')}
        ap = next_free_port(d['adapter_port'], used)
        cp = next_free_port(ap, used | {ap})
        inner = dict(d, entry_bind='127.0.0.1', target='127.0.0.1', maps=[dict(entry=ap, target=cp, network='tcp')])
        direct_engine = engine in ('sing-box','xray')
        if direct_engine and direction_for(d)=='reverse':
            iran_ip,abroad_ip=addresses(d)
            inner.update(direction='direct',carrier='none',iran_ip=abroad_ip,abroad_ip=iran_ip)
        maps = [dict(entry=endpoint(map_host(d, m, 'entry_bind'), m['entry']),
                     target=endpoint(map_host(d, m, 'target'), m['target']), network=m['network']) for m in d['maps']]
        iran = side_for(d, role) == 'iran'
        core = dict(mode='direct', connect=iran, maps=maps, token=base64.b64encode(hashlib.sha256(('udp:' + d['secret']).encode()).digest()).decode())
        dial = role=='client' if direct_engine else iran
        core.update(connect=dial,mode='direct' if dial==iran else 'reverse')
        core['peer' if dial else 'listen'] = endpoint('127.0.0.1', ap if dial else cp)
        suffix = 'toml' if engine=='rathole' else 'json'
        return [dict(engine=engine, name=f'{role}.{suffix}', config=make_config(inner, role, directory)),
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


def core_binary(require_cdn=False, require_udp=False, require_pp=False, require_split_xhttp=False, require_extra=False, require_cc=False, require_profile=False, require_extended=False):
    """tuntunnel-core: local build first, else the checksummed asset of this tuntunnel release."""
    arch = {'x86_64': 'amd64', 'aarch64': 'arm64'}.get(platform.machine())
    if not arch:
        raise RuntimeError('Unsupported CPU architecture.')
    flags = [flag for required, flag in ((require_cdn, '-cdn-support'), (require_udp, '-udp-support'),
                                         (require_pp, '-proxy-protocol-support'),
                                         (require_split_xhttp, '-split-xhttp-support'), (require_split_xhttp, '-watch-support'),
                                         (require_extended, '-extended-support'), (require_extra, '-extra-transports-support'), (require_cc, '-socket-cc-support'), (require_profile, '-profile-support')) if required]
    def supported(path):
        return path.is_file() and os.access(path, os.X_OK) and all(
            run([str(path), flag], check=False, timeout=5).returncode == 0 for flag in flags)
    suffix = ('-extended' if require_extended else '') + ('-cdn' if require_cdn else '') + ('-udp' if require_udp else '') + ('-pp' if require_pp else '') + ('-split' if require_split_xhttp else '') + ('-ext' if require_extra else '') + ('-cc' if require_cc else '') + ('-profile' if require_profile else '')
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
    if engine=='gost' and not pin:
        local = _self_path().parent / '.tools' / f'gost-tt-{arch}'
        custom = BIN / f'gost-tt-{arch}'
        if local.is_file() and local.resolve()!=custom.resolve():
            BIN.mkdir(parents=True,exist_ok=True)
            with tempfile.TemporaryDirectory(dir=BIN) as tmp:
                staged = Path(tmp)/custom.name
                shutil.copy2(local,staged)
                os.replace(staged,custom)
        if custom.is_file():
            return custom
    target = BIN / (f'{engine}-{tag}-glibc' if engine=='sing-box' else f'{engine}-{tag}')
    if target.is_file() and os.access(target, os.X_OK):
        return target
    local_candidates = [
        _self_path().parent / '.tools' / engine,
        Path('/usr/local/bin') / engine,
    ]
    for cand in ([] if pin else local_candidates):
        if engine=='sing-box' and cand.is_file():
            info = run([cand,'version'],check=False).stdout
            if not all(x in info for x in ('with_naive_outbound','CGO: enabled',tag.lstrip('v'))):
                continue
        if cand.is_file() and os.access(cand, os.X_OK):
            BIN.mkdir(parents=True, exist_ok=True)
            shutil.copy2(cand, target)
            target.chmod(0o755)
            return target
    version = tag.lstrip('v')
    if engine == 'sing-box':
        asset, member = f'sing-box-{version}-linux-{arch}-glibc.tar.gz', f'sing-box-{version}-linux-{arch}/sing-box'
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
        if engine=='sing-box' and tag=='v1.14.4' and hashlib.sha256(pkg.read_bytes()).hexdigest()!={'amd64': '231e57c18378f780a08de832844a1ca9716e17a7bcf82964b350844d243c03ac', 'arm64': '241cb4ccbf1a003235f8a969cc25d28cc74487df52721f6de28be7e37eae2ae9'}[arch]:
            raise RuntimeError('sing-box checksum mismatch')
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
                                 require_extended=item['config'].get('transport') in ('ssh-ws','masque-udp','masque-ip'),
                                 require_profile='keepalive' in item['config'] or item['config'].get('congestion') == 'cubic',
                                 require_udp=any(m.get('network') in ('udp', 'both') for m in item['config'].get('maps', [])),
                                 require_pp=item['config'].get('proxy_protocol', 'off') in ('v1', 'v2'),
                                 require_split_xhttp=item['config'].get('mode') in ('split-xhttp-iran', 'split-xhttp-exit'),
                                 require_extra=item['config'].get('mode') == 'tun' or item['config'].get('transport') in ('httpmux', 'httpsmux', 'quantum', 'ipx-icmp'))
        else:
            binary = download_engine(item['engine'], pin=item.get('pin'))
        if item['engine']=='gost' and PROFILES[d['profile']]['transport'] in ('wt','ohttps') and not Path(binary).name.startswith('gost-tt-'):
            raise RuntimeError('WT/OHTTPS need the TunTunnel GOST build (scripts/build_extended.sh).')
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
    if SELF == Path('/etc/tuntunnel-node/manager'):
        return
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


def watch_action(d, failures, retries, next_retry, now, listener=False):
    threshold = 3 if listener or d['role']=='client' else 5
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


def watch_ports(d, entry):
    # Inspect local sockets without injecting test payloads into user services.
    if entry and l3_watch(d):
        return []
    host = d['entry_bind' if entry else 'target']
    if not entry and host not in ('127.0.0.1','::1','localhost','0.0.0.0','::'):
        return []
    try:
        result = run(['ss','-H','-lntu'],check=False,timeout=3)
    except (OSError,subprocess.TimeoutExpired):
        return None
    if result.returncode:
        return None
    allowed = {'*',host,'::' if ':' in host else '0.0.0.0'}
    if ':' not in host:
        allowed.add('::')
    if host == 'localhost':
        allowed.update(('127.0.0.1','::1','::'))
    opened = set()
    for line in result.stdout.splitlines():
        parts = line.split()
        if len(parts)>=5:
            addr,_,port = parts[4].rpartition(':')
            if addr.strip('[]') in allowed:
                opened.add((parts[0],port))
    return [f'{proto}:{port}' for m in d['maps'] for port in [str(m['entry' if entry else 'target'])]
            for proto in ('tcp','udp') if m['network'] in (proto,'both') and (proto,port) not in opened]


def watch_queue(d):
    if d['carrier']=='none' or not tune(d):
        return
    target = policy(d).get('txqueuelen')
    if not target:
        return
    dev = device(d)
    try:
        current = int((Path('/sys/class/net')/dev/'tx_queue_len').read_text())
        if current < target:
            run(['ip','link','set','dev',dev,'txqueuelen',str(target)],timeout=3)
            print(f'{dev}: restored queue {current} to {target}',flush=True)
    except (OSError,ValueError,RuntimeError,subprocess.TimeoutExpired):
        print(f'{dev}: queue check unavailable',flush=True)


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
    missing_counts = {}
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
            ok = seen.wait(45)
            seen.clear()
        now = time.monotonic()
        props = unit_props(unit)
        if props.get('ActiveState')!='active':
            continue
        sample = traffic_sample(d, props, sample, now)
        latency = round((now-started)*1000,1) if ok and (entry or split) else None
        missing = watch_ports(d,entry)
        missing_counts = {key: missing_counts.get(key,0)+1 for key in missing or ()}
        if ok is None or (not entry and missing):
            healthy = failures = slow = 0
            ok = False
            label = 'backend unavailable; tunnel restart suppressed'
        elif entry and missing:
            healthy = slow = 0
            ok = False
            failures = max(missing_counts.values())
            label = 'entry listener missing'
            before = retries
            if failures >= 3:
                retries,next_retry = watch_action(d,failures,retries,next_retry,now,listener=True)
            if retries > before:
                label = 'listener recovery requested'
        elif ok:
            failures = 0
            healthy += 1
            if healthy >= 3:
                retries = next_retry = 0
                if healthy % 3 == 0:
                    watch_queue(d)
            if latency is not None:
                if baseline is not None and latency > max(150, baseline*3):
                    slow += 1
                else:
                    slow = 0
                baseline = latency if baseline is None else baseline*.9 + latency*.1
            label = 'high latency' if slow >= 3 else 'verified'
            if slow < 3 and sample['rx'] == sample['tx'] == 0:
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
        if missing:
            label += ': ' + ', '.join(missing)
        elif missing is None:
            label += '; listener check unavailable'
        if label != last:
            print(f'{unit}: {label}',flush=True)
            last = label
        write(path,json.dumps(dict(checked=int(time.time()),ok=ok,misses=failures,retries=retries,
                                   traffic=sample,analysis=label,probe_ms=latency,missing_ports=missing,
                                   scope='exit listener' if split and not entry else 'tunnel path')))
        if entry or split:
            interval = 10 if failures or slow >= 3 else 35
            time.sleep(max(1, interval - (time.monotonic()-started)))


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
    if SELF == Path('/etc/tuntunnel-node/manager') and not units:
        for rec in saved_networks():
            peers=private_args(rec)[3:] if rec['carrier'] in PRIVATE_KINDS else addresses(rec)
            if set(peers)=={d['iran_ip'],d['abroad_ip']}:
                dep=network_unit(rec['name']).name
                after+=' '+dep
                requires=f'Requires={dep}\n'
                mesh_guard(rec,True)
                break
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
    eng = PROFILES[args.profile]['engine']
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
        make_certificate(staged,data)
        data['certificate'] = (staged / 'cert.pem').read_text()
        data['key'] = (staged / 'key.pem').read_text()
        write(staged / 'pair.json', json.dumps(dict(data, role=role), indent=2))
        install(data, role, staged, stage_bundle(data, role, staged))
    if getattr(args,'paired',False):
        show(data, role, include_link=False)
        return setup_link(data)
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
                make_certificate(staged,data)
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
    names = {d['name'] for d in all_tunnels()}
    tdir = ROOT / 'tunnels'
    if tdir.is_dir():
        for entry in tdir.iterdir():
            if entry.is_dir() and not entry.is_symlink() and re.fullmatch(r'[a-z0-9][a-z0-9_-]{0,19}', entry.name):
                if (UNITS / unit_name(entry.name)).is_file():
                    names.add(entry.name)
    active_cnt = sum(1 for n in names if subprocess.run(['systemctl', 'is-active', unit_name(n)], capture_output=True, text=True, check=False).stdout.strip() == 'active')
    priv_str = ', '.join(priv_ips[:2]) if priv_ips else '-'
    print(f'{B_BRIGHT}  TunTunnel {B_SOFT}v{VERSION}{C_RST}  {C_DIM}{distro} • linux/{arch}{C_RST}')
    divider()
    print(f'  {B_SOFT}Host:{C_RST} {C_WHITE}{host}{C_RST}')
    auth_path = ROOT / 'panel' / 'auth.json'
    if auth_path.is_file():
        try:
            pcfg = json.loads(auth_path.read_text())
            phost = pcfg.get('public_host') or pcfg.get('bind', '127.0.0.1')
            pport = pcfg.get('port', 8443)
            print(f'  {B_SOFT}Panel:{C_RST} {B_BRIGHT}https://{phost}:{pport}/{C_RST}')
        except (OSError, ValueError):
            pass
    print(f'  {B_SOFT}IPv4:{C_RST} {pub_v4}  {C_DIM}•{C_RST}  {B_SOFT}Private:{C_RST} {priv_str}')
    tcol = C_GREEN if active_cnt else C_WHITE
    print(f'  {B_SOFT}Cores:{C_RST} {" ".join(cores)}  {C_DIM}•{C_RST}  {B_SOFT}Tunnels:{C_RST} {tcol}{active_cnt}/{len(names)}{C_RST}')
    return len(names)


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
               'masque':'MQ', 'mkcp':'MK', 'chacha':'Cha', 'stealth':'St', 'tcpraw':'Raw', 'split':'Split', 'yamux':'Ya', 'h2mux':'H2M', 'xray':'XR', 'tt':'TT'}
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


BENCH_ZLIB_B64 = 'eNrsvdty40iSKPiur0CzzzSIFHjTLTOZxerJi6pKk1mZaknVXdMsGg0kQQklEkABoC6l0bF52h84a3bM1vZhbX9i3/dT5kvWLxGBCFxISl3dc3b3VHeKQCAuHh4e7h4eHh6//11nlSadSRB2/PDGiu+zqyjc32k0GsfhNLmPM3/mWpNgFiT+NAui0FtYn4JwdWdlqzD0F9bED6dXSy+5fmOdUlkrzWaLYGJF4eK+vXO2CuFp6sMfy/emV1bqJzd+0rZOEi+0ZkEaL7z71PLgu99apb517d+/sbxJEnkzyw8zP0mtILO8cGYlqzC1sivfyvw0a++8j8IsiRYWFEqtOABgZtbFp/M3VhQLOLNklQL41vn5d1aUWDH0IArnweUqgcSplySBn0AbszgKwixtY593gmUcJZmV+PLJSy5jL0nV+8RL/aMD+XblpVfQWfkaxN5slvhpKhN+TqNQPi+97Eo+RypHDKlaDWlwCaCrN3+a+JnKC235d+olml77mfnGyFVpaV5R5mVBmgXTvK7VJE6iqQZrerXKgrzEvfqQ+ct4HiwUCrKrxPdmQXipEoKlv7Pz7tQaWPZVlsVpv9O5DLKr1aQ9jZadt8sg/P7b7y8677zp9Sn8s3fO3+l5U6irNYnu2ql36Sehn7Wj5NLe+fGspsIfYZw7PybefWsaJb698/GvNRmPk7kXtn488+47H70k+NXeOf22Jus8SpNFJ/bCy2gRhPbOzs635xc1eS+j1mWUZh38Y++8+64m2/erNLjzFtTtK2+1sHfO6rImQAXRwm9Bv+WzvXNR1/7Su5oFt/5kvwOTkOch5h7/+fjs/OTLZyy1337V7rW70A+g6vMrj0k+8xbRJU2meXDnz1qS+OVsSK05TJT3n04oT3Ybta6gi/kcT9vaHFk7E3TayyltZ2fmzy3/LoOG/dkYkpGu0qbT37HgP8QnAn8L1e3D/1tLL/1l5UNlV1Z8laXW1d7UWmbTGP4sUmt5S/9SK0Ic8V94wU8r+GO3gbkEWdOhurFjWWIFIbeyaw1tL7zHbK5lp4DBBT6EXnDjt672tOd9ypBetW4pK4PUWs1i7S2I7RF3Af/zw8sg9KEjTZsoxArmetP+AticrUaOaZjztGGeJll6C0PdbFKjWiO244iycr7YjmoTu6d4NDbVtPkVK0h84Aqpbzs5jPgfJAOQeanBIM9qZAy9Zd6dlsjSIpixDgZKfAN2DpACfrHH5X7D+y5UJCsp1KF1CP+7D/zFDACcZs1gNkAoXIHcAf+4UJ8Xpkhmgyxx874M1JOryG1wkax812hA+w8GdMDANoH+EGs88ooKiySRD71JFY4jyByGbxyvJotg2oz9pcA9JAAm8ynRnl750+txtMriVdYc2lHshzB3bNe+O+y+hp8WlACZiE9hBNnskQtAQuYBVNqGiRnN/KbDeANZsUrCNbUjRUFll36I9QX4Zwl/Tj++P3+FL3P405n5Nx2Q4cAE86ZWE6c987ktINIkiJtOcTZPVuFs4TdjV8h4VBtCUB4SfxllMFQ4Sq7lzTzQKXCsQIq7IBTj1BVyzrWmPmYBCCG3v3Qt5D487JeRt4DEeGBH87kkZGweBW4T87lWuFpO/EQjcoGPuT18wByPo/4D53kkurP7No73lSLOuc358mxUFVKWmtPx0FY0hwiCd/5mjyhzgDrLDWgfA+vBvvRA9F3a/V4XaGTiLTzQhOz+vvbWSmPfn9n9PUxbLaBqmdI7fGxf+lmTe77f5SFeRFGMLLK397Ldhf/1GETQfyBV8OB2euXtHR41gY7ap8ffjxGr4ywafzg+o2ciR6d95d/NgksYBcEhkQ8RP4DptoSRHkDX1DTCroL2FMLbIIwyNcQ4fgMexGvfj70FTJCBxEF5smXRtR8OWHK0J0cHgn4LgDftSRLMLn0Yn11BG05O6m0JdU6S5YZgAtzdo4DJomm0GMSx6OP8sk89pLcQCvMrjtYjjx9oOym8DsVwztXQD0pMO6c0fDUIA2rIEvUZamGEmQwYS7VX8czL/OYC1DNADZEzzxusyOE5MVATYwD/ciaJVFtfJdBRwhXqUxCqBGoZwD+tbq7SrG4RTYmMqQakOzV5cwBAXAGNmplwYuc5fm99gYUA6e1EYNdhdMtq/DwgJZ1qAO376bjiok/CBvXJ0dvSRpeEtVnB761vUFFC8XrrJajzAptB0QVsL46AZXgWMFM/8RbApxNKIRGIyx3sI/N/iwGGZY9ROVD2iqacLndI7OhSx0bNB36WpKvYqPDADys78ECajik2oVdNnqNUP6lyifW7AakxIJuVJiRaFHUVtIMi/nJJayMIztrMxERyypWEmw8uM1zKJqjRMWuUKJMcKbuP/YGNnWW1YjDgrku1wiw9C7xFoWwxC4GCCCp3W7Y9pPZGshrsyjegr6o+0YsxIc32i+W9vDRj4TPItoEScgwOqSklUKnDt0XylJpfGsx8GlAJucsAOH36JOBA7QJ5OTwOCCBvEYeDIVLcqKJBmhNIMfUIksO99DNgDZnH1cZJcAOpHzUEud4qu+KvsF5PsLsDW6xc3NhL09somQ0Eq69DZ3VriD5oalBQt9xcHJHel2WLAch3KZoegYL/BqBw+IKpEpdclIWW7RIz1Dg5cd0i6RMnqtVGdSQP1FSomj1iXkxB8QR9yUMVLBmUvqxrR/A2WQyFYjoYav0iWedSpwTLHRXQAWJVogIWmFzPAtjkAmjWS0IAQCAMKhZPZYrL1YoywYlCQKvcQyTm6ZWHOqoaslIh7Ik5QigDRE90uchiUag3kYE+gRzoAdPgQEysMvebXwqQcHrp6JMUdRXFJl65ddsVGMefEaB2VDMVc5lQxg9SsuxqTsuSIIu0XCpeI3PrpjujBqXGfoUc0MarHUdx01YEtiGzqL2CiKUspAmLfxx3co+9guUAaBesjVVXTuPCmf3iyORl3dsrUPywn8wtll4GS6cERoUpvjgq1eqGTniyN5VUVe7POi3mGpgI6vy0+qywFIhlqe1IWVgkIKwAxAeX31rKA+dYru6AeiJQoPcK0xWUcVzaGBIWm3GFbjbJn8dUHc0xow5YlV5GlXUwLQ7E7OS3vBY38y7lVAYYx8jox8zpCwy+Cg8s1cjeUy1LJ8CZr0mYyk66ElKneriphEQgmjXQAHHkxul15YSrphvZmBqIRcoU44feZCGtF6g7BPNgCjnGaDlWqgi/oagtTwMJ/vqqBZpDQyXR2iN7A1nUFqAwp7D82oqvKJwLa1s1Cou9Rx5mMss6XjZynjAx1zWzmW2O3NDPIOEaVM9ZnOuhyiokTXsocivblyOhFDIN6cCbmODXltQhN6H9ZRVMByY8FQpvNZMHJskUEYSTaBXOACcSVSOkfpmosTBpXaTJyPx3tEbNSKAWn9tIVgulYATxeBqANB7mBo3O/p49IpEMeWApqWEdEet6bOCzqUZbQSeBcFmzlZn8nxHKksJSTSIVaKjoseBwtNjVOZy0bJngRoBwGCF/LHaGuJxKpZK0YjYQLYcbqDtfrKJlou3FsR/OmqWZ0catJts1zaO83zWAfpkWQjZy7FpFLc+spGjuUNXBC8jDnZ3Tsy/fnHw6PkdzyQ4vlwcw1Xtt69sv5xfWzX7f+kBIs5q03TddBH6YWa2vrbe8wcf06GApNugJU69uTGYTvQSJ1ui62demXLucK7f/5tZv2sSMBjaBdEaL84tP5wDkvtVk6PrWyVnr67fvHMi9ShaDb88vhMZcBc/tNuDcPgGav/iTc9q9ey482wH0HIh2EVPPguoaaX8jVJyrCio0x5NYqoLv4/vTzg8fTp8HGfLJLUAT2Z4M259+OHn/PMAuk3gbwES2LYfy8uz0meDQJtgmYCjTlqB8d3Fx2tlbD0wtNPFVtgU4nGtLeE6/u9gCGGZpexpLO+OtK6spmFjO1YjJiRX6H1EDBnm88uvZG++jPZPByR20Ut8YugKnE8l96+271tcnZ5tJgGF7FrPbCjKN6z0btmcxvqdBxxzwmRA+kwnmENZyGh1WxQ2fCeWzGeIT4WTO+Ewgn80ctxpu5pLPBO1ZjHIrsCTHXAvYGsieyTS3go2452bAmH3ut60z9mrR2KfOLb9qWQY3reCZ0kUmMyaVdJYx+pXVzyjZIwEOgHVrXbyvnzxn3xXHXsIRRgHVuBYSmWkrWD5jZuvzR2vv8LD32np/5cH/T6PFvfXu09uPx3vpM6A0hUs1tjZLFgnhOmZYD8PtRhBu/Qk7sG0LSLzwgnALGUJAaYR4oBHiM5cmslcM57PIsaSVlKixWi2pR7EA5rk0WQvQFiT5TFCfQ5i1YK5ZpmwE5NnUWQtNiTjXQKbR5su2RU6KfeuzlwU3vvUuCL3kXtHpcZgl94OTMyTS47sgG0BVZfK8xiqKMp0SzU49aX1DcEmw1q1wPv61iG2Gx9SEKsB5ykrQgGbDWrAOoNj7xc/WgySzVAGVeLfrgDrFojSb14Gljf2rmrFXwlINPkjKTYNfo9htRQTrdDqjixKytVpdHfarFeRtyOLJ8G3SjjeB+DxCycHcQCkSTI1i1gGqkczrtnUu/ECtt7MbdCabWX+wvg9SdA+1LiR8aZlMMhj2AgNWLqUmB34Kk1DQXCBJ3Bxa796dWR0mELEOFV05f1fEOUHEPrV/T4i2hObqPs38JPD2tgJJ5X46XN/JottCdrPw0xRo01sE2f1GyPJ868SWgubPn47PzwGSs+O3n04u/rUWiPTKm0W3QD+tm/2NMKjM20JxTgUQETf71vnnk9Z5HEXzesqZxtuQ8uco1AbgIol+BqWvk9tHZCGnvtfL1V19S/CRs2zTKubLG69t8d7b3CTl2aZNyrhFo1d7mxulPNs0Shm3aNQ05VQTEulppRZyLWurVlpiiLYewS2a3XI00V1iFV8m3sx/KhnpZTVo5HxFM8EP/HV7cNBSspUMECaVEgrIZrINPW3VCvawqhVhAtnczi/byjSdXZdZc86RiR/nHKKD4kxvXd/w6rYtPI60hRwuLEWYQRetW3dQVyUnb21h/Geq2JVc3MKtRmMbQLK4H89KKyPRyp0Yjc3wyJxPBuhHGthzdCfAp82wkedBCbLiDqUheYwSVRAC0xrfevcDewU58t1gCfhf/SRqffgEOloasHmA4G39yBD/EC8ibyY1e9f6EN2GnCJWbLm6f1GyIBJYBXoto/muMC2IyHKkFWdFGWtYZcFQXm7FYHHURD1XrWliIwEXuAi1UslByg0sYRHQml558P+1TfBaYRrEV34ysLnAXrcVR4v73n73sHK6//l70KesJSwSABC2bkCRU61IPUienz4BHsjd6u29al1Ol5sheXt8Tpm/ff+9DoPOcnptSx6nlPT2Xh7iKyn8k1haO+YejKqx6ppADTEeyjTXNJSw3dJXwfENVL7GfPXutIjHHK7rLWB6io1AwbTBPkAw6Xjd0/AqF2f1iEXtEwSGt8iuNoKf51uDwnPOJA1vn+P0uluLPjGYBUpcN6BbDB7S3t7h0cZGucJ/UKPXW/aSSWQ9OWxsLJgut2vtbhas797J++83NweToGCpqW5NZFrTOVNlqaPw/bZ1isecrVNx/LZM1nQMumDa3mJZxdXyROvIyUMMQYAkZ93pt0UkcIu36fN188rGNSOsqRdvguS30dArYdLV9SdCVRCzWynslTCwPljVqkEqB21lZsVz+QvQa2k1XqaYkLK1gjjQaYZTTfBElvKs4bASor2T01YQtk6AdETLJ6fwchxOvThdLTzk/xJsdULeD9u3wXUQ+7PAwwgCHXzrnJyOg3B8cmqXNUroSev2UkeoMDUYWqTKtZ00ZARdcHSMXesvkPPblZfMrOapl6Tex/PvOlwnK66lXmjn/CsL2IXpfNjGxkR77/GIXfMDYABddmfW+1WaRUtKVmrpH6Rcyw3IL4YSK3M7y1oPWfK4nZJtHrpWaNE9KwVe5nYBSmikvYpjP2k6j3XSGfTmndwzWx5aY76EP4B98cQTkjmCMCfAj0qVT4hk7VEm/7LyoItL5cJawIe0BT8bL8oc/HTE1FiD/7Mwk2s+GWgAXrydZTyfJWEEn6fX4m0t6ShbgELP6fu3p2qPdNf6/OXi7O37j2uIpwyzMuv/lrBXDO/2wNcPcBl6ILctF7+cM4f9iZj+tG9d/PAZwDw5/fFZ+P1NIN0Kryao67A52sG5MvbvMpwttVFIpFez4WqNpRSPxxfjtPeuDTLc3uV048w8Nv4gThZ/e37h5jK7f/7OLR0ov7h4HHItMqgAeq6P3366GJ++PTk7p6gCugbetyoXdxWJkNNU3ZVSbdRxXSx/zWVl5kcK+iDixYzFCDVjgTvhXx5T5AINE44RXARPIDe1wAnMvDStV9uHp2SKnuOsO8RY9R8efK6ABA9CizngUGfG8yAEMvCCBINX4HEnGawjmHHEh2AmojtM7seU9vALJ/atX4gB/4JdwJKPMmoAloU0begQnPx1CBmo41RlKWZFIaNWqxkjRo+64lqFAC2OdmAJz0thZ6CCxI8X3tTfUNi1ek5Fk4U4L3TipapSVUuhlZ5T7CpBhg3Rr0AIV4zLCx6JBDjD2LXS1Vx0IgaIAhzRpt0SpDEFDFPohrn9AFkeW0pLkwn5tiymJL7M0nqAih+1ZCXxKX2URxDyLvXgOi0tuk5LP0CPZ21Wcx1vULJwfIzAlUxGNowNDhd+yPlHj7ZTbjvvVx5Hx2wbEQS1btUy5B32W7LJkXFOJARW1GxOqfkpNs4ohham+UghXRf5AX0ZTkc028rMwnFpaJ2d38OkCe8zL1j0LbLXWpjnvhBwDnnmwm+dfMjlBsZZiazUBzIARVcIDQ4TJ5Y4MtqVH2bQetreAb4Kqyjg+Bzdg2RBjN2QDJ+RpLJJBI1F7BDo9bjEtNQKR6wdKLrCWLAMPmuomaHpY85txsBuZOOOHkwkzGAtxJQ/jmIK+CLGnHBfwCcAKE6eGdGbxkgwUNKU3lQDV6rVysULwtOuxgfLQwAd1ePGg+ws0C5W+9jQRTimKLEpMvMbFLCaDwjjo9MAGaedJVIt7ux8efcvx+8vTv5M6Q9i2ZOTzH7rILXQrja7b2GIO9/y5hlwkWgZZIOeNV1lqTVfLbQohRhFEMPVWf91746qUzF69HPi33IaxTKZJkHM6sin6NZPMyt+fWidXVy4GOAjtK6CyytMheYnAe6JWCnrOFXSKs0S31umgx6FPIrwqNe+i2fj8KnHxoUDqDgALRNjBt0CqUS3g8PeHrAmfwqZq2qNvdl46d0NoIBQ18dp8Ks/OOi+PsqT5otVejWGxrtCbTPDDend/wE/WPyhgIPvRHfpmC1Hh5uJfQ+7/vif6vdR3vGDYsfxI/V8L+85dwG73q2vXfZ/f6+AgKPDw/0qDOxJDBSCMOk4eMef1mNBdv05tFBAzcEazLwSiNnPEbPXPXi1jiYKqDk6KKCmd7T/6qACNb0CaiqRUkTH95Ho9MJnDj0HNiJwsjAmTQ0qJBL21syLPYGEQw0Jh+uJo5YwXvVe79V0/nFnZ+fD8TdvfwD96y9fzj4ek9K9d7jz/dsftYRetyvin+FZT2DGUwA2ayb+Lys/pZipWQTyx1SLAZYm9iYAWYtfMTaayI+SodCsa2lNqqhy06soSv0xt5o2IQl042xQKCvavb0K0DsW1lWagglL0AHHdQOtw7Ie3o0vTi4+HT+egihdLPxFLmRTa/ggGsDYae/GZ+cXj5atIsAh0PAogTDiKkEz7SCd+dNg6S0gK4rmnvUVtgxo8m4dfNY6WAxNyOdURd5ci00wSYB9fHb2+J7QYfVaD1pdj20Bq13AWjTB48AgsOVaT9b3UwglPp18PpYKl9EQ4+c//vv/Yp37C9QzzpEpSPt53lZekCvLdbcACTvL0CEAl57haumj3tLM5Vv7xluscBGKKnK/usMMx/AheBzJwYDft+/fH3++ePyPf/8/ZeJP3f39Ye/N65fLB9HqsIETuDHqf9XrPWplTz5/8+WxmefSpnVj9Ohs6loVfVE/qilMYM8LRYxea3hQR1b2ga1TE1cKqMsRVkkwlK9UsJ4Q6TORIirAeeVOZe142lvPNMyraPVGm4n0P/79vx2USFOcC4ehXwThdSo5BkZJU1HokITwK2KAcmnafjiPICOm8lIXnzARmPTDYz5zMGASjco84nz4NMbUQkZsy5MNcVYEcSzqHI4KuAEke5xtDlrT4h5UYIzkQ9oxKMq0TMHfo+oAY5qqq9bt0ByGlBvaFCTJLgXEgS+iLVaxuXoaWQEKyN3YF1YH7EdVyBxsZRe+/xNGGcRMoMfOORKDOfgwFIbuG8QUPQhEDwEx0MBxWTGaw0p4YFbprrdewOJvHtwNBPj8BiSJQZ2oLwOjYy6GSt1QI+nDg3wQoVxCaaK0tcxW2md421jl0gu9S58XL3pRLZkADmZ6w/i6ser5wrtMZSfphWltQzGKbFOgaUzDPsZX92kA9NO5CZJs5S02woABJZIx0dwAJ4aYT0SD0C3+zDE6tO8iipNjRlhAooEJri9WUNbDwgh+pwHGZ4WF7TXvbakY5G9AoxSzB1QosojAAiaJljAjO/tdi6bmVAQ+5zMp7Z0vfz4++/T2X9k2eEnmVfzJyMBtB/GRSOMnlcyBa9MgE9+ykCIg32SB+DkqKGs2AAPrMpE9f7m5W/ADRkLktfAt9PMSN71oD4IMvDY2/ChD44qQPrgI9lxrIjhDltwbZgyBYRpQmssTI0Gb7yIFBYTARoFJwWz1MPJuU4VobwexjMnRTMQUyQkAgy0jJ+SNFYKxHGQxoMBclTVO9BoViSDIlTSIsNXU5NXWBL1C8wqUrasWSckL76HTIALHK9DqgPbmAaubnLgExQ1mCajoKgkjlKDVlTWXmGMhEQIdp4KHy6jDoAgGCU5/eICsWkArEdwNIUnqxquE7ecMYBBvM2462gooUl3PkQF8jEkiT9uAyAq0PQ1r/t3UjzPrz6hZHCdJpEXswZhEOp8hC6mcVKhdER/OrvRpJeKH6VMF5uMfbWeLOcZxkRsP5cKPnYdJObHBmqKHU6M8zXdkuDdyprJs66vW15bd/hmYXxNzscEZC7NBahVCTsKzrXd63vjMMXb61gM2/mj9G2jmVCukiPox8QKXnienmOopCkGzKUBKbcsu5MkNgc1VisvZJvBxcw0HCUOb5eiIthI+fPnLZ1uR0oOd+WGmjIIzbzYH5g/wP1p/wCUAVlgSclIVxJ7D+IkAQvoQFpQeaHeivaJYGGIfSB2a8GNpS+EbD3CqasvnoslZlPLGrj029gIy40+XAjShO5rd79vOmhkrWqxlzoSuSRQtmiUSMaSoZH6mhsGMf2imjjTaNbPvFPeEPF0vIVzqCXIwboI0AAqQo5HiyKUuy2S5evSZjkWWMVrHAwzPlTY5G+USFZnaPFSGCKkoic3o1ny0/lbzPKREHGlz3S3pqwLr3G4lSvVPJkGUtX0gnQKlQlHGDBOF3MnRcaX/JzAilWqcY6a0YI56uYgmwHbl1CqyWTMdUIKkNDNbq2tJLhf5sxjx9YMBWKkcQsxiaC0Ik8Y9DNTKdQkyDu4e7QkkfhvN1BR1spnY2QTxO+y2Xnut+ejhFe5MqSrUAoP1+OLWTnFBJRZT6ylI3JQBSyFn2DXpieQj5DekoxKc8oMSkv1iiMc61MMnQPv7L2fH44svXz6x9hrgVvOD7cVZC/qK286oKQM50oUcs3CuJWHK/WpppFTr91DfdbGuX+/Rw8ZIfSwWh0+A6X0EadlXbzT2S17fSkAFcAIil1vMW3HKVct7HkTd8vVZlT/uHH/+9uRzjkhzL13zEpRe6srfRQYFqdlw39lhaw/KajIq7b96c/hmf39p0y0e//G//rttvbAOX+F9H5yhu7R3hLlHFeq94WKv6Rubq8waDw7pE1qjzA+93kv68uVjocArSv7L27PP5oe9PYbg+OysUNPrI/pwdp63jVmlfRDvycC4rWNYe9NKDVZGwAAwSfqxpIOmnG6/rHCXEjScKAGNq4mCPSdlBzQPTBGlhEhDrYyEBQaHhZmyaNq3V8EU/cHRQpAOqE4trwz1+BD2rZgIIwQmS9epwCouA32RgbNlMMGULTltiu7XJF0qZHMjwcH+EMLSsyI3Bg0WKA+cI7sX8nLJx5fG4lKIIWu1pBloc1bwBwYXuVMm4uTK4rJpswaZWltc8AiOJo5fB/TXRbAH8M814BvoL26x7UHhXd1bEqarxK8fcy8Mo1U4FeHDhTmFdq2ZBOiqIt50xN3xdQSkDaorMJ9mQ5sS0GaELyvlY7K2N6KonkfWUMhpK6cRxLExnpJ9F0qU9Dch7BbexMeLIApkx5GR6VqcaCbDL5N+wIjbYMSmWg1DNhmjT0LA6WKBlnJxwxyCnIL2nIG+mObmYmu3yFNduZQwOrtb7KaYjwE3JN0BBPB60bwD+jzhYuOZj9cviKmrl9Kkp2yhzb5mzXI2rcXSIFQ0Koe22K4i7Y1NGzkTn8jWn61jS5LF5QTrFEr/ZoxKa8NgVgL4AhdZP8qS8HModQaT413fGMMjN2fsH0DL7qZ9xja7GROftQq9G1jOoW7XRwos05yjxvXKS/W+B+GNWLkAY8DRgRlC39rwxSVWx59taopuJpKfCzQBKUORayRxr7ppxnmVZCDFHAZwTZZjaGcsaQpvUyQcMq9Kx+g0NKbZSTczsVHBxRDz0fgeCILWkYIJalyJyeRB3KdCywDduYZW9sItBoda1Kt4UfP07efjT+PPXz4cn+uee+jILGw6ompcWPDOmxzrZuwISiF+TOKmST1wLUb/dvJdtKOVlKNgYGX0rK1DzcUbudk75ZFyqgO0zWai0TPyxRD9fhLHLVweh/TEuz6pqcvsWiXORC2YQoxnF7pOFpeLcb/iciYJnVW9gfmANfW/6nUfrT7m+PLx8T/+9/9mnUhyNjY6997sv1w2H+LiduX6WM9PhgF1TYDiv1ufgVoVJOhxLFgEYREjOW8aQ77ddIyOafdkPUAnuyaOKAynIEF+yYeW7ivj0GTEGsgaaX8DxBRchlrKJzJe07tysqOVGN6/QIy+OdTbH2EU6Dtq885s7Q5WgmwnzXND0oithnoXyFbHBdfRqADBdJIs6TLsU1ChzZhDaGwV5BcvPkOlS4vh+dn4ekw/uEntpZi2joIUdfxv/4c8ZCO4q4XXn6DognrE/ANiguoeTSIBVOAGNCPRsb4eWHuKM2qMsa9dq6U5Tt6HU7xrz0M/R9N1cnEPjNnygXeJ7ST04LTSVRzDF0BRrgSRPDE4ghjCGYgHRt+4chQ1VQBvchC5K1WJkpoim/KlX0QFo9GUWNEM8Rq/9joGcuyE0U2mG+EuhscXRUBEq4701+4ZVu5fb6TTmmYFzpbe9Ao9TMlKVMCn+tbf6Ay/ETTyZz86QD5uAgDoHRM53YuRw4FzNvUCqtoMVFwmkXhV0ZqL1Q3g32anf2MaCkFxfk9ROFAZeeSZcQ8Ers3A+LFaVlTiKPG969pcRXaxHgdq+0ZDnFQU84lWrSwqvNUrjHqWMiD615ICuXbibmfmcGpUlHGVhkK3/403GkWkgrlbUkycqqr+rjaT+qVI2SSiw6QvPOoWHzULELy6VKht1nPXImTuyTOvt8VsgFtvdKdqFubgvp3PWcPX3AlvAxCJ6VV0a33uvIVp2HCtBoOsVezokxJvGkclaci70deudYNQ62BqQ3dT44Ql2IKOS6yWVj3KoqBBQ6069RqcWF6hGiFWVmS6HwfQVbUpInQO1pRoh4Q+a1sKuSK1YdemmKu8eVPMUbeHo0BAnCb5Fl6eHpT2IRO9FyY9oNKS9wq34HrVjpwyD2iQem0V145uBaHpRiC2LI3dRdIXqrA10nVw2l3LwanaDeF1ZbRK6Lo/2y57qqiPGhcTLrFj/sYO09lAtepUtFEvSYqtS1SoxUMtmqo6hKMkaqTzMqYznY4MmW6sJMiBQrQPehJ+4F3VAgWyD5tOeyHdFGvsREkSQw8DiZvHzoMOhKhnhAdL0EF0mgkLRIlitkHHpq7urD1NWL2LVrmHJnZ3N6Gu/5/Qi6S4keiY9ZQ+bxx/dHgRaaaXQhVwRYtb7ubStCkWNyhEMJWYpaKspf05SbJ03akyHnGsbkFFtmn7EgAZ7Eaa/tnfrhnE4k5kw8UDpRiQ4aj/gN+Mu8KBX8ibwiGHzCCta94yWqFbh89OwQNYxE6TKI3mGYZz6B8c7MvpwBeWp75oH8acHZUT7VhjP18b8tWYMeIZH+nYDTL98L45bYOwj/HkpZMf08MM7EbdUVecr0N7Drm1XEHdE5+L0OlmAwpMQXfq4BJo3ZEAKX9qvuoUXvDozeGWTRIGcHs9wmMD4aVvDiTjStUukE27sbjrD1y2OYumrjz4x9yBTlmM5WGS9mEucSEvE7iPgOj8qQQkZB2KbGJT3CdPqrwKcnyS3tPpag6cCtn0mBbhY3XeGWetOJbIjk3SnWl6A9mhFuEdsFpCmakf3PgzuvqcKnSNDHo6NCxdqsKsWBGmFTJLFEhYlJwEOHTTAu90W19Z++1e12r+MMFT6tbeXrt74MjZ+cLsIzSzTN/QndcyZb5gDoFp4oCPhVZUraEUT+AngzmPGIITicvCQ/SEpVvC+fJQqh9F5GKF6/OsrWmIiMNhypyBVVqJBm6VnazUPBLfqGmh/ZspdAGzoeZAG/3i1d2on+CBnnRoizFLhBnUFmTHmlk3BwyqMZebk/uMbOerZVU18JXWJ11nTRWChmirlAoMsNL8HBVCCqvpIEvHMKpiRlAe64X1CuOFYlf4MuzU+hrAJQrtFu87JgLj+/t80uiXUOVAQC5QN5Ie0SpDJQrkZfPKqpNTY2noxBJXnxnFySW0PyiqrS5vZ2WiGKpaR9ThZxAC1osAod4Lz8Dq6NGs3PktaAVr/xtppVSFTiv47Fq/PcWIWqAZbKHQR12SaJYN8d3FK1eB1QPj8DJHCRfQA65A5MCSD1Z6Mi+fPRNtfaUz+zX8fC58eCyJPWu2SiiWFHqNUunfJY8pMi1YJgL3etDrvVRXytKRc72DBWTVdhQLbtVLzMieY9gUyNPuOlmqeoXy0keeDjI1DSiQlpw1wExBj7q8ildSopMUFbfljuk0Gq6kzUACNPGKwozvj+xrkuLrAYsKb8HrdVKF0/wcuGnzQuLAGupkWtUCktRMycFp7MU6F7gMaILSUzmtHg+aFx2r5x/la6qswCA0iIpiI63iC6jeCpyMzC0NxSFQCWMGUVO5Q0iMFjOJSEK1DIUwuc8xuA4naQYLjmp0ILNYgxLVeYS0gJ9tB+nvMUCSLMkGcMMO9QALmTil7qXyiHHCTGQbGlYQNTH8G5zYCB/CWnY0Wk7idEDzjQBBhVITdCAAK6Rb2eOQOKqSVQONRygO7ebTjtpUPSnX9jMiL8GzyXlFKg0PJS2ilBA5Bfi0PJCcyeQqKKfxaqBkLbyMV1mwCH4lXqjKCQWT9W3o8/X42r9vssrtWuos7aBwjD5XtTmrpHsvW6X64cCIvBNpwYPnbUreR82uK0QK8VqtqtVyidsFxCAfHncUN1v6aB+gs+pocOGT0ZrLln48lQkRs5ZIWRw2nVt47688IsoXgiu+TXPc5NkiI37gGoArCtkoYGFIV7Dow8ABqBMwwPYqJkoQ1CFTMVOervxWQI+QVThF0VDA3CWwfLRw7eWjMZQjwUcnYRAYxJ6sX40rfTdiRJTaofoFKDxUwl+wMPIcDWHM0RBUTzhzyRAi6yiUE4TnVMNZiOSwDlKXW3CEb1vmh9N7bSwwngMomUkGE+j1IU0zpDP5WU/XpbyoaA0Vq6AQeVsqTUYwutE+5gJ7PL2RGUCW0pXTBHIzrxOVR9dqQQUYIMbgdDy+LSbWcF6DQBkGpQ5zLdFBgT3XeqHBkg+pAkgzDSEgXRCE+cevDDtxEVOFlvWGcjgkX2JmEPwK9LEKQYVUYPI4yigSggNcRtGsYFfGYsKsVpwZI6XtIQt6mPWh4NCmGTnKK6A6uQIt9BvWMeNcM+Z3KzpjhBRoO4866aDBmBpRMQCUVlhHVSow1g30nbi2flp8EUVJ4fS4goy6bG7Fpd4yXviarN3ULVWXkrmJKZMl1wK5PKpoRj4J/TYdqhrz3EvfC4WDLYx9ME3bmNIURR2Nn0sEyJMGWpE4zWb+jSoEgp2qRS6Kv2zKQ35OR4dtfU+RcKhiZLFEDBa+rMu1QN81DyuREiE4+cCAexYA5NxTpAK0pyveXp+TKKXqBLSaRwNULXGcsGfNPVieCWJ3LYN5DFBm5IiqqJK6y/BgdBLuPVRD3O6wiwpIGU45E8vV5UxyoKFOTc3268OaQmmMC4h15ayW9RRIStzcqFiwCKoXd7PoPQ8951ad2jRsH8lai4eaR06JW43xsJlgWatZPOYnNQ8KbAszU5Y63lUZb7Ewq6LrqiryqvN6lK5m8EE8yPjkGn6n14AdxdyFCmT/t+iJvn9RDaXgqaKzOZPzkyTfWTEMwDkgeQ9zSEQmh9zcYfymUz9N56uFCnRkl/RHYgRaGFPa1FA3i5I1OO8QKVmxjMAmLh8Vd4nXRkvCjmMkfjpZCgojzttuu+vq85jeYe7r/K26Pp2ou5LyxtG19kLhigb8ggsjL4WOAWocQ0JWSUcxEGIbtVLSSMLcRpoombGzrZDgc3t/xzGRw4GqtNgSFz0i0mSkibrkaqdUyTpR4BjjWieL8ACmdy14ONoaBRJKTQFN/A0islTdM1iiRE+5LkV6OhYrqVCpnJKp5FMdTx0KPyD8WIPaKmKVddXEHcHP+YockSx7q63Jqa/trlOutb5SYxWv16t/WFu1QofiYQY+0GCMcxYVuL+NCQoKpmyrpLBVx4c6TUGXGwFL4q5GV3ct/y6mDV598U61XkVJNuauNDMKybwIKNbjXldb4+MXXB7RL+6C5rGldEsdfjZC2z4U/SqrvYxJkvwMILQR7pSacQxEVTmwwqdq30ABLQaAUBy14F1YFQmi0qVQjIMtPcG4i+SY4DjDPiFLyUmJZW0lwMJ5g5YiyyklJac08jMW3FbyRRDHLdCjF8EUvbs05DBlqI1bWtAG6DNF1Tg6iCZLblIGDjSUVyfMQlCNMozC98KqTshMYZZBMA2ESvWdQRPuQ7llJtfaBczFHDvVejoDorgbwNJRtG5q6pwT1vsjg+lzcp5QjCe1lZ5O0knYO3jLpqKS9Vr7pip+Q3XbkCuMP02kjKq1LkFz5sBLvXpQIDg5iK4knYH4VRqOwW+wUinbiJeKOFrIe8SOCvv+b5xAbArQJ08+BTYVpVWhWZgi3A62toQoSYHFUJ9msCsMg1o45fLX/roBYOPutmhHSBTO7dyuVgLsd9oMprAJRdi0DDl864w+65YSJlPZxCykNmFScYljVGerXtKLeKH6wt4UT+VFfq5ENyVYzExU8/jqsCHZsF47jgzuUfywZZ3OJmWxYGSogtXgcHn9ejI7+uK+swKY3p5Zm4AaV0u/BUdt/xY8taqS3DLSfJZpZItm/k7MW46Gwb6t3Xw8jA95PYYTeGpYOA3+YPDkUuBOKinteMKuwP7yBnPPgWQ1WWfrptfUU5pLZED1Unta56sbrGKqavX4ZIFWs+5nhvtGaosCfPYcRB1KtxpPI1whZrnGr8ZkMcGLruyKXlaJTMGeUXB2uyVNmQ6PTBas29FkbuaXbfEDlGzmV8PIvjOBlxqsCChRMp9si8w6k+A6LE5AVdX8ICzZe/1A9mWK946ISFjokjql22bpkWMguHSLAUxzjM0ClIXRpeHXBGbqJwD9tQ/Z8BGWjUt48lw9xDheUTLAyOG1u7ccFxRoscAc8NpB4VnpT68iPvop7v+jBAGavmTDeEHoDtnv93QnWtVTYRTp7b2kyGI94Vu/CvmETR5pd6jAHan4cnzK28SLg3ylCakKQhM49gPIvzIAQ6FMTvBiBvKtJZjXgSxDoek3sX375fwC76yXl6rxgXd1XQRtstE9QPk6NeHrZbSbhAqLI7JGlS+xcbUbbPQFbSKu2Vl497szvMKwX2DwU28xhpHkYF34xABAiQAXZ2M6plPwH7+e0iDCTxuIa4CTnKgP5/wfMJUudBiEMO70SvTT7XbpJYyQbwyyZCU+RjN/MPfSjN7ScHYLJLN3eESvyfRGvNqmEpWRJ4gtKfMP80VweZWdCPsgtbZMzTLpeLqk487zRmeVJh3qeweGuIODYLU+gRY+iwlL/U7nQY39Y/+B59xj5wHpF528Ba4e/4jz6huYwIMHfHr8A+CDX+Hh8Q8PWNmj3aj2vp83rNY3wP7Yn3UX6sN2i03Y1h9+CmtqaEySYHbpD/7L734C4vViGBM8T/VT47/wh58a1t7XnZl/0wlBoX5j3XpBVvfVto5/PLmob4rr9++ght7Bvm1dHJ99b518ri9Rj2YmRxhf6K83A80PMIz08/jPZQTjMAwebCSXCpusckHjSUhuwzbgHep+tAEyZ6ccUhnpJsH7rzZWh5lM4wvfHEOBKgVvnzewRw9c9aM2gAt/nuUUkyB5AiWwOINPIFUwiWJXIO8yIZ1uRat6a3IiVxHpte/H3gJZO826LFvgpEn/gPrju9V87ifn8nKMwy2JVc4SxQbzWfLHMKIYnffcmpgD/9+i4gdBCY+ElM30nA/PH2toU0Z/xYF3efxzzv8LUtwfNjA75vf5LU828Xt5EZCNQolgJ96Z+Cg+U+tXP4ms7y9+6HCdyg+trFQX50i/krnOG/6dP7XqiBbvyywjqYLV8rxHAnqY/ULoKlhBYSDHKLapTeYq2VSfEblMfzTThOTHyVgh+huNyom4oV/Fts1mVYsPOdxMOdX42DipSjgpRzT5rQfkoWn/EQX97Jdhr89LbiBLQVvbDdB/4vj8Jw9P1eTW9MSPaKST9xy/4+AEa3RGDtX4d1Iar8esyuFmCT28sPadYX/vYPRUliBEBUrLuT0citfR6KdwQb5bkN4wR6QB/J9CyOmf5OjAR7sYKCEnjvIuiGp+d5v2c2KsBMIgzBIkTBAkru0kogP1DaoMcqJ6i+8CR5AiQlVhIvlS0iqrVKfWEXvIVDYi8Shuu0PggDobRm8q5i12Rwxo40EM7uP61hbRJSIJAEYjcgMD1mABmPwSpwVlhRanhe6DhP2H9J4PtFNCxbz87XrvrOG1/z+ndHOomTX8v5jOtyDuwtz+u3X5H0XclVM7Nx/gHeH9KjoggvspFJ1og2IJteNCmECiFTFUD0thBtG/L4MXBwj/lZdeLYJJO73yYK3fTNNF+/T4+zFZrbJo/OH4jJ6b0ozlOO0r/24WXPpp1qwcsErQ0jBASMQFy3QFZJu0BRw7PNhFzROw8GoCK2U49Vxa5HQpfsYBk9dJbhlT+beR3eqm17y2cZrcMBdiONuqXqSw+9jXiEssGGiHjJbD+kFkrg06ybVxb/+m2nJyCqOgpCzESYCAN47Op69X+0f+997P8ygIot6r487Ls7f7L3t/OXj3p/D11P/rv747OFqepD8MTE0wXuFlII2P/xKm/zq/+PX97uFhdn122psdXi/m71bh6V8Xqw93V6ef/nx2c/TD7vTn20IFjLzdSuy1CWacOrSQQ2i9zB9Lysb3Mmkz/nYrEagq5Ck+BugXwTSvcDUx69Mmoz/he34KGFTgV0CvyuC4keWMLCW1AFfAu0UVOYxlQ+Na5PLkjK+naW9PcYp23NtryNQx+rTcRsmMKa6a063FN7eBMgNP+NRyAVDf8fLFcRJFgol5FMxZsDL7yetiTWCKjgMYJL9EHP46aUZWVcZaPT8XqMSfYOpjEBI/mY90uaBwZbZZ1EbWSD2By5xWVSXVMokBp6GoB1yMzzaA85QrQq6rKM5TtCVddJXwhwWfgj5DmSrLXV0Wlbpc31Z1j+s1s4rV//8ku/9Jdn9vstuoEb0T90asU4nU3RLb6URLLwbN7JK2+ub5PqEwtw+0BGFxrzW4ax49W0wWFSBI25Rl2nPqVO65XaXSV+C9uvD0ysPq6XpiPLDZPXiFqrSw5EPKUfenEOOLLTzUGdDuBPLN95Js4nsZlairmkPvDawHclmdrZZx2pSIdR4Nyt5uRv4nYCeC2qd8OBnjVA8oMkMTn13r4BX1orJgEWNFjKLryf1YmsHxXmcDH/k0ttPrIB5HcfarqquoCtEhP1w8ubSGWq7ubKd+HQUaylisnfSBwSTsDn5m9VD/CilmX9dMyorZF/K9ZCXPvbn9e2mP1Ngt9EP/oJwSHu11s5tunclbmEbLJS1pmiYJ6L2Khw31qTGi3gvC0HNRWt1IVwwPLH7HxaXvJnKoJiIYyfGUOvHAvgnDBiQ1RgALfkJFkJdte5wwTzB0KU/k/b2XR69qYMa8eBkoADmhfTmkv6OXL1/u9Y64JvbcyD8CVzh8eWSQKA+DxjyZDq+ndNo05iuAYO1sly6KooHZpZGB3ONltqJ5la2gX5igzQrVb7yBnTqOGfDKLYqHtVdvhbC48hzxPS6LfgEhrucZc11OZX8AvUG+6Z2a3NAEOw/UlMUMQJjF8d9QJV7yml4JW99Dr0sTXVQ+96eNkXCkEw3EXhJk93kBI6vJaHXBptgpimDX8p1de2DvFlIn4goEeKqQac/xXCnLQ00conolKQSQoUtHfU4qIBUAShLU8+RN8sib4pkH4ZzygMci4NGBNdutnzRrGUClAC0KSFjWjgUDqpntu8SofhPeXDwAUjVNTXEBT7+sgmm+i+tUiWZNMheGyRTUlQNVFtl1QBMmDCXRwIWUBlS8onsoD2Bt7S2yK2UdciqbqRTv+PtYI5+rhn8WAJwYN5mP+x0as61aStYIMXVdmq6i5oKrRlNFmlAzidwM/RA9qmbirgEMJCUExcDutfdtdtIL5sEUTUsYyXigHPj4FQmqMt4/BcbEXrTje+vD6UkLGHGAEaYy6+LTudUMI4stHNb55xPXen+VREvfWuE3IJSL96eOAbairO3ADsLUn64SvkShYD+WaFIxXq7ugQaSwNvji6CRtguWIgXA0F6hIWlUDcgcRsVPKBLzAOY69kgb4L+F/wXhBH3rZbNo6BzAEEc/06XWmXc5sHmm2K7FmxIDjdtxCjGVgfDVrJMpKwAlHQzFpWZs4BqwVjNyERGDnIgc/fDe9vBx4YE2yeX9qlvAZ5lA5SDx+ODI+9nBWMkCP00HORuQKBdDrz7UnbQqnYL7+/Vr274d1fWtmsiRWeT0XbgmlYkKeAV0i2hajqOWpJU2rz8126BpY1bPd8jZr7zZ/OWr1y9b08PJq9bBdPa65XmvDlv+q/nhwWR/f38+ObSr4JLHYwXSsQHXoM+VumivSKlO8YJPrjCO4qYt89o1mSpbrWnJtXIFcSyuvB/Yk0liO+uQBfoyxdMx8cVzVXBwLUyv2GfJU5BNVQTtdUq7FxwBsLCR1ZTN95WTrNP2wylonU3HaVduYPFWAB3fmsRJhNEF2skqbA7VnaCoxoMsoAuqgxC0QLoE9MPxGaVAecAvPcKv/nXkbrzagkkiXmUDik7WngNfvfLvmvZ+d8/v7nV73e5+t3vYPeru702ODo/87sEeaFZ7XRvvhRJ42K6ZqRdneDkPAIntMVen61xYkLTTbIYHlVv7e/1RwQ1zyjuvC1gKzTwUkH1r4qX+0UF7lSxSb+6PJ0cHAs8oNdszn3HeTvjYLyjUhXimNIFKwwfJ1UOnbT8O+72j0d9xNt4sfFIKq6ajFBQVAlIwRLpAhci96qACnTCrKAy68wyQcO3zR8FuZZDqnNOqIMzOhkHXtswGAosiCa+6pyMi0KMh4HvkOL8ZS1GoUzzl2cha1ZSs1EOehOt8709hhlJ0xABedLSYfK54RN3QDFSukrk655Ni5YF84iqD2RhfJt7Ml69VdwtlCV/0xmKrQ5todn0DdNQhiYtSS9YkjNOEfq6xqkIlQfVFhS5GjfQsWQ+O3tEyVLp2jTYh67uLi9MfOPsb68+fjs/PaY5g7JJ54l0uQTHw8WzsLyvgCRYsM2cwWdtlKnouZ3gmdygvsLabKGvKmbNQvwigqMbzpBra3iLmOBO6bq8ShzQUnV67Zxs+hkIUV1hNFSXQ1e/xwr+rXiRUc4iNxVy8TTKLpqBexENqH5js0iOTn1iVpgNhyhGftxJ44rqgcCyPX/W4WvlKh3uP1Oks/awhdzh1VSfITiSSAbqhTB/Va6bAzmfRbXlrnpn6VfybKEL5Nr2Qx7kcLshWkqgVuhBJ01xgm0I6NRc93CX0S0hLK4Sln11Fs4G9193ba00WIMr2W56ftnp7r1qXU9SJlHopH+qGUdFLmXsX+i8HCkenBGe2UFBO0V142+WjJdfb++vpTOcAJMgEFy2r7E+T71fxJunOt7CM6SgXz6CZn0WrRA0HirJ0VDkdc1yl6ZbrOlW7ROOaAdIms807MOv6ss2YbQfilmNWvQ7dRkEpmF20sIq/t858HhFLOBCKe7MzvEAB71+Az3ZKhzFxg0aEmnatEF1YLM+69EM/8RYWnWtpl+3CBN4iumQ4aUtlYOOGik2RjHlYB4pp1SBAEcBAnyrqaC/hXOw7204ti6WrYBiQZAVCTFQmGh8MJQUCzQfxeBrMksGQTqHugsrTAWagm4boA1uFOvt7a1qtG0ukgOGkwjDvWp6IM0YA2zkn1zq5fWu1fVSt0Pke7AHfjKa1UmFBXjegO3WLxI2DRx4K9i6FMXIUr+PdC53NbbletOQNfcoew1WpZKqscltkMwmqJ1enKIE6ycSeaT/O8LIU8jWjaMf95x/OWOcZ4a2yqy3EbrMAznrDRIUcXnpxzrL5zHdpvwoJAB3LB6U9q5qREPc1Deh0vC2CuPH9H4hC7fwPOZeu3frCjYJxitu+tHUAdbESiVkBgXjNIXsp/rLyABNLubnS3TEOL+Gew2PVhj5qq2JvBh+rtvXjJSq7pCGKq88wUIeHZfb3nPJBKamLLwPQsMazaOkFMIdvb2/b00W0moH+lfiocqGooyy0HWB3prOwNb0MOlAFXim3s0bIQPtQ5yuiz6V2R4drCdgG8bLK91siqV8PtchCG20Dvdf6BwC9d7T/6mAdk5P554tVeoXRRqoqkx+xQsepE07Ma9ZscpE1EbV5dTsUKi95uNUaKNXMg3W1CJ4g6E1EYBjgPHRplgzwj2u9eEHYqmO7eEx3O0DFBsw/DM5aJxad8l1tHlX5tgxt3MRC0STf0XKJ6y61uWWe7KdBzLmY4D+2OG694BDTC4paLU8DcDy7Bd5a2lS3Oi1CI5JfC/+zi6YluRiNA16LFpglAFN90KCe/9exaLT/kFXCgEoap5287ENusWZm5yobdotNKMKUoqXfkZkGPvDDI1/UCoBlibqDZ5VwpHlVPUewAaiYr2K0Blub+Ne5Ez8qwTvm+ksybGxEVj6QDyIy/VMyC1hyCvqtVqXiYMHfaJcXVPlMk/iOeUbhH27XZ4P+jCj1WUZ3wExubb9ZY2u/2WBp/82s7CndeEVDeO5nGXqK5MYcull1W1KRjOkz3S49RLrbVu0XBuyPbLgle7a02Z6gZkzG7JztrwM5h0Gs7qrMytJUrBpcTfL2yERcxbsls7irsuXS9ckDkUuB5eZABVP/s2ZL4KBKgkVQzSIAJ1dfrEHoKdIOQbLLBskTFQ1HMJ7XJBTE701+I1zOu0onS5AKIKWMTtB1/lzrWyHXLFoSxWxRAonecNto9Ju4W8RCVFnn371t4fmyXd0Do8Rk/gGib7o93gD40J+dgpLyHpo8pxk72CAmNzlnoEOLi1fijEneSen1DBqqm6i4mdEnvWVtbWsqEKL2CRPjcZglBoPCbkqaFo/Y54obrjmgEo9AthrAPxDdWaCMzOhkiSrUCgY7vH7vxd4URShIHo5AW0qt6lW+ey7YfiH8C5qeb2Gi+WZaVVWp7yt7FW91DDQrAGkSumoO1AY9NKhtWpEG7+LwwI+Jd2+n1mQVLLIWueyEswsObUmePam4+/cNXmyH63UMD+bP8IY5mCFX/iL2E916JU2AqP7wToelMxZik2zpyzUyofvcLDH7jrSvymEKpC1VLfpVE6qNfHyxJBoFKC6WuDVFalzQXWQaiY+LvhR4SwiLqgiWu3z7JdkA2xU0w3XKPlCNUuQF8RVZKsUs2dHsNeNUYFx2hFVXZTYreHVs6lix1qENTKvcyWcHU1tndowuNUMV3lRUOZmLdqoN3luGDTffBhIPW+gFEhODImrkvo4k+UGaVtsXS3ZR3RBK1jSU+rlVe57AbCTbgGp7nXNV4ovohmXbDJsKzzQz6pr+Skujt1hEt7abm3BgzeKuZrhuCWK2tY4EXhl2B0OsbmejE1O7bN5lRjMP/AXuQGqV53bViwq0VbUrGFWdLfT5VLbO/CnsntoozqJrEGzLqDWLosR+CqFRi6ZJlC2hFWOyNeaLRFieCiWHPMWicz+5bfRosx83eBWBaFP2SbOJGNNT7Hfhz8gZbWU9L0zBaSoZXc2xmR1d7cP4pzFqRziQGdQ1CyILFhbwjPIGGcgb6/jLNxaGL0v54moSSbegr10Fixnfvpd2MEZE2t559+Xt2YfxDyd4O16j0aDwn7PEux2TRjGeRF4ya8JAkIqPt9ShmicCbFI0N35MottUj7EZLPn69NSlgM5sWaClP16DEaQevDT5VsIohbXWTZBEIUsOjIYmruiZrZYTW78/B0oZF8EiMKUz/MhNgpC8YkCFhvZKTicIbWUIE3WfZ3WOvAHMV9UA9o6Mg2U7TVfdRoeINO8FIZWnObd/Sn7q7u8PHyjL41t6+Zc88jh2K78e3QCxvt/GSdDbYIYWtyufjiEOEPmA9HHmJ0tku2QlbVInoI4waspbsfnChy/nhdseitW9Al1w70AfMcoh743jfE8pbnaSUHBTM+I3/rBPFbZ6oycODZ0ViaIF1SK6nCEPY70SGUvsJagRudaLSTTD0K5RlkVoYUcIRYGMrGsYKh3ziJsc8W4Lcc92T3W1Zb2UNydSGAM8NnjgykxNRtqutedYnY51sCdAuuV7MLihrwaibr7y8w4PqzQXfshz0cErfqmaHeHmSHq5JQu9oJZF1NpLP80hpDDrUz9YNLmdjiosoMAY0hwJl29sCXjiuAnfZ75a+nTBLaGA1KuL4/OLk8/fkpJFWx/2n344/uH4Ayc43O2uS821pDkdoUJtUjTWycEoTQZ8MNaa75WLDBSCSqNL3eKAY8xszJWt8Atzsq642ozO6zBOmoKsWvsvmog2BJIggmdh2sQYO6hS/nD66ctb7hnTjrokZurjfYoaHDHd9CxvgNHuohc3o9j/Zpu3vCNhxc5XL/tVMRuTYR9hzgvAQIDs5TAT8bDX388/0ZWjeOEohZxGy0s8PBy58fAI/xxwYD377OLCil8fan1hxRhy9F9qa0xZyYMa6L7dbtuuHOW+/Sd4OX17dnHy9hO84ZOwDnNZl38MuxEhtF8wys/pjq3mTYUrINqPbtqJHy+8qd+0re/p7pOqsz1SyIJGRLcXNPlmgBtHxKIHJN84Xx/yhbl5jdgh2+05ILtmwSVeXMPYuCm4HgUJBat5IEhXsfPY4cdZ6DyuC5YgSq7iHS0o0SWN3cuR1rEldyunh69fifVKyy7dVRsPX40kNXVsZ9gdaeVel8sh010taZH1e7sMn6QYMshcuqqZJpB958NnWw2cqPn7Lx+O0bZpn1/gQhAICn/OteA+oNIwurD6/tcPvV6hjoPHRzxsh632vzqAZ2y5//UhptLO8dd7GlqTiFgyToTWYQv7iS2YhIUT+ytr/6jgr2pAotp8NP0fRf3MFYqtOMW5Src4f01l6MoSePh6z2xWzE/8GfYxQ6ezN9q1/6u9S0ktbgk/tMRX4D2aTVydlH6Acet/vQ+A53WN+l894C+iECF8tHUeQUw7nPl3fPVqiBsbKAkcxVvZpoqJrjbjiNHiLexY9oXBlEnSXK3Ca7QgAvsfUt4+/d2VOXPgb4I0mFCgsiEpLlLmM1RMQsDKQUte0U3tBlx0PJou0TJ45K1x5Zreyq4mqqun4PSKYir/m4yqPCSWzazPGb3Iub3C/oqghxn0Asd7euVUtdwGKYnXLtDa0Z1eufhb3AL0F6QH4PqMBDkmuITLonMjWSFyIU0NY2mnUwaQxlgbXz+pYp0CTHk7RI4AqncY9PsxLm6qOydKUZ8Mx1mkpa97/XWF5vYFWpasBxrx3R7wSir2aP3f/xfNQCCb3mNLPDGKESOQj5SFx3yHOTXPnpMBWukHyNK5ZefrQVEHNSmxORTPwCsxar98O+gf7PI1Zc6wz/oKVwTzMSdAfQUhSlbpqpiFa+m5QrVwSiprUV2Vq4jCNND6toPrN16xjVcBu45gQNqmXOO5lvrq7BQXeZBffR3axa8wy3Z23n57/PkCVV7btmFR+s+y3n/eEcs9EHR3QeaK7QNX7rG5dC2dS6tBNH1TEgg02j+k3VjoHNqmrlZZQJdsXMJaBH4p1perXR8jG8p3L+HrfUquPog+ePCXsXgKlj7dYwYTmMTVKlngfoFwj3etXwOR81cCCFJX/g633eafpng7P/n25POFBAxfxyfffnZqM+MS1pVblS/GfYSxjahp9g72YSKJwF4CF+1T+G1KwNvL6xk+Nzma+8AIEdZqQGlYs02vlhFMOqgGFNboJd5YQov7hONTPO4sfVjSpfLZS1eJj6cDREoQAkoXC382JisAikwfd5rzdDTm5+nHn6H/x+OLL18+nZO8VyE1XO1kMm7voc3cldGBXXG1hJsHHXS1YDsOXzaySnFTHcWWvFd4GmPMh+4bK6G9/q6SVyQuYW5RZlOTlt0nvZIkb5EfxH3cfSBpovmyFaIkkTUvLY6N3UFq6/zTrIOkaFv/ZMXtOJg5bbr8CG8zpK1mVrQccgoa9qTmVeD00DeMboF8gBsb9noj3KTXU/bQPNnB1TlQDt7G0rTP34/ff/o4vnj/saDUIpJ2B3rxPazwRbH0KUzf8fnJX4/1o4q8rm+Khb2rXenoWifIlenZ6ef3OQo+BP1wsWlxryaslhnrjM6fI/Qx0AmPTmxgDv2sBowM5OzjH7xYHJ0V20xxG4Y1H1IGp2zogM6jBSy+bNJQ6XMXZ6fmm9HGUP5NcUh/cGAYPJqnzGU+RdH1KhZ40VwnLrjU8V0cJP5Mv+sTYFkHw8eTT59Kw1BurG/eoylgze062zWxTfUK0cVx4guBFr4XrmCZKi/+Xsf3ilxSzl4Si8yY2jdIZynUZy3xnrwoNkYecyMJUX6NhvJS1RSD5WLamZa9USW2HhmTOrZBnc6ZSIGTrQOc+cSozlrguEU42TUnIP8rzEAOuWTqhp8bmxf4I5Z1SL2HJciP6SeIwgLA87gCBpIGBRiKtlNAHfJGFGdpljbnsUPoRCf/Gx9fixBIo2HePsv5drLMEt8XUgzwD8u5Md1Um4qDU6xOQNWXaO1OmoIKBU0ibrzk8ibvvbptF1ElLlxVO4g6P8dioOA5bV5/gQoPKFa6In51rK+tfcPwSGXQjIL5h/meg+3NQDvqyzYpm2ZrIe+RQlk5khUlD0aqrX0ZHWsp74LR62Yt8JqALsgqYPqd6QKQ3Qn9jDYYQWeW4+X0S9jxwxu55ZTb4l3rw/G7k7efx9+cffl8cfz5w6ARRiGFPPHoyqtGzqQ1hniKbmRiWNiLa6B/PTk9pnQY5nI6ylF50AQ1/nHo345T+J57CwBwA/jnWtPb2QAJh4EQy2gbSKJFt71lCU9sx+BtQ5otKNw1BopbG3x3coz+WMtVSM44SiCIX4OT1koALYaZF8CIna1CLE8ToNnA6nG8RJUCg7TfubjXV9gGz/gbR7vAYdpAdE3K88SZIWj4oEDDGjcaMXhtFsl8Oh60N32j3gRlFqRT3F4SlO+U7sTDOgZ6hYqoeEeKCQn+DVsH3W63PxKsYY576Rka9DWdZArQBegrTicHSAXvWBhDyoZfogylWggO3XyhK75u8QyFS9pti264cW1YhkZz3c6ctyfXuzqm21fR0m86Hbs99aZXvt3Ramdnno6p7kiYhEqtqd1FuDQY5tGCHbqMQS7vuI3Pv/xw9v6Y73LHxYqig8RPo8UNulLGXiL9i2nrPSF7yYN99+pofHRg921vOYNf1/bwE6ckS/hlW69c77WX0F9YvzZNgxmdKRsUuyIob3pVsNTkqBXGFaN/uPx0OvNCZS0gutVd6wGrEyE5MSMjteNn006eHyOyQU+0m1yg8o74SB7qdiX4hZv0qmEd8qjA0COJpjZASoSUZRI4tzDHozgzGsd7ZWynXG5kwLRmmGtBlJaZAoRlUqw4U1Szm1vR6CayHGrFnkSDliRCK6dCa2syrB0qYBDrqcm1VEaJM8lUxAZRBovcGW+4mvi5GL87+Tz+cHKWb/Ny5m05SZOzO6JBZwMXKw2bWKUzH9uafzVt85oj22yftwwy0BbQIMEN3Oy399pHtkFCecvimmabDNiPL+wNxFI3KQoTAKP2pamgZ7RAtc/GXz5a/4ZPP8KTs2myplGS+XJCtC8X0aQp+uXkd7Jqh7A3sCY1TMR/Zjg+YgseLXV0pEpSpFrMoCgkh/9r/z5t5g04/aKJI+9w7Koeys33uB2kpOE3SzE3C1YRfYAq4s6xKJ/jpVq0PiFty3FtcdrYHrn5cgQXdyiwC5d3CnhBGWjS/gNVhx2+Y3bca/cO2ihLcEN3HHqgb46lNxCkvv/2S1+6JQIjLtu013ap9ihk5ZKHhmLhcVBMm0mtldudW+kqphM2eCSCDD58EMZIX83y99FORRDGCq7wpx9O3n9kvlDtiEJAKat9S1z7otpxqtrBa8n1MaNKtPXjPgwY6lmgy9EiEb7igFBTNWCUUF1pV9IV4W3GS9uljQ29kFYtrOUJdXI88+PUsB/SMw4XO6uHymQo6U7TD52RblBiw6JsSxy9REOn8JF4QHW4j0oxHdCl+IF8cJ1T6QnS5GGafv74uKONQSgD0qm6TUBBb+cFRG6Pa9qr8DpEN6448dGGHaSBuvZagC8W1rdXwRQ4pBdnLaAmW3EA8/Msvr5szfyJTl8Vqxb7VMQV05uVuKdYM7DwSS3RWEfW+gbzy1x6UfRJ4wgAX84F9Lp/2ypElFgwpkDWoAfjTafiiMvinlytBcoUCKixsiu8hdFWL30R8QagWi0yyaQUNmie0l/Q8lqiklbi4+IMr62kIeVUug9+KIdoGI4Ko6RNnKOudoQM25XzqF+FU5mFFzDQTJRYWhrxS+Hy41FIH3UMmA5f0F5pWCphHMPQlC1p0mY/mYJNWuxVcya0euyRGicsyV22QZyEJbWWARtKg/VoZDZgN4tWcKgrN4HlRnxRERrxYE570KGmhnDdWIzTnPyteOGGr/YbSsUtkyBp0pp3HF1rYXdIhnJ1KhoGti0axY04A1f1NEMnHCKPPH0FAWLwBrp3WlU8V48ytKxGIr1XXQPtvymdYEdRFcVdcXJfjDJWVuwX7eIcN/uo2ABOCdzEQZ4rqnL4DXHsVBD736MjUq2H1tsrOlMiiHUm7laXAAENxE6uJAF7BHUUVUDoBz6m4ln80Ktg9vpC4/TtxXccwovtmqkf8+Y3tQfTvyiaqYBLYys9/Ca0U8aK4oOwPdFCRYOP6DSRQ5JGL2zn0SlB8+nD+NPJu7O3Z/86rgWM2qsArFhWh3EZpCm7Ez1NJopy/a0FQwoM3LsBTo66GUg/vI3dlf4EojbHEOgPYd9ouwDeoynrOaaFKe7RJae8rJORuXe0hWKDVod0pSttRjQbvHBsuPKT8Opq0JJRzyiWk5STvomcSyXWsQkVYThfhtLa06nG4A+h0NbQ3Yl6xrSf+VM8IMv4ExER7mQfBFz8mvdJg7t188pryOMu4xk5lun2Lv1TPe+snCV0hIFL4p5lTpv8UjNTeAIvxnhWF2WZmukNuZHcACJo0Hn+fqdzCUr/aoLW2M7bZRB+/+33Fx28xuUU/nUSf+F7qZ92JEfu3PTar9qHHVnVmFbmY16ZtzMPVm2/NnK//IZc0dQ1eQ68PfkMqozMWN0kLlBUlha/G0aB1iXM1GkFALhJXtf4jxefzjt48ozWJlUt7x22e+39LmcS7d1xX38NYr0d2oSva+g4mXth68cz775DN/9WNkV4pWpa/NJSphadBAW1C6EnDS+PDF0FAnDRXwfXZdTCz3RrchVM+234H30d0+Om0VYGhuc3uNc+kg3C46YGhadDXXPicytKLuVzVavd9mG7qzJLrLfEEkCM+2W42jwOhTLLFa5FiqQifTLqoP5+lQZ33qIjL1OqBvlIzELMsXEWorm8rrlTL0m9j+ffdShXi1fr1YPTa3dbEz/zAFucWZ+CosFH5YQ997PpFRtBgBe51izNQIjU73eCXEOnXMNxqH3Gv1yDCLI5eGj8AKuQ1ls8iQPdaigjQ+PRXImjRaNYI7zSvhm8a/riXtexvBT1pLiPkPIpkTEFgECNKib3k2bBMU/un0B+uQlEGj0moPdKE8Mr8H0UX1u9bre7ZsdY1EXBaTY54WxtYQnK+zPVRgQvTela4PWm14KX8j0SRi7vqI7NBp6FBzjhXUBTQpstW4IEBWiaqlNhbiFao7Vbjj/D6VBd0GPvA2/t6dH/dYdCPHdKOgVQe7eNEUq1hYZx7uGf8wPD2rLErTHc0OYHYrdiAi69q1lw60/28z2Riun3AC08dqqvFqlEc8H8p81GAmaX8erKYXT6a0/TVRLNtlNNNGiff/d27/Do/Ifvz23DkUDNvPUxJ1fLlPy/kOLUjOx19w6sFxb+1MQQNc41eJlH1m3qM7uU8RxfU4aCHFTECoK66m8lrrLAhvdN3S5AlDbk0i4PB0Z2lQn2C1uO0sgxjBEKE4YVYsMIVunEhRknw1VQeBhoBJckFPrCru9bPvNQm63NNgFUX1d+LXJCJAZIq++Mxj8g35qrLHiMxcJWrIdMtbtunhSPw5g4lACUssyYTuRCgDcfKoI6Gy5A5CTAC20QkGW4ZD/YDbUbvTw8rM8kz65QXQVny4Lnw3PwVGvqF2sxseyoMqj+IAyqvPTi1VbJ72KzrFqPYmmVUSKJ6iHjEWphxMwFjOyf0kYrJDN0yiB5eju7/HV9btay8gJk8tCCJvrLiYjeKvfk1m/GGf2o8gUrMHEDMFf2vGbtK6WINQcR6s/KF5mKLXW1AUVaTIHfSUuRzjQN/ve7wYPQimF49/Z7/uHLae/V/stX85evul731cx/tb/36uDA60291y97R37vpfdyMp2/2nt9dDDZP+zCt9newf60u+9N8/U8VnbQm04OptPJvOd1u/t7+4fzV97ro9fT6d7hbO/VdPry4ODVy9n8cO/lXm9+NPP3Xk38l/7+S9/z9zz/tf04ROhHZeqvwpbEwkY+KJYDiJR0NZ8HdzSyREjllkhACjf49l+DGGMOKdsfMr1fq3kOU1Jxi+VXchoil0LHcCxaJf5pBAsI2gENc98ijSBHOzVCCo3Tojk6E96rpiZpPZmkeBIeN0slGmrkhJC6v7LEFi2gx4u5j7WowSfOxRp8iqMIbeEJR2XRA75PUxOQmj0FqRnaUsQnEVypHaS8jWu6g5lYJiT/D4VqXI9gjNCMgNcwLpYxBcQXT2dpNVXN+irWhNl1BXli/3T3cn786Zs6e5zoWpAK3ciCvMjXveS+OM22F5iYZCzdSEl7w+mVEnQr9YOKbyMgKzoqJJBdNtZSoJC7KYbowIHVlRkprYvm+crGtzburoLxIpqiP6o6qdP+BAkwovCJ4iDQERA2A8+CNEam18TD+ddCu0Sjurdgz3JpjY1iso2iyG30zTO/0mlUy7UK80y4K/LixXUxD22a5rke7vSO3Tm588I1GT8b1L8GqM4j57FQVTCDiRNk93lt7ALirwI5DfLMwp6d591g6daa0bbH8+LGpjnDSi7GuO85lIf8ypUIu3u5HmmQL3e7WBU6ufBcaphHd3I8Xg+pgsaoFKGhFFEaz2zhUjVOyN1F97GJHYMzuNaRFkKaBJP0VNMd2WOhNulO4wLyeFUBuVCjrofsoT2q0z+f6H61Zt9fxPPW+QSeiqNtnYKWqgMjc6mhkwk7RVmIGEQ8CaSWggBCX+HFHjmls1VbcFq9R9vx2cmssG/xBpLq9yvW71nMnrpdQYhhxX4mdPo39Wzf4PqzGoZf4PdvdL40S0tsCfgfB7fWqE7wOskad0xTB/PS4qV8iouW4vqgpy9vyboqnys4GHp44yVS+euN/opnqSuC0asFd94Nck8c4w2y12Ok+IbuYgjqbLVTpOb+pN3anfgFksDfwoTSaZMbwNmOn+oc4CptVcJZZhrF91QGK3BNH0SqHR36bPa7rnKBEh5QtRYEPhE8t/+E+GmlgMVYQG3I5gcoTG6meEY4H7Yt8G/DwNJBqf4WxAKlxPiStK9yPXs6PYE0HYr6Cur1M2hzaKORSa+obLTnHc/1Lu8X47Pj0y9nF0xi6I9Q5Z5vkFcxXGySb5/ydn8qT6lUMyctLlaCJmRrnJiWmLmQKVIyIQPGJCmnU+8GOA+JG4KYo34uveS6xc4U7ewusytVYWiqPV8tFrRkbCZayeHb1l+91q/d1uv2uDXa/YnqcBmWiuGXMFa3XYhr7ns4tNh2uppAqz/d9SY/DYfQ1pvRC4ocbSuGwp2jwaXOVYx0vsSSZ6Ux+Onswkekguyg5SsMxwBHRgZpxbCApDNgDD97lc1brzCCqr8AhYvD7tOibF5xKdwyLpLRvG2K143W7rkI7UW4cGqyTBdRWmchBiCUBS1h89K8GoZaa5qsZpvFgjoPzt4sROLstJKP9wsmM4pSPBCH3OM+zB9tf2mJi41xiAf+GWUFZ+lSmIpoQc7Q1P5wv19hFoEcG7uwBdOtWA7NG++j1YKjqiEZWqqvADTdbcj8t1GxKqrnu6oS1B31eKUSx0OTtIQ3Ex/MLJ7QL57Tgty5NBuVBOrTThqZxVHrGtJTR7NDPOcsFF17ImqqBFdKaPyW3i/Z26tquEyrLcZ718aIO00XQRqKqdRU6GRqUZSxZyDwEjwt7FWb14kJG05oxU1WuRy1xdHUsRo32314rIIG73G0HeFjufDT4vkDxAbLFGJfFNzBNcTLGulCMcSSqZpI/aodBcgg3NPQyIPKVIdVKS68Zizqx+QkvPEWwUwblEqrSZmBK979geLBRsk9MXChWaGxbFmzBce6uRlCYxk7HexC5R5HlVIHmV3UvAvKebfr1LWpmDHTtWytfCuHcAdk9pf7AdK47DLFPRY1/hIVNXS3TSRjmpxmwBlmGKK9ygPd26i71Se7K7FQfdrbnB4EqzycUNJnoJyzcQ9Kng4tNlJ7rFyPhscAlIwZN0D1kbGMp8Na6JNWa9AZNtBXBkqTdz8+CZd+fDTZIKbkDkeu9HIBFVhnnqP8RiexRZ+a9zwZTVOjo5KaTnAP76q2Dwbk2CszABStG/IYvBsMcn874S/YagkQVA7Rovguv1bc4SphhzYGzWTYYD/eBvv20ivo7lDQ2BAe9ve028JmsyRlaAnHjdbP+GcGf0TYXXhCxV9vno4OVxfCTxUl6KhGOniY9zEMURs3ndJmoYK526BssrjbyHDhhZAsFlBZ3j0hpXl4WgdY/qihDSlZwADFvgFk6GdhSiCmmQ4bHaifY24gAQ08Qo3WaG4UuZcbeA/Y3aEdzNn+JM71iz35a1YiZOUaeByNuSLEjTgBm5+nk1k1Jq5LTflZ+Zkj+Cz083NoMlPV0TsRYG4b7gSywcQP8RMt+k6ZPDmGyTVMafLNmEo7ncsvwFqSwE+qj2NR7SkG8vodB+djf3UolgZ0OEr5+QaJR+7l3iTBwwFPOSPF/iO8pVTc18Q2a2+g2RtV7PLf0Omk20vcmry9bMmtbMiO0XDtS2CMHh1dusw4RAK1zGdiEUlomAy1L2WEirARggCpIDRLazU9jTC+i0HxFAivR5WuDVhhNb6YspdeiAdbxxiRkS9pZkBpIBDx4yBW48kDoKfAkhMjIoxGa5oQwznQB3f9QTY9QNLFfSwfP/r3Tz3bpocX9zFUv5ysruBxGrlTgsYOqsOMC0bHP67OifLHvBKDL7ssUAb0t7p2ye8H8gHtMrOBvndR2jTBta9u7aeYHR1l5jdv2mal9HeUp8JqjOKblEwKTY3ljSBOmr21wnDdQBssIA40vVjpeUe6nlc+cahtEAGjybc+mmYnjChgw1ZvjyJRFLcQrqdpb68KFRXbB3FBP68yoReRoTFpoQDkN3rZ3Do8AGfnQ6l4txfd8nUt7sKjFHoVV+UVaYAu/LJdedi3hWoXpdA17H17F4qqC9lHZiSCZP3hoPxckD6iTx4l7JmG4bm3DBb3Aw4i2H77zRgUsIsjzN/oN2injmTziMWQmc28xhjj8VsX709p1fbDh1M8wZiiVFBnsV3Lu4kCilQdTaerOABFnY4HW9Hc8mHF4yckitqGJB3noTn3u0UxOI0l6PzT5P4AAa9m1Z9kwMT2+Rc0nX979vZ7Z7NohYbQUWjWbAp8uF2aJXTJwZRuc8FqSW/H83zUfqEEZnby/Qx83V5lN/aWsUVhDuOGiraxqrg6YWTh/SPUbqM0d0mt08higAqbSQa4ly4JAXW60nKiVlkE7DRcVYPbQPsQJfDdQI3RqAiPOOU4Fhl0wNaSqg5jDbHS0rpAGVVEgevqgm0gbYsLPmlQRW9eV7uWpwWa6I5K7JI7l45pS1Dr45Ku3hOmkGDGkYMIHxr/kse3BW9MbaA5ZOkcpZ1jQupBI/Pa1UV2WRQPcn+CY1z2oYyTtQzy6qbxamBUPoB/us8chqsbAtyoJSx39GDkwAJi3BhaJQMMtS6kbGEe314BgyZ9EfKpUHcUxq/dq9IWRFzFvI9pWXmiqiAnqS4YRzZPoB7VlIBqzRKUQM1pPR7ajDnKmiPxgp6a4k5l7rtrzTxYaXN0LpiwWlneDW5us0GYk4sfzp5KLBSPm2MKYuTCJQbzy88Mazsgy74ZWipejVPQDvB2mS6hYBz73jVrEIOugQ89PqHZSTrWqLzGnUoVT2+JIwdjFTRYLXiQxAfCrwTGUgxRkYf406tI30alUFtWo9GQ4XE5cC7/iOtk0vt0h+KEWeeU0NS/itGFcQYxx98FbQoFdbxRmqqoUb16JkXXNI0Tf5Xm96crgmBSGjNuRToDfAzdNcF9B0gTx3C+Axm8UODivLyilCagda7HLYdXdQqA7vuhUWtqfleoIw4mjZz98+RFvzjawv9qf68YMXwVXg+MmmEhcdPc32upQpXbcVTQCF6qw7A7oO91oIczjJtCle8QyxcD2tSGwKV7nOU7hpN1EYvM+il7X/y26WcM+gjuzzQ5inSdnbvBDF3cQEgeupoPEUWpBG0onN7j9hA2PRhy6GN/uiKDCgjQacOlUG61XvJSq0AlD55Jqo/w/DlyzTEpJnmyU/Y2MCQOw1i14JDnmGR0wH5V4D3CL5/NQnWdvu42YFV22XDcxu2kQRiF10Kc70EpJiLAgAihflEIOyjkigh2/FgZ8tAMdFiOZjiIy5sMDYWohlN0GvRmJACR+tsw3aIsCoNp09k9LFyHMKF7zgwTUYOjIMOiugNqGvR/zdejhjOqkIPFZr+SAFUapGEdFAGlO9JRCPl6v86fcbeB++54knriIzGLu86ApTVqQ+HgJEmiWxWiQkWrAJ6Gb27vyBkg9eQIHYm7HPJC+6PBoNF926ijZ9T0CZ/kzkuIJQOux3cDiCN6mAtqVXmM0NKGBbXXH9Xtywj1GyNflvV8RH268P242W1397byEQWcMhYLISsrG9PnYBQ3xHTKl8lv1vsIZavU2O2Q/qOKCGgr0jXD+4oAHkUPSxwuY62t5owCZ1TuiBEHWswk2W/3qFtiNYLV6d5ZUTQbDEFdxTMNqwQViW3V+40r0cKCUcA3jWDMGu7L4h5PWlwhOm9SXeoVu7dfkFNZiUNstYUkqhVrG4x/nK8U5YrI7VZYa831B7H/Io/X//u99Q1g9wpxMcMNeRBteI3hDUwt0pzwWlnaysaNoMy35DWTLt8MQdcio4U6xtlVd/xoIC4maNNtpMK2tL8HhJwqKSxPKiJxx6Af6dpDWYugPM5XdAHP2iOOQrFgbULP3sqrcXbWnOuTCgbNa7HubjYkNhBdtLCeNeo28KCFohpihHyB778bCKhK7dwmUXhpaa1VNINzRW4QNovE1sqcF3g2ef3On5xlu4NetTUhrXStMThhr1ppX6YDBNDNZ7J8KDloc4Dy0lIXLUfsusziiPbVkBDx3mArIpOQiNmW8kGOJLpEjdg6O32fomkJzQ7toiIjzIVvLPTpK69xVfafowlfZkn5ZnxfI4yVPxtD34Yj9ZazqgqNjDqF1ywXxic/KotuWvyoW+9yxwiqwdYVRt6YIeUQCuOv4VGsB3wXKg70xVh4A6YmJSfOfKGNnSUvBlyvVe2P5tBJbVXAF8QIEu8hCD3TRvIdc+Q+WFsjux30tJPClcwpD2fmMbCw/s6saD4H7pQTAloLpQu0GI0WTU0xJFUTz+xbzRFWCo6vBhuWqSISJaz48RWYlZ5DEoA92h1Ajvy1vMuEjUvTxY7RmlwRD+oMBoSGor3AKFpnMaBMghDtUc3sQx2hrPWryYKzoUxYb2jlPDAVaqFuvMERqqB8w3cJ190wgqiXipuycQxNgK2vRDflLOkboQwNLOoXGrypWo6YCDOtD+3DGvsD9VEPnq2vZew2XY+ob2KIGPy28HSxa3abcm5SpLcyb6mmt+p6Jc8x0eiK8aC/RR4MDD9ItdM5SsMsbyLJwxSwJks8PFwFomlHrK3R6Ea3ALX/hH9hsOmeAUSMzCEZiqEAGefg2W05oOgZXKYdr/hmVjPeu7yEosk7aDFuoJUvoqibTwZU5rxSE4lZIqapaxHIf17Cdenrd4loxPNLYe/RJ/0GvXxz3gm5ho0IFTV4YrUPIEsb6PfmFK6lpdpmq2WcNvmaAXZec0Wd/OM4Lt13VfBrI21DNAULLTXUOeurPC7X3wwCOf+6RO0DviC7AIJt2/nNi/p9VyAv5LOT55BRPFzr4mL85+Oz85Mvn4G4hBHr1AsSYasybVnndB30E61ZJQW8zrxF6aIl3EgfG/cZqOoWfNlTnhd3rTGaw23ixWOxiNDbcIX5aIyb5hWuiFDj08FIxHW7tJmLPvxYy9K79slZz04maFYy024nBR9Db5Vdmb4iXCsxOKRlCs/hlNczFsZiWwTkYke6PsVcvvLvmlglsF1cBdh8OWqQkrdaCMOOH1l9YK9OfGeTWISOnugJTA4MvLib2Half4H0H/h/2nuX5kaSJE3wzl/hxZIch0cAIMBHZAQiUdWMCGYmOxkkm2RkVQ0Sg3E8SKIDr4IDfDQLIy1z6NMcdmVbpPcwp5E97nFF9rKn3X9Sv2T1ZS93cwcYmdU93TM9UxmEu7k91MzUVNVUP3WcCgzfitzepSrhe580hbPRHUQe0nqomhL5O7tznizH8A7GUQx7IooRhorFcPqKc4rqYtmplegW+W0w0pmGvxse/A4FW6I+zCpbtHTE6z530we86/UtOhIMxTG8CoezUHneBC+B1j9NQmB/Um86gbR74G49pyccKyIsUNKe9OBYatq0oCfP7lFq87n3IcwTpz1f4pa0tRaxqwkYFLEPKP1fm6SI4SSTvmWDxPdBbkqY7vIaEamatWjThe08jhF1q4NVckge/hVlkgfDMX2PDqUenSA/fsPB20U+kg8CI5zRZT7m3M/R1hXPdlkGjG7QW3Q0znhYDKSDbt32qqGvMRklC6eNtZOjQWF9hyMHpwUcnKYRnxcYo0bxif3gGPoZjOLlpAdqbbUAmic/tj/bo7j/6NxAplXctWOxXGrzOVmaagzJVZJpIQUVRFUVjCQiS5l6F202CDtpWy5UVQ6zENFI7/+XG/KjZ+Fk4XZhoVU6ICKf9XxdO5jJL7XoUyuaBbfQe+m1xtMu8niMrI14Gl5z/80VAl8f0EMg3Rg+XmRMQznStrCOHDl7LSdhQZyMZkGjqemKKV61VJJjCXQWBhv+Cic/lyZfRA8tG1Epx0DuQXxamx2LqyGlRy2vnL3xJZxfBQxkuX9qkWsHI3si8oLwaPh0oN4uFwhaVFIONd9/uupcfPjdRS4h8v2djLBrOiOTqn9jm7mdynPLsNmZ9HfNoi30cKU9/deXZ6cfyJFSJcBMQEG9PPE5vMrmtpWe57kbZD0EbDHQ9RFQb7aEk/OZ1wxsRq6NLCRJYeAqAvtvafVKUgd0YvogSetZ5mCVKlNeenAoOEeC0aKk/JbntPH0bo33OwXY8mGbVp6tOqfzEnYo8lrN14PZZZrJKMgPPY47vpQw9QlmCM9gd+WyID4NOV2nMwGgRtI1US7xqYisB5WUoNFgSDDZjrdx0ukvoccLxIAezu5epVkq1yXXYuzBNp0t1HY+Pj+/OLs66xyf//hKO83hj86Pr85OT/5QDizhFDQd9JWo2p23xtTpwGG36HRoQGWMheuzQdlCdz1I+6bYajHKPfyXTYwQRgxyKFbnGZnrqUMxvM59o6e1POQdt17DYnVCaKeApa+5SKf0FkP9sI2CiD/JdB06ma6xgxXbq9mTM1s3kIrBQxdmCk8OVIAjPqnOBhhzzg/gJf0usKiYYyzlTx2EIB1yvoSD2hv6YzK4J3dqeJXEjd3a/mt+DEwzCYt1o7ACX5InNbk1w4+orLyt6Qn2nR7140dKT1JfWyP0/W+x5M7702aGqnSRgTByzEe2nqWvfTj68fTTyYkvi6d+pbMJ1dJKGHFnOD3Ojz52cFidxbTz4eiC/qZx5sf08FyjLYFWofdmNvuBuMZJRACiE8bXg46BEbJqfZkBU4VTqaribgyCUHUOkzKcYe4Pb4MTwYOVU/I9PyjRsJHDvD876VydXHYujy5+PLrIr6IKEtlwvBx3DFAw1gGf/ijYv/DnXb2zm18DSuNM595tPJyUrNWkllqqfeFrmoGVDO+CjywbZkaAQJc8Ax3tmTrcpjqPdNb7xHBPFnpSZ4ERCHOMWxSahmYNldY4zbyif60ysX0GpgVCH2kZKm227I6GvY45Bh0GRwFFrqXC6iJxB0y4hjcXKv90hThKhfxwK68kfzGeOJRe5XZ6H1opYvaz0ECtOV+tsqsTTtPdMBl2R4OOChI00VAc8BQRjpgEkPCxFvLZDwrT4pVcBmYEWGsgl/pPj1KZ6WB7S2eWpqCzDhOd9kDzlK7Q6VZ4/+u93bp9lCvLHcmWUvHdKzytzCQo0yVWtk5uYVuxxHl3OYSR/kGYGhJ8EAH8leC81qr0/0LPVQ4PAL62BHGPNOIkN84Dz/ABZ4TnYjhlNzFoitFcMULmCRtaNZ6wpZVCMEohaNhWTuRv+K/zwgj1jHyVlMSukDGQ8Rhup4Rb3VsARenWng4L4+dqpEgViKwAmH6aPL3rnICktJKq1IsggBdXx1cnR6s//9M/sKlLDftEDfsCRVsod3F55X7PdXpqPD799mzF3weHouk0pIbgp9reXqv+9s3X4yccEVDRGtLKbUeOuLAsWXZa2oyOV74v7l61GvVXKg4l24WzyaDyCSb2B5CW4P/SXdh7/fbg7f7r8RNWt3rWCH93eHG6+vPf/zeoejDDTYXOmIJZCsMmAyLKaJQPbhB8O50PhjcTNV3BOZHk/WI+evk+WEzpOrzqdoCvbXxuzMjROxRSeRePmtXdA2eJw1gJZOoYC8yXs4WlohvnISGjxXGFUdQc/fZKLUHeE55Mh9vb2xg9BssYTuxAL1m1V8RBaDaAdYS3R4gO2aO76Sr6Ym9tnR8eX3TeH15cHB9dXKJxEuTPeDRckLwJlIxHi1tKe9UnRk35J/EP9e89sehFbzaPEQ0pnMV/xLSAXO/R6Yfzs+PTq863ZxcfD68QS3C79BT+SVaT03a0iprfn11eNRA5a1sdNMgplYNd6Q4ZrIybw3WTwawcGF2eCmCA42KIQzRiFG/d3nSEyedl68pn1blVvmFyHsoN1ozwopA/Sly2SzDJfkg1qx/YGPzt3hxOHksIf0KBsuJwSuIEFtZJFFNAWghm1X6qlw8QnY3EpHS1+FE9+KaJ4fglLgE/Xh0c7B1kMi/G8xsYaTKoHs5vluipom8DYVMNHmbA8mDBPPkmbmXIgv11EkO0BHGGXhjA8LYdr04UadI/rXqjUnfyYgq5mESKJIZAYau90/yr8DnDMQGssNsQlYKqDJ19xuuH14Umnqy6hVIjOzfzQQmjwWGRUQx4WRwPpTfs7NmUl9Ueem2GbhAe4YEl6IdA36mBy5dN5cgoC4ByqIooY15qocbIMNipqsYcKUWtUL9Dj7c0sezo3svL75nE/emAPcTQZwW5JJ976srl+PxuX7Wo0mwRFEC46PKt88uUroT32ftckvVjVARUEXSn7Q5G0/vSbn3/6/3Xe6/2X+GVo3h7ScYQnIrhTG1N7IKcX6WwrmUR/AyTYGSrhr3wTbAryhritMVd5GnYD3+tkqpjGPGWHBLyAshfu1ai5AkddsRC8a1eECBCltSyGM4dolOUvCsCk9w76Je4NlfwpfKE1koJIbGpMt5qdBmFPQWKSouEJZV+snBC1wx4hHpU1jLcTi2MzFLiLkZr8ctCbVMJvrs4Cu4JzGwKh9coRqhbgxPLY1BJV99NQaUiBSnBQwm2IGsFsMweA5g1zO1HmYMIKw8fj/GspgMRNwMuUrS5s+N2NTUXCK2EgEnM++1Z4R1T5v1F02JNkjxUZWAG7ZTk3vnBXos6gv9IJBLsAzz0gOGEjH9BRbH2UDoXciOhdDNkAw78tx2taRFHZFqk8b0Mwp29Gk/0HTe/thrV8URSjKoP4e/xgu7d6/s1qnM5U961Cn55bp++yneeWSWL9jCOMi2C+bCPaBAi6pc1w4VnqG000esMyEMKjjq48dsXcR++XsBqozDMwaNK7Vo2Jw16o5timD62/qqIr11Np8EY9gYyrlfa68KwRV2x1TYJjGlllorNSMdqMecQ5kDxIeN45vKSV8JLyoHdW3TkoazogqobKwmCHo5ha4IclixET0DgYGwORvH+fAckuVCdTWIdeeG8Gs6UPGD6hT1Oez2+UBnmzbRYuIoPDVeYgfOkDxz8AXHzJcLqBnY1ZcZ9cg2+jQC9vFNGYHxoMgnzAYt0KgeTJQLyc05qGGmjKClaMh0xFJnUDnwOK8Es7iW7Nlh1j+jQYkWgX15dHNm4BMo+IhXFw0EucqNSLpTy9fSZFMz12LjeS3BCcRLchI76/0qMlfTKNEy3E0ztFn/Z1gEMTEn1OcyOIoEcC5ifR9TwlL4Qnk7TG0E3HZoDTnU1XqDkAxwbesh9yWYxxqw1cgmQuQVgHzVVCf6QEbnl2j7Sh4ejERLyeniznKMIgtKH6jvvD1ZpqsHV/BEf4tar4tR4HDtpWwDnzy5CykI1gL/RRXdQUr3dBChqwsow0nnQP0V7rbsec7hi0+uOKGszO2m5V2gyzb4cUMhsUJQKvmGu6R9U8Vr3YEK/RTpQCVVja/iy3oYVuHZL+P1w0i3L2QLTfTeMVT9KsyE87aM+G4V53nA0GcosMEbppBlM0BROc5JhQB2zpNOLkULLyAwGkq1isZEd6A8FbuYDiaPhxgw3VwfBcKasPyUpRKiko+l0hpw37TK88XJ/y8eZNTnBdG62giOcafcpS9OHukGWytsnJNQ2cXi61w5Y0CDtkya9/0QZnxdO64zfxiOw5zCvbWsyrS3Fsm+hmOFuKJOjzLGccHWNvGtTW5phY5ZuR6yx3stUUVnTerqGuUaU6+ZTrbyLGwTrXYs46/ESRUpC1aELQw7f3ntvm+TuiEx1ICk2Q9CMShTLRx0Ivgpsg3nejf0zu5YFKxaJDXpJCX5e7W9aJXx148DrmnszcfaFxYSXrfF9q7G3i5gi8NfebqOd+oLcVOQTPZuor5I6W5rRqiAzGSkmUWhNOm4qy6WP6lh3g60PdEx02WJjalts0qF1p07KNpnTr0NlcuVCBRfE3LbwKlaYlCiOlqqSIx3mnjQbY1Z7hAfDptHAaNpWpsXFFE4JIYGSlKrBe9RGtMlejG0c1g76YdW3ctxrTRmrsqLIS7y/UjePfIOEBBC0StczQBWDqR1eP3bGfGpj1e+PLq46p2enR6ihHlo8kqwfxAu7jwGuNjGbJhJJh69pQVbXBEnItHkDHOAfHdigOu/xSwifNXtYq9eTa5NphZ2AESDJbfx5sMmsLm7jBZOKgGBwKElwtZxc0RiwPu/8ZkiF18TamQkHgCFKQH26qWdwZzS2j305DiQEGWsQm1lOwEDqwp2upvWNu2Es0WY58rTEggreNS8aXCgqUx6QaDp71NcORAP80VvOCW2PnZhlV1R9l/sqPoV+6CAVQ6N0qIrvTSZgJcflazbSzmQdmKlbivpn7+xZk0NKyrzgm4YZI1JoKYpyM4lacSvUggpcIXhT+C0+u59Djblhosc2mQKk63zwtyQvvg2WaAJGaLbkdgOKe+RIpp9cDlodpEdkgMH71s0BO527mXw/uKKLTveCRnZkzu1m4QzzgmKnJnbaIMs0PvnnHhKetBx2uZxtNiKzsHPDTDZ0C8nli5Y3nV7+LBeKa77XOSTrF2LtVZ97PVfli6+xP/R5Wks0pcUYrBCzV5L/WaWB9jFIwr3xbiMRg2h78OwYO2vG3VKFSadjTow/DS4sJh2mzXvx4vM9BjVY9JMEYDnMBj/CD5rynT/7l+YcDf9qe7IEQDy09EfbZPFBtHQeKv+MVmE2nBk+aYXsphq2zQDNHUvagXRy5+4uXTKFaY2wt2WNbO1Kp1n7ioUSnedFm9rUSwSJZjws/AovFe5CBePO2UIEmD1UGdzZxyv0QydzI4WoqhmKK7n+CdtcBSbKK/Rh8d9hwON0hKEv+G9bXC/9JRUisFVY9ZA9CMN2Pgo89ZJnCv6bnnN8pCea9y8vZYaRIClussg681jUp69C/kLQJxjpLZ1TUCqzgLeVz1+0xjtNXZPGSbyg+zTsYYgMkpMZGX5JeL1TYDTfBLVMLIz4M2jeuj7ioDDSgC5jBOWMfAaAR5E/ADG1UPcwxTApHhktDoOFNRomXDaUEJ20+QsbpcvvMccFc6MavINB94fToxPQCT4cXXJQl7IhFFoPlKrp2gzcOeMyqArLzRBpQRJM4dygVyTjFhwNDNFFH6obcZ/TABeJ1qezQcsI3TRTbXSrBvs0TnZAfJr/FeuQ2Al0C09uB6MRMhK6TU8yCjl3qymNuy9tdftn6dTMpjGu+RF6NdkLKsug0uP0sbejwUP1j8spbFMKF7W+Au5HtzVrI0ytmWmamWGXOIeYYZKQ30vliv47xf++Q0n/I0JePFJOU3n8ng/PK2UwqqVcqKUYu8gdYq7DY+U8VD8w1Vjv3yMUzMf4obkXmsVGpEmxtrxYWyRIXjBtXqDsRkG2ha7ZoPJKsLGKua1HHv6zVjD95cS79eLJWvEuE8CYCbf2SDFoiENJr7C6dYKfP5Rvyyfprc1Clj6ws5LfW75IZh6Bpm7egGGUluRyA5Atia2F0lr7+d0iya0lUlv7GWLafw+n9//wouKmqvy/RfHRK7r5jYTZaNFNAiZTE+8KY76ouHzLQDa4oL7rNQvkRxYUVFwU25DT/EEBo7TjZ80Fz2QwouuiU3PH4pHTED8mHQrnvyYoO+IJflcG2aW8JnzNtdJbhl6+X/x0evx7zxe2XWPPxiE0JZTTjSWetrBT7WjLYzQssBP+qz9+hWCMiLnR2fuSTl7Dqjc2rLz6ul57/frVgf+I3YiRkYtAjj3l+cfnX/bI9HIsmzDeeCDnwoHdxDA+x8TZjOLuAD3vJncYDnmvJvu5oRBPVM8qOJV610UHiMeHwBwbBw/sQjmwsyF4Gmw9DRu7q7YKT4B/D9+/B3UBIww8YRNQZ2tb51Tabje+qe+r8IUgTDE9mDCJhpDvZjBLO/w3B6dSBa91BfwKXRKgYPDx6lOTn4wXS3zAPxDUeIDTnWrtZYAj+1NwtlwgDDsXxps3CmuLR5xCb/u32yu66bFes8OieR9ueRFlpveSaxT6F5IzzdmPRxcnh3+4FIlBZbLORoNc4aGtY0BQpUO1h0MBPsvVNfUfipz9sAIdS006hSTpK1SJ/pBEvXphsNNHGQpSejojJSjJKcpbOyoTCywVWdK92ymucF48sqIHDyAm9IYLW9dPo+BRcBYe2eSow+Wx8/pvGsNwgrFvzgpUy1220c7xedCqtw2xEFsBA0PZUlAP01xDN4CiO/eADDPk4cl+nl36T5w1yjCXycStWN7M99q7Zm57EN8nEj+n/NU5QMOTJIO2pQVmyYEawwSk6OE4xvhIfKojGbge/EUuBYaLuF3CFy1TXsUVWG1ircsEJUmsxYsngeXszxQl19hWYB3ylDUst/nzIO7CWQXSxYez352Wca5QbYgXoNPTrQdXbTNpZ5scXVysVLpbWILD3qAaXFLtaL1BGIk7ZdA5PrfildSitR2B2QRghUs3thy9AEtl9QL3K8efoEDe95xTJUvKpvRbfA/oSt60mHvT8ZhSFtPlUIhpzl5jljN3b6a+VEPmb0uDyQ3l2OHLY1ahZMBsQ6SkjpEVn1JNbkNPmCamTEG7DxbXUSpcO+lHmIE1zH6m2g0r7ws+TuW1LqqGXcNy6qKdrTU12dW38XLkG5FVZ0HX4Ky8nY6K+mS+zNTM68duQPzH8Uof1gTsvgfgo39cxvRDOjmdw8IQT1/yUn5InCmX9y2V1wbzZvYGwxFhlsvLKHhhqg0qcM63HQ7eWQyShZJNSjEuEAwKiCcdZu2S2dHiMMTVmimZJjzkFJz8vf2RHciED4oc1E+nagtfSziiNBBo3z43Rok8CzrUXWsIztmkehZZw3L4QQcnhEaOOxz+mZt9Eduhz79qwjvzu2ggwOeo2HCQBONlsuCONtiJkSR6+gs2N/kuqievwignjoMS3mInpYfloNTFP/BB1E7F1aR4l4TOcLRVE2pUINsUdtVHmLXhLEzlDMSP/GYL77Rxu3RbDdQHDi/NNUiKkdoUo1MndVQYDmQ+SsGb68VE31DmDvyrVWtLyM/gLiQPOx6qkkLXjgMOLCKbVhyckaj2QN+dLm9u4bhhFHld/9sgLDYQh+iRAXwNgVe4tr7yOd+xakl6QJwFrInRiCPeRujoguVBlvOcixdE+lTXn3DsLEljTAsKyEIjzC93h48X0+YTTj6X0mfk9XAODMHaE4XMAFdqlyPvzLsC8w7K87AGEKW0Q7nQfPsXl7W1V1Nat5mxnKrTyE7Yx3hupWm3RmQFe8CDBolEv2qaurLGxCKWQJdIlrTXlb83SEubjVzz6A+41vmlk53XClorCX+ItAM2ezMY8tocbm2PZI1tk3cb+7nLkFbBTvDU1T+q1ep2vhOz19CWx3yLvW9sEcox/uV637j7JOvD77GgemmBNDZhdaPBNfx3Pry55XBCGEO3DCNQvBl+zuF35KG0+GSGOPSKP0b0VbQ5SKoEa0OvhOFzjtlgOGtS99Lc3cEE0h9h6gPXzu9+L+AbHATsvfainIQBcV2p0+R3kLMHiaaqy63ek+dhLzfbCrfKmRUaBRCbvIx/RIdXRHFGzKJAudrAOjAdE63f9Gy1HRVgzpIUwgt3Pabm89euExJCqSxSDmLPQ+U0001JFa3ptiMFXG8oONyRceDmJxfccQziGN2oIFygScJr4ghhKCBqJ8Bpq3SqfHdy9u7wpHN4cnL2voPYBZcaycx5Bf/7wXfzfXx+fJ77UuRoTuXSYXk9Kc2MCDdjhslJOAZ9jwJAeEVoLCXIcTgRklJr1gq5LlyaabXEyntnlSMtYUKabOhDt2GHeOof3sSTolTpL0ZJ6KuI1Ci+ZmyFBmeFX84Ho/jxJX9L9hLr63Zq4Gy7wqLWyKUfKoAuRDNRpTt9CL0D09oUaVDlwNGslF7EJ07YJ1w5RspTy6XDDwnhcVbQixSZHUlfym7JhOsa6QTUtUrhDuyCvrwpB+cXZ98enxxdqsVS2C+VZTwkJJNkQJPTi+fzIVkA6RkUFlOejLYc2dhFvBaxZftcQwM/5oqAfTHr9LoK0Qg3dWc6GT0qbPTkHsnR55/WxQ1+VxonN95LguG1qrfhQdbnN6mPfcesBohwPoq2shjVMsgmLJOh5AfB+Wk6+6Y3f5yBlAnP+C98tpyP8AH8489AwrnomqHYOspIUs6YtOzPOvqHHC2pbEruU0/tqoCVdsmTiSmYdtGJGjZyE+esqn86sftTWBJkuYLlQwmjupj1EHTXeBFMJyjJ96eTEL2GYsSX4VtCFOHYcsGJlqvaAsPTThhTsnP16hQMZ7W1hClkt2fG2GFvT9u+r2cRjuG+mkO0LIcVjDKoYGdCu1e82ivcgwpaMywWyL2FmVnOZiRguzzWhjVVs2sXRpfiGNS+pq+izF0N17cx+0WRumrcmbpVy3dsraD+jL6HeEhZ6Oz3U7zkAiESVD1S9VXESOL3H7aGZc6I7KnGJvU5T0oz+NKFUsjHqQ25OsCDaiI0exk2wpcMtTJhVQPYGqseA75R4n6Lek7gK+aGATs6iPThJPWvWyfJ5yEO1aKz6hjV2wjCl+aGRF6tXTNMNAu7jNOEoEsHhWeDCiadX9K+ACWvlh529Pyefxt/HmCcmF4kdM0M0t0dzPHNIAk36zeiSEV/0Y5exPdyYZ+ozv78vqa0ZsIQDL+ITYSX6jYB4z3laDZUxd1W2D05xDEILXOs8/6KMfbHEQBK6iO0KjFPTIkA1hkJx51UbDYmetWEyeN4PFjMh72wgHdxtdCHtBw3GXTgaZa3tvQr8vOxflpYfnAYj4bsOCr7li4reFDUItoTYyZAgsXnVJRVck9htjwKxhMmAkNI6Lod1Kn5a5oN/appHVFCxfru14TBI/d2ZIiaDwZyUzOcpR0iMopDFo7UStdar9U8ergozpap1GjOw1lWtWLEppJlaLNwRnylO4i1kv5CA0bmfYjR9tCS4BR5lCekp6o9t5RfAcyWo4wtCEX7zPLYelSYBxkGtxY6CcQmNnHild1iYM5MvJWgKhSrYcUAA4lxWahFncxt6wasb7xtwbU1INROKhuXaYVGZf7ZlZ/8BaaXlM/o72d860dDRuuNwkL2bPKHOWxMSzwZ0yJcLq2U0brexbyEL6r4n31lLdfg2rBFY4ILfBKoRGTRq50nkeZWFQW6jXa53EICxM1lmEVkK4qpyJaI58iNywEwMrmbQvlb1FvctpyHRjbufDpiR1MQeJWOYAuiYgqDtnVrT/jNatsCe7++Hj4gf8ELyfQdH6nJ5cBSpvm8sUItpXUgp7DsUghzNR6FG90XIjJVPB/+navqMtOq4m1F6FxMqN5KdxtpFBwU/Jvyh8ldt7NM5jt0a73THU52ZFC2Oz+xEMexk3tuA5+RV6zwM/b2Zfq+lF4V+a9L19zkamreDOks7zJ+aTXPl52qA76+Ok4ErC8200o/nxZpm036DGk2+a8Ufe3rfXX5GlZUNRURJlJ3SfYS0HYQPe1RQRPWBS89d694rYuLkXuVnGICRfWqi2Pkh4XVFy+8FACaXOGHlcn6zuZeyVs3FmOeL7lj4EuLkgJE7U4Ru4KO5DGlj6eF0wrH8QyRGHMuBjy0qECFvjks/EZNTGqUwsc0gpQgGJIp1JSyRAOVSZkspjMri3Khg4WcA5hzuOPhdfRiW7NOkOewFXUI2Z7sXY/d1lQbecpZ3TUFlW97192fIZXYI1tnheN23oV81m0Y9GKF8swkcYKMIoJK0ZWZwJOb6qEes+QFLoFYjMiDMMXKEHYD6sLkxrGDsfXFzu/cm476wXj5sPO7SziIE0LqR1vM43AAL2qSj37I6J10tQny46Q/vceUqnDsk6UmiK/xijWGOVtaMBni6KCSHGNJq5uqg1ngScqbC/qLiLpT0Csdl7A0kpZJiJ7yMY9vYsJ12bgHqhewAuxeNNO9oIqjhhoh/dzKOn0l6VlK92DNVJHJki7eJhi5gJ+9rINkQUa1OT5N8Kp6+9OH823sN9TIxwwCNm+vAuQcqAnZ6qYKZIsLVnBPrV1rNZKQR3k8/tqTvwMYrJSjvoFIN4XOUfFzeVEnlCsaKHeSS1JMZRL5qjyzq5yOh5xGpCKezxWVkhoeHtTYAbFSAT5aYVGtwgkA+HF32MfMIfZSA2I1mBov8TZB4vjIhbG++/qH0NtdsqGCoF2wq8MKCT1vXmVqCOvYzfZW6h7TZmjJbDDob6d3UIuMjVoZbiJIMM5+U5YEHw59OTXo0MDA2zBqF8IgurzS3TnCBtW6ddihxQhdZz577l/qWXu5e+AlF2iJvMh0jvqmUSdSmTTJCRaRnzABXbpziJbu3MVF+ZkjLWZRrR9EHnOlzvRtjOFWDvr43skVXliBSRWOS8z+NCdLPVoJsBR7DZmEHj7Nj/crjacf4DaICqryVkHvHT9JqXPwMETrENkJEH8XS6eq71NQqO1sZFeWjTbKw/woq3Bp/xUuMVz2t3f9YqwNkrZ56YsPN/OXVhYE9itsXRx9OHx/dfShTQ6hu8YhNI+Rr+2R2xtKAy90SaWBp6csmrc3gdMx9bIowgutBLNQVnalJrrrtULHYtZUfMAyu20ujwDj6shmdnZ2sBPsUgoepjeCZvjuwsyU5+O6/KVmLz1zjPjV72gvMeKqvPkmU0KP7sQ6QbW8GC+WKDsMJyWsHhmeuA4RuHEdzpyoUscXXf8LT0KTAqulpbalLevD2XAWplEOgIFhIjsCxl7OAro+YT0jNR3KW2bRLYRT18UpAr8IJP3N62r99UYw6WkGa/v8FGKmYycKINP1CtUzhLZSJH+7TFdR9Cd66+7WMvzEh+9tY6/H5sLZ6q/jMCrPuEC0XgMrRPrm01RDfdNkr92kNhS4cgByAMH1Q4blTntyWrmOPFmfstslpeel1Lznwo1jEo8BQXgIDj13Emtd07HNgciFrLwncaXBX5FgkTttuCuUTfE0vS5TQ6GEwDEd+6Zj0NRltRSDMToeq2j+Vx6RUMSQ7dT+d9Xvbtl8n5qYrsdBTZctGynMCGCOjqlNGmnGVWB3SjMwKLeOf53sBVefTv0c7GfdQedZzhegQCwnOTfOeZfNmpcu/s3xUkSGM+CvBpcgBXKYdjJqICGIAJENXZBJO+jO/vyuI5kS8E/JQQKjsBlu9s7MZrqu8Wo0VPXhn6Y++4tsfXZrrhBmHf37u/6jHw6X1/6zn96kJott+urWJeQ/QsYvLGXWKwKKkmEX9XDCF2zqDEXqxqYseyUqK+BUMSZ4HF9lNzZNEiVGXsQ5p3o6Rq/Lfg6vibhNa9rwIZO5aWaQHwMlmkjAbE23A2BaXThaUKykvHPD/migksbSwzcUhjPLuh9FWS9CL4n5CgYNyvTHRiTGQ2gjAvsTjv5i9LWWsUVfs6L/RenrkQlEJ27pdU2nDwhKahLod1rBMQp4rZrmaf/z9N309IUFN71ed6heYiHgz7+DE+67ZTzv+89XJRUbp5dGHgKrZdC/vx32bmVIsJ7C+xsQuZkZwp/R5qirNJTK/Y05i+/hvzfY3wqZJ4PS/U2EuXvInomQYklWQkg7TaA9QxJOP0suyPam0P1MSQQw5H9rEsF80LtTSSjVZX4qW6fZuLAmOvc3HbRAW6WNV0q6auRn+IFdfze3/riDrlN48SsKQIzS//0NJ7SaYOojR6hXAXLpSpbddB1yj4cW7+ttihSApfRV8hMi5T3ZF8jchWgV/CmAxQE1QaPb6xvtpnve/YKed1M97z6r590v63ncQS8VuROP5UIcWCOu+FUV6yirefFBkXXtz7v+z7v5n9M27AwpMxC+ZQ/F7Dke1r9+Xd3drdbxf3wJUH99UD2oV3drteou/t6t71XrX7+qvnkF6xDfv9mHLw6qr3arvlTk4Zt69c0bWrT4cbW+v1+Vmg6wJXmxV69+XX3lrwE6gJ3YhS+p7NdvqrgT8H/7qof1/b3q7t6+buX1a67ZM0Is/Qqaqu1XOUcXFn9TfQWcYvcV96tee1WFnwd187MOna7tpyrUuHEu+5x10E/WM88VmIHq4mEBk6VnxCt3dTeVarWRggVbtvvzsVRGfnQPbL95bThH48llFisPiVjegL41Yy28yTOqXnMyM4pmV5fkR3Y/PKBSk37HkvP4Zp6qdaW/MCtV8UntJVq8qZyqrD2iDDjksXnvKlS556zxCf0KB6gp5KMVLY6m/OvQa39/bz2xiCwZYhEJNyKWMdoZUx15cHVm/AO5I4KnQO10lmV6hKvTUgXLFnMq87GADJWJWxEfRjw+3ZUHkmx2sOThZg7essU2y8y3sWolPSCvLpq7cIZYctiNReUziMgxxkMQx6iF6da/0OyYMjdqUSv8y5gEYWwYLUMBW3zqsZWObH0YMUHThpB4jIyCP2os4trzoVKKI/tqeSXLEI8S6GJF50HE5WHbGXkyEHR/ej/oI2ej6XjCd6udvd1s9LnpYKZzekZ1z9bMhhDiC8ybrv0UOowPVk66xr+c5RTvwnUOx9wW/qfilq+4+U2iBAhZ4VzX7kb+dfCR77VBg8O71SDuzadJQnD6lUPJM0qJTemqL8AbPipHzGRECcm5WDWtIykXBlSO3MAsDpkkX4UwD+lzs+ACa2ASH5Bgdp+d76+uztWIMFwvP++aFWrwHA21d/s5F3OolXWpzMSkkuuW6bxxlCvcVxjcePuZ55ju2umutZaj/W5OxwyWhttdkCB6n5PA2+FCr3IPccVsgFsD7QaXVOXvab5KlMOh8huV3T6dLY9C8/oW2DqHaIYdftFBF+owD3adinjmEb7pzAZj4eGDMWHlYNlMUUut8Hltq5qijT40ntzS7ibpBh2NDHGxk4SjBgd/JO3s4aD2hh1FB/d8MIXzJG6AYP6aH8McJ2uu+0LsGjs6kdt6WOEf7MkeVvro4IWcmmpMll1K+Lzz/rRpZ36qigy5pik4W+CcozNhSczhcLQ4Rd734fSy4amv7QCA5U4m6YCyLQexkkOa3onzh4JsVomaxLQqK/mg4i9ZMCTR5Xy8ZtFwWrnUFQrmCTs/+kh96iymnQ9HF/R3STcfYSIkdYfi+t2M0haT7tyHT5HAwd7pcV6yrDy8LWETyDaqyniLzjwg9j6KiPLTZDv7HWPjfl+yPqwiiCsyiwtORvM9HE2jwTxqeCvAkMzFtDcddQQ1GdV7/HqnDsqv/xMKipjedMaDJIl1Gp0XccQpFvI/6k873x1dCf6ov1jQnfZJPglrmNRw99UuqPvEnQggGAHBDKDbjjjTkMTXRceXnEoZxhTVIGC3s+kkGZR2azWVlIde3BIAagmR/UnaP+EUhax3IPwYdiyK1Dfmk6Skk/ugOiZrkkoXUuL87HINKea0w+gKBKuX5vhoS3czRPPk22BRQ0gJtOiPpxOY2Mmwh927IfjfWk477MyHrf0GDsqcQsBZl5PPGkeXhoqbvoSXcq8ODvZekWIbRXnfqzRuWE0Ddskg/pxXFLv7koEgqXj0lnpXsR8VLx8rrOMpJJfpsIHVkmhNTlPwG1Hm6oPKq3KGYpVFLVqZ+9N/BavKZgBXClIE9zGnmCiVLNNvmdfUI2iMIIu16u0INP3vI/4cs/DhpWx21B6GlrUmGsdZeF+doVFRsz5PBT6PW3i+VknQH+coCY57rC6shE+VaSQsm2Fs6uKv/u9Bxh7uJDuLBZ3AtXr4syxxtuyILp+ey+Zu5i40U5dSPzr538qhBbNOjdH4mzSgbHVsEWGpF4RgLN/Y2bFMJkKdlQhATR3P1yThCDZZR3zKmwf13Z95m7yxgc6mJaKj5djqSLvFrq8nBKtKLiUSIMWTTWCCnjME1kRhgYfJQuJLtn4QTZrwPw/F4ITG9Kji/klXxuoRFqWr5S++Rma8ls0kE3WNLJJJMlorniweJA9rR3K8Lid3Alll0rz6GZqVrZlnhFG0sD7DuVKsbLcdlc3rvfTr/ba/rTF7n74lLKok96TUl3Mcg03dyTu80cs059hAR22LnFXi0u9Nnl975EqU3y+rBLNNoGnegZRz+veqkpewFIL4FQo98d5hZ0YIjHC84mUWShb6JMOHfMDntYbuO1XWmVHFRo9fP3q96NVPqvQqzKtyrI2YFE5RKvkO5hcYtVEO9qKCjg3RflIjqwyesmoFRCDhHORLOGk6hTvQsNiEkB67XirtFpOJ6LRrEWq/tp9DqP5sCC+BULtrKdVTgPz+9+mU33lj5gUPslbdW4CR2hxhakySE9oUdMxEg6tZRWtEBrycRMQ3v+ZG71hiMDwpe3fLFXS/rIK+5H3wbBPYDhL/hEE4su9cmxfhiI4tT3U3GiZT4ze6vaydwtyhqIx6IuU08oAB3dBNjINj5w6SgoqT5RW4V6BZC+8VJcaE0W1tm52l10vsdVgF5Q+d/F9nIzT4RAlMSJBt87PELlkKjkeCG9YmPJ+NKLAxbMPGa6/ZbzZ3rH6aAajnEgyT4wgznFxP3Qia2dwXQJNqFD9bB9ZoLRxTPLc0aUZFYVK1TJyU3xTmd6YxxmCx/c4sFEadBB3XoiJ3mLF4sGW3WzzFXTXF1sUuzK8le+oZzp9aKD3FtrhR//x2p9NRyZo3u6yac/I+elrJlsEJiLw5dKm955NSgXsb078koZYEawrnPpPHS4PlbWrjn+L1kIUKp9ZWOS33D+YwEg9y7SamZwTmTFueL66uMpLjvrthHD+eL9nr+/ZK2K1FOcF8VhggYYrte3ZUurAV+ief5IT8qQ995KSPkaRbrmKwXnwG4U2SlFevlwtstqyskOUvlK0d0RiUAEJiJK1BGY0sBd+SinfbCGs8ja0Ce1hgI0lZL/BmVq56S56Atnx+QHfI+ps0MNLPUBneBrP4UTrimArfBggo4D/fkUjeNrtLxgbDbLD+YWO6wen8M5pF8gR+NrG9/SLxvl7bRL7PFTNwyI18YVhNQKNAQu1xYjMV4ZpXEuVOyVOWK+9idSkLO9eOvBfv9sm2zqgSaG0aM5dybOwUH6mW0St/uKzeosHVySVZ9sfDhPDXc6XmIlWIbck5H9IJa3+N1lvnc4ryRvtcU1ZmXlV+VSum5Da/kMJFDHtzrYutw5R2J76PslvWjSqOWmJQbed3E2v8FVepqJETND3pTRHvejFgr/3rwTy3mwu2CkPdufbYnrC+9B4BCsseb0Eh5OLyk8QBeFQOasghcuvW6tZbdXgucop6dXBvSQrnzh4MYr49B6nmiJJiAp3QzsP8J2kqgAYO4s3nRvGIsgSPS4OH6jielSQpQKehOVlZDBmqxhyFur+gvAZ5tvKgEoBS7v1yeEfKEuvyd8CjXwc7QX3wCpV3RrST1F2SxkBNikrexTnAfhPUyHtc6uGhcV3QNV1he1MNllZvZz7oDYZ3IJQ1mFjoYNOdoTJb3AxGhEoq5458AMOkG2ZawePhAp/VNtCGl7McVXg5YzVWJIu0Eoy7M0cHxlcF34qcSqjDWTV2E6cOCi4gEFVUBumLjApLwjRrpP2BTtuAhay7O7Lz24AYHogi2A0Es59ouAsD7qviHOi/WRFX0NyUOWniI0VAaB3GoGehuHhGvhn2iy0yi4JVOr6o/ObwXeTxA1nwwDwcI2t+3kirXs68krUHB8Y8kt3fLvZE8EGKKJsJgorA37sHvhGyv9ja8SEATI4Cv9xIgR+7yshyrfauJH3cDGFbrZQUsgujtzjgLg7SQlkt+qbMpUKUoIEjOvnY44TpV9h/mU5pwIbCjj0TBEvQH0rWVGDiI9Kr09NDurasfZPgbZ+MRVlSjH5Ra9GurUGmMxzLMhvlLLPRRstsNEwldN14nRWg2IyGrMJuVIGLYoOf5qiyZECZb2KpwWMjxzyTZR0bL50Mi7FtQSCvt8t5XMXHSfojl/B9m/AktObMaz+9PkmofVr51kZ/xGVTMgKJh79R9UkZOv3VG/9isc9bZy8XMZQXL/qjZ/GM57ZiMhGIi+hkGmgx/NuUKSttKNONxZzfrIXoHkiJtkFjc8QMTheahm7zG13Uh7rxtgL2n86HN0Poaqyy8iW96UwFYqjbckqmYDfuiYUwlCZeABqKMyJaN9aRLkaLGfpixoyw6lKA3yuSZuUQIE0TG0Ukg15SHQ/6wzjTpr/WrJemFohIAvMJSjD3jpgUOVKdSEUu8ZWo1BsN4nkaGADFGdYjxogeOrAzjLhnVZlwc31GunIRCyzb1KaMuwSFTmec3/4n+ORWtQrYHFcL9dguJA90GXd8NK5H8508yOKAyYuGP9pc52lDhWuez0MMbKJDu+xul+aU+XeeJJ3ZIP7cGQ+7TWoDPlXPRB13KuflEO3svnixW1vLsnuzpUaWktqtR/6qn1Mp9HPeuTFdX1v5TskiKw5ir0a7xCZ2zh6xl4qeTb2EH31cP5/9ZJEv14htxFEZHF9xUk7eq00qxuQR5vdbc8tAcaqSWqBpDEw8kmRs9LY7hHKPXKD+LDEPa9qIFNL0syunJJf5hvlMkbS8E6W48SaXYB6KCrPe2mASNfOQJyjaeu7QfDWq2qCzMbHYxJxmZ+/++uj91fGPR5ctN+yjrY34TVtyeobM5cGHE1VBHipOO5tOR/wE/yojdlcTIZm8gxgzAKLyDd7Vuu0Hjnk5fKcXeJRDBoK+1xRghyQdZ6o+bor8WeZApaYLgO/3xPPfZmWXQyqsQvD3/x1ajzMYAhSBo/MW2bFCuAIoNTtUI6YMKl7Ji8SgBOhoEaFKaQH/ywRniHfoF0Zo5H79s8I0lK/7XyxW4587YOMLozYoVVX5+LwRvlRwN6k1A4tu89AOmawviu+QayvPMokLF4kHE0WlF8jL+ofZDRp5K00SmHzuJfXdgsiS6qy+u235m1o+qBiMcD+dgwZEcFiZ3ubnUdSH1oxzSqvwDrmktWE0yk7+jlyADRK045kBD1b8TXxHKXYxmfegPvEwdV/1E9DJBY6+yQj0xBbmvSYzSaJxKT+gsNlU4YTqFMUw8PxMoCo5rKTqLnGHy4oDl0tWphEn2tJj0n1WSOgzw0J/odDQjF8WJu3ggaupFR9uGLpaBuKJHOW5FOE1BobOygrrdJcYilOalVkfS1QqI41wpf+QcxHWHy6/Mq6cMiOtPkvooigr8R0z7fH89+Iybhh9gIQ+XufLFugjGQ4VqUVDzveEslOpIIFfhpXwJX5jJVnkn5xTQf9Ubzc5W7qzDiYxgn80DAX9kjgtAyfWSznTe53KCnKOuu5jkwGBlA77N4N0Uh87447y88gGTmum049niN4vkpLkFbEzeRjUBr/6Q1sIJIteolOzJCWptlxAANX/shrOc5acncdHCyWwyNbknsxZIhqZD2he0dETOKh0atecCjTuHFagQwZ6G1SwZv0wK+H/EpmyfD6DUywAuAqd2PrptVBjBd8EB1+/UpfmBrq5BGxIksVp5Ifg49UnTB8YJGNgg6HPI3MqcDIqSWYvHk+X16P4ZtBMCaPmDaFR3N9Xx0OMd59eL6qguDb29/fCyO9/+YUJf/OSRFOfUfcaDTG5ecdoEKXsTip7dpy3l5JrMk+Nh16pXdDpm4P/y3Zymu78sxxYNznKLPW8O6JsL11FKXug9mDOexY30H0pWu3lbFOKJ1jbfWsj1mDxA1uxDSwN1GUPpJFuUDlaDFQC0TUykA2qsMk9hlLdVPV0btoZ1vIL5AoY5kwRnPO8E2UR35C4tOhWlMTUatRfYUIx5tar7dzjWJIMTq7LmIng2pFjMPtGXzB14E/Ray2QSP3QKpon4qgGe7foVMjthOcXRxdnn66OT7+jUMNrrDyEB+ef0GUKO1RUHa3wJe0aPJ0WuPc5g8+CU5bd049D5Oa3KiGKYBpdj/jCSgOFhpUxvsWURnwAULoS9QNIjE9I2zs9u7o4fP9DgWN2FrUFu1kIRpFapzasfQqtp2ioH/BSCNtq7Tfa7Sj6OXIKM4Gehu93tQw+0KJykHrM+993KfWvR7LPhfxF3iipflu1du6HWSDb3poP1502/5wIz3r+0b1fziOF/8YnkIuRy8GEuQs6V4UNCnTYgJTYYrabVXE35edsCJ/38CFrxM9Rc4OUnhtoRTco5eXUjKL2ZiIoEr2i/MhV4Co+zAb42vutQ/Ry0aTXxnPmLXfqQ38Yj9I9cMGWuX069lM4y4Uts231d/GQTKu3MBWweD/bJQpCr14WBF49M7TqGWFVPz+kyuPQil++DE0w1cuCUKqXOpAKUcrTkVQmVI6/Fo4aepmeLE6KSG3WrRgKf8RJXsBSNvQoLzsT+0P7PHonUzw8KotpBR2/sHfrgooK4mA2i4GxxrTJzYAb4+LGtVBVyReRfd+K1o221gatYDupuJU1MSv8hcfXZ53f5i/ns6mokbLx/XyXzUJ3TY/MYGWKzC8Xlz2p3Kzyz3IBTTnmieNWKtmjOqqywWXPR3drhZTbrqg5TFhIEPgqXyEHUmz9xdxF8lxFnuUmkh3ehhamn+dbkt2Tykck6zWylb0SzniYZB1KNnAmyXMk+SWcSF5mCRtt/cv4lPzi/iS/tC9JUVubuZkwsHqW5F6mwdsTQWVVFCEFrSKnIF6bl9809phyZGGMpjRVMEK8gbCFFfbj4FJ/O1ygQojxrk4RTSbswlaOO0yq1411TkpY0O5WE4NG5i23q2237bVbHyvVo1A1mmGlqvN7L6xzA/rLu938Et4v3kpLqYPlV+ZgQX0pZyqjQk8aawk4w1aFG1/oOVPy4wR7YsA4UcoOk4CFSKFDGSsaDxO04atcrp8+nOPJNB/27GQQWfvppr5AG/oBqV4kyx6wmeR6OdL958OTzuq+sfaGW/9yvkG/oF9Q1icIJ4DMWr2YxulA2/JCu3rvFtl6nn9QkTfQWgIYWb2Zp8p7bEfPzJTa2CpaPhiqsC5n5i5pgVuMGDFB5OCGV8QXIayRSVMabCbi+XKDlvwjY0DHrXztWoSgvkqvGhX3yk727qZ5f3ZfqGpfEvlsOvps9ttnjrY/GHV6Y0rnnLLirpkEE28hVeRaizOAPXl9GV4r2mcR4DfuTRpuHHpn4Ma5hfaXdNVVuLe2Lt9fHJ9fdb77dPzhCKPrqRBfDDbkFz1JbvGSoRGE351dXgV3e5aTlcjknaQ3H85MGXE8bBAKd7PyLWIiM8h2s3IS2d/LEs1UcMHPVQ0nwW+7Q4qWWA6Cbyq6sm+D+aKHkHdOpcMJLPgRTSnWqLDgbkBNXnbxnnTnZlrBce7QYPnLFf+j3aL8JLjgt7hIk0VUSAlVVJwwCRy6yVZHix5sAlxDE1WVUEXqEn8RQw6u/JmkkPFWpvMb9XeKIsh4b+PlKIck7+R1UPq4TIYP8aiYLLr4L0AXXddfgjAymh3ViIcqM7whzKfKOfwv2AlSFeSThcq7eyePLjnV+knE9bpbKo9GORWnyNWNk9vgm1JvOR8Flevk8iRQBJzH91Um4hKa6DGyKtHzEMTBj999vNpRXdoZx8PJjtRcTW6jFIW1J4ifwuo19HjvobIcFpI3XThFZmCkXQodNoQeTuhJtCF54Qj49uL8pW5nQ3J/EY1VI2hLs+mH2RCgHzxAnkfsW4qsD/P4MYek6svfQxG+RCiiqV36l6KnU6e7q9+x95Yh4Tn0GrgNDjk11LXkPEk2WLDj2ySexIPhDnUKVmsCR3nBev2MxrUcyv6A74LzGNMJFtGUy2liHtFVGRDx6GG4WEM6+VSvO/4WyJX59hfYzEcg00wqv7+IH3eoXd7L3JlkhyjhodAsntxMcyh0ju9g5ulfEH0KyaQK6RCHK/YpKKaQ+UqtLP4MWj0d3C+C9z9jT6plMZM2qnJXqjZlfwrayxyDIEFcTOajnZk7TkUiSXDvp9HJcLJ8CE6pSPDDYL5uNQ1nKpAi7veDarVK+LsBJk2HMd/MYWtxLVLnGvr9rOpSlIxniwpmpZbHQeUR6pmjh8RuYJwt3POAk3h6KcO5O2U6rRSeheTRF6YirQeVinIK03ktOacHR4mZzB6SJWwNvWRt4s3ZM+pZT6hUws+3JtuJ9HsxsMVapl7qdthPRiCg0PD9Ou7vFrX4v+BpFFIm/bFmWofvKr85viiix7vlcLSowCZODUgPdwWqDUKC8UtpVPvUdYZ95RfC/rmslgnCIL8wmhr/xkQ5CGxWsp0oUemboaZ3fnH27fHJ0aV4WQ77bJAz7eHdvJYWoy1zqyrvnXAlYp0V20FI1DYyvNgqW0sOnPa6KonTbFglc2iock2dzKY2rFR4mq6VwTwzBckozvQtB24NmnzKwcrpGV2tht1ZBXTB8fKhgh5WSPNZ5T5J/8YH+ONzb1aJB44nFsN/8l4gy5lPhmfr08jT/mI57FU41WF4+4iywjDeVQ/+iC9Tnl+Z9iwh9XtVQWir7viFrO7+MJmN4seOmFZL8+m9VG0uuuCZgCuIiZ1kJcFWQBuuXca6mqNiAj8kVl67YOYqzy6fxGgtTsgVm77E+ANoioexMPeQj05t8KYze3Oga3PKpF+W5LoCqF+S9spB9c0BBSGrDqRuhhBLG93gwieorVGtX6/IEIo9sq9e2B5aYaon4o8FQ7duEToJZ8CiNMrpp2R2m95zPamXNEf2dGKf0IWQg4WoMYH44++hs/R0tVOvhTLvvjpl3hl7zp52cZtRO0ZK0GqFpUuGyrCszezZvVxLfYlkoq/JyUNfOWQ/xDE8ZzHqUZWD3l16iZj7G0RGst8sbkFiuLmdLRed3p2Mk2zFBEtLmHme5Y1YCJTZ1S2QWdZcziIB90LPEVn9FsEY094Mk+vhZMhuMFyMhgeDKSzdu1PFvglqqoiMIGc2fh1cIseooCQpVzOYGOj/+ye+iZH7DvxtqIOuYpwoswcUxjaWM3IeMhRTmHSKfC+znEFfdgkeX5p0znvH4kiYbfVa8IKQ6jAbAoZflA1NYTpeiCvfFNmt6RIaJEp1aA1IFamTfTrDS3fyFO7Hyo+BkHGYaNAzwgudw4HGXDpElEr7/hlLC3che6hMNy/HUdwdUKqBJ+V0YKQ5FuRw+oYED8IxsextgKY6pbMqCc8tmTyOmWOT0Kp+QKXnx+dRuLKp1irNUFbhvlBXcVj0B714WgleMucNnBuvDtpaxfcuOVWRF05nOkc9iK+CUHg5pYtPYDcUiJlFapvxEegQNZ58xmtOImqrsd9uK/4Fg0PwO9jFk76aNvRundni2Pb29hnsmf+YltD/YwCsHwtXsAE4XXTkSpnSJz5S7Pgt8M+HGOYK5WA8gvQFLF3pJVWonpqBF+QmYPqti0oweTcexZPegN2T+FSIO0N0LijZn8WKm6kpuZ0mAzTo6ydD5efa9Xze3fxzCVO1vwaSomNnYpfHYjKE/f09zDwc2nJuiQZB+NzwR5Z/y2Gu9xFXqvZS9Jy9BCqdATPcbLXA/Fr+DHM+PPRytc8N8j4Z9ynqqEide4LvVvAbk81UYORPOH58wIhF9Kgrj5Ih6rS4yTMgFNdhpUIT8IT/xcLQINQOqwZ/4JUsEMsMbFtNzbaZmm0sBb/3X0cr60L8PqZDsmhHq7eeTWq7MGFNdEgL67L4U2R7n4gmQ2i+2uzgBpsDZV+izARj010JnqCBlSENzK/26SNmQl8F8M2j4hWyqNBzmJkAk4jRlGwJZp2YIBWVJM0aMBKB+TLHuAza3U9UKkq5s0glCG6RrcZQzFOPOocMCjnyaPy4HFyDqoraitErdZ3A3jpAO6H40s5kKwNTH29pSDX9cQbyRQsmUE4BQ6frCz8cXxy9vwKtmufrDm/LCbDfHo9NWhA5qVCjunu9wu8I5ZU+Y9H420PQdT9QjUwE5UnRwT3qPYZbmzALxk92xFavqLmV9rGJJ48lTM9duuMPCD2dANN5tbsC1x0/JNxa6tWd6ZVajypI3nIILToj1rHiDY4UIb4A7SLZGDNBUIHnjcDngEYIwZ8xX1VpbgXyYr44Wb6SYcBITeiT/1xZyTvBvB9pL6Nz2UP2CIGV9GD0rAci+wOR3dGxKD4ddh6xDtgdNImDyXI8oIoLRL1yULeV6Ws6WERDwa6meNkU9MWJlRwAtTQ+WFrwofHfQpBWwfDNsCnjiU6aW6LjdbK6uPHK5ewDTyI/kiSJK/rCkhnx96UjGYYrWjxAkCp5N5WiVo1yLls74HE4GPWRzsNVVU641hM2t2qHqUJwOsLff/6H/+3Jx7OI0vgiilZQ6H99ogfLGfz6iBwiewwGfwrOUdR6QkKsgnECDy61giRaa6hWHsE8d2S7a5GvO43nfVvokwIYne1bclyGJQWBNtQLNu11m+gdLNlo/7L7F9uRODvjIEZfSw+s6rBcWFZd41FJ6E34EoPH0B7wIqjv7+HfL7mBxXBB1prr8OrTKfz/06OT4N3R6fvvPx5e/BBcfvoI//4h+H//bxJFqCtyQiNMaEeqV7HplEgvJb6W/cJnOXDF1JxiPIpbgjO9Dv8UPG3/ervxm91VgH+KfXS78c2uPPl49gF/vuZfl1eHV58uze9P5ydnhx8ImPnwXQT11A/4xYez353yq8N3leMLevWKX11cXQWzNwfw5I2u9N3xyfHVH8yjD0dXcHZdgj55cXR4eXaKHcKaQ+esQlqVYSRl/KNts6i5y5lkoblcCFmQluLU6kxt26Q3J/n/C0U9WoNQX3UJQtcc+ELjteXkvrCq1ucofqFsPOqzLfON6bFP5iI+TwISHSv0V4Y3WpFkmB2RDW38FUsSxEcoJVNC9nzYQCVVa2mIcXh0bkd8PPOb7GFBEyUNpBlZmWx70sH8RlUJX7N6eHbDGzN9ywdzsTBUUBwy5CMKeBdKf7DHMyNDI5MItrZbdVgQ7AZPmS1A6eZT0tp2vtxu0wEM3BmdvOE9KyBpT/BttNdQya9Cy0HXdIfsrwe1TfsCRakv5jPTkfniQffDwuSnLqzCAvdgqT13X2CGADk1rCkjvVG0E2JMQ8WWYKdqhgQ7UnGfZKH+ooWsmc9cfjG/kQlWrIWWhPqBHW01dg/air1EW+meIGvR4jsdg1kJnlMjEN8vGy6OoeYkHSaDWTP8SWl+LrmoRuX2j181pRr8tIn/iVLN6Pp1r1CqnudpHpnTNkr3Ozx8B5OF+894WtPd5+gxiBdkoVH2MYzGfMs2yQRKUdV8yFeNjiNPMs1cnZ0HVxeHp5fnZxdXl0B+EHGCDwrME0SZ4BNDIYq8AmeELamEaUK8MEIyYzSLrCLtN+VfFLGLZkB6dzo19qngj8t4RHmSqlouwihqbO1z0mH2XOrpTESOUZ/uU57MS06MMkSPU2O6U9yegqaHEnDoMwI4urQ6GCTakBuj8An14xsUXjUqNQJjVMRXvAuHm7ptxVRBMeyK+G6AaXjhlatmbG9v/zAYzILr5WgEvDO+mUwJcxnb/Ws4jd8GyS1I5Hq1aMIldH9um+z+VYh0X24llAP+ZxoL7Vr6lJ7CrgOeENvUsVnaZE82rPX2RSwWkhGL5dNERY4DW7zGP0rhV3+ofDWufNUPvvq+8dXHxleXwaer96GkqLkZU6FI5BC83xcJLNdCIPJsktB1pGVQzNdSG88ScmCb3xVKNnSrZAswXtkFpQdLWkl/NL/zih53zmc8TG1XA+GGYoCpC/pik/qLzDH1NFFU7U3pEqNVCn8NJNyDzfsbwpIJNcuEx7v78Pwbfn50+t3x6RE8rKuHzhlcCl3ZHAsemFrT8jm+fiWvU/WcH59+F4BsAEXemAr46ZsD96kW5d3HF4cf4cFrpxzoEfLsP6go6G6Ma18MKRgwU0ZzCvoIjat/Ox1OSuGf//HvUeEq3WNqA535CNTiDvnxAw3pskud4kqbkirv4lECCvuf//E/k+6G/3K9oCQ/3TWe4tHq6X61CkK2NkFHuXK82YLq/244K2EVZW4oUnVsadi6zr3EnFL/8rqHV5n8dyWob9mGdxOlABX/l6dtGO42DFfqXv35H/8Xy9kGy/zn4Ol626dmXhxdfjq5Ii1zkaxAfXpSHawEuzBE7LenqnNWgxqWbhqUnoRZriI8mkH8aCib/DeV3yhb/J/wqvN+Aq84VxnuiWi1Q78Ux4hYWFvOScJEOwTm5oJPkEOttlsNq4/tNV2GtYLL4b/iMffnf/w/+Z//w169av5LrQUHqJdxMvRMtKO8yv6fVGVt+zaGR9bwmdSFituOKLGYKu2j6p8Fn0yiDG3IS5BzIJ9wNVruhqvQEjM6wKxpHl3ALbWpdsRmnLFVpRXqnKrUiDzW5Yh+xgdSKoe0WCTJZh15gUXYnL0eQCRtEa9f59jDtCzFnhxWp1nH+/N//adwK5vnAi0+Zz+EPsu3imPl788PL66OD0/CLacSZBvOBrczuww9sbvpWzwREbIFS+kbIjE5tBr1fQ8cAJsPPQ1mVXS2nNxFnsKoKh/UmMrjjNoOr3zHJi5No6wjnf0Vr9PBPalICH/HVxmsXVkLGdtCPPae7bDYbYtCXt4T97kbUWyxBM2DcAGI6c16LXznH5nh/F/8z/8eRs9R7UDNJJ4mLNfLmX5RFc+q9y9opTRejVqyNLc/9gWGgIl6VUCP3dkll/HH9F1x5xDzl1NksVYBJMnc+HCp3rifkDnY44mh+46F/F1NtaUen50eVd6fffx4ePohuDy6+nQObGQ5AeWNIkIE3Pgtrgt6KGujYfkuoyZMYciPwTf492+iRhhlzi91x5w6vLC/2aPLOUmDwNyUpM6ZVDn4vyeokG4wbP4O6j4Ld1CeRDV4oPxaQPHtYIrgDhOyhH8rMNHp/LHJsjkuGwqE5Z+fQSVu7hkV+RJqIQUJOMJ4RinfJ71bUFc+B1ifWpow8v+0YwhX2plPpwvzIOKKlS/MXjAZ3EONWoeeQ68QtAg2GCLZofhV0h0lILekOpjcDediaQivrjoXR7gyOx+OL5QPpvV19XaKylywY7mZA8eBdTiDtYWxIwJHgy1Xx5/hv/A95lVNBCIHWESycHOii3CkKGZJMvKEUA01gSpPGf3zq/FX/cpX33/18avLjN65qi4eFkwOxmglouzoyukNSh0MF8FIZ1CySj1NSrZuuSBYf/Vlq1HZJ+dQ9cDCaMJGFcS701K2H+ET1ruqPE2oq0aAmKBPBvcKkX74orKaLLulefjTQ737U6tVq7x5235B4Jo4cFg5TFJKagu1zrDtKqY86F8NMAc66MPfojcttN3EDpQDhh9EiEtCMUTOFy4X1xVM7tAfIB6EQN5hfP21IcZiPEsvreuqG02+SOPrXEs+AxpOyr1MpfZ1g6fHMx2ujzB81tJIhear0ssJcpSSoEK4Cw2JQQxRrt9xjd6Mpl04SvTiesEz51zLzxqYgwTP7hKmHOnQ0upMEKWBR5y+h1dsbDoiDyhqt4U7tWG5O8HLwt4qN/tkYXMeYTqcFdCxfvw6wClW0MI7hG6QoMTxiGwY852zvQ+2I0Wj3KHD3CQ4Ovv2rWI3eHceg5QD+xGhKuaYBVjfLqZnG3+4O7+KcAejOzWJWKDKu39TVoDDxOSCHZLEM7K9K4XRWwZRzKCEEemePjec2ljo+SzZjumhSnK8Km6jhACRiM8+Gw0if2OtbEummbbPb9rfFAuUGocm5dVCBGG2Qn/zsbVQe1vmqIr7v5Msr6+HDzRPVf4bT7Iq7JLQ4hKY8aUE5wD9qysq49Fw1vndxdnpyR9AAKFf7y+ODq/Uj6uLT6fvy0Ft+qpWQ9/R+zDNIXS655JFGu3TcY0MB6XJTpz0hkNmMujO00fMol00nIxAAJ7EE+E/7kg1W6Bl6DjbwwNld1fbutPFhPQgHy3i5DPeqgz/jm5bYN02X1unMgGoURn0K5pKju4KFocjmuvg7whyZkrHLokzaDtF7tIdLO4HIPnAi7E+h8lST7iLGuIOtBy0blBbEXfIXehcnnQf7GYjDxCS3qZ9RajaFlXR4IpeUhPtDGEogaM+5Sx/aBWjUuEwYhOz8pJidvHIYQQJAnIIs7CkjXSQGe+xm/l0SRfLYpHNhFd5grKscCz9ku8GUt1EwslXdCliZWvgcGjZO1xG18V9qsIcAnFi0BdKZPdvtSMlLDqoLUwzohIi/cPpEB6ORtZNBtqxVYRYZnzKXxZfaBdOA/+rHRstuYPaa0Fhgt1HXyG66CuRaErXJoUtWs6iZuItaMCZQtCdwqqduzZ3Q03ks9Xr+XQMtElKrRe8VkAlYuq13eWr5q5phcShOImLXshtR4FRoMY3QT2VwZU6pLScnM+Kco0x4bg00c5ysld18L+wB7l+VVrLptSHzGSE9JjzIIRnRDcBocYLIvztMCX+SnvF0jHJe69EujQDABtfUvylfNyym5Xkcg4x/VWTyyKjoNWoY3fsem2vvUwqiw/D6+sBHsyWEsItVYNLUtKJzSUoifdABbsh5WFCt5qi7iVV17uUuoSJXamPuAioa7T36JlQArT2aaIIwW1KV/lm9RoUr6d3nZPj06PVTxNQ1t51ro6vTo5Wf/6nf1B9e6c7fYkVQJGLy6uV+S6MHP9DWgGIxJS2isqQ6ZgCGqf8faQ7VhdaoGS2pbXgiapd4dvj02/PViWyXWMjq0jKSD8oOwhr5apJvqqk9YT3GxKP1KqbNUgfpRmjJco+bRywire/WNkq8oyN9GEZwdN2OdhmJViai1buSOTyOwhatTbFTXL+NHzVqsGjjyBKBh+BwMSWO3Qj0OnQauh0aKl1OqFOqxZZ6hcKhA0XY0p5NA8nsyU1KrMPatGU8I8CoFcjoJyA8+EMhFGQHlAoJZtmPUyDT4HYS8u/kYlkc43HyJxrYTms4X+6+D9Cnwj/iP9bYr7jkNIeR+srGsezEnSuLBJAnSUAWfUv65GpAqVN9aKFRGa5r1Jvpz0PguB4Ai+HfRFngXSPQXwDlDfeB4jYoA54kMATYvHx/Ib+rh7Ob5aYiOGc3pT6A46jxrQonU5/2ut0ynLnj75GvVGcJE398UV8/8F88P1gNPtWFY2s9qpxv9+JpaFSWKnMCXwIt/+wN0iapRDDMPDwk8TSsPtuobJm+D2IGAGWfhtMx0O+iyGkrZgdtrmGsLAxigW5JQAoqZUMVbN4OEcp7vh858MUaRSUuHVqj07VaIOKk+RW1/spQdhPyiiAUavILPvB5eX3IMsO42QHtaS/wo5QjP8AWkIog5NL3ZXndgC/q9wN0V6KnvFN/N1RIPIgQUt2G5ZhSJ8n6abZKsD6pZFch+fojI2aJNl7ETeQgQ6h6zdzjDvkCB+Q7vo4hEbwdH54fNE5Ov1wfnZ8etX59uzi4+HVilTLQUx+IhuMhfNLMjHPJoMKUEwTBwU+FD9sM2OA0f7jmSBn4wpB9LsNGkKQMXc5qMQAAb5C3AsaZUlI1sBJnQb9ZTyqgEDd+7xJI0AoWR6K8B57G5Htu4ujDqwTs+6BA1JEG3VNryC+itTKHnwVxNeYpEzRSCIzN+ibpJahZUOLRXVx/+u93brqxjQ1B/jVW9bMaE3QfMiipR22vmGFPO9rG50MuOFzaRAaKdMWIcuF2VfI8KUmOtLYuyUokUxCto41ExRXCHuPWzt6QDcnYC86qxfDNgJvUHbt4tq6z6hNyKXyGBYymMkd/AXiVmg2cwK/Bx3Ex9MNnsDSVSk72IsKL2FQHwGlv7cDWwQjhQdJcWO4ATZoB87t+SPtOK3vvKQn05cIUoIGi/nwobgpmKzecj4XSP/sOqiZZTCHxTawdSsKDCVV3NqcuweYK+VhOF6OG8Gr/bfBa6OJi9qu1oNW3rJitQSyd0E0I0OK7vt4uViiubEDwsMIdH+Q3UlZcD7JjJKqtU45bkYNzYitSqYOC2uTq6hEz8Z7vNCpJAMMdSVW8SF5qyiIWzRQZsWAwGN0YG+QfB5iNpw1G8TJQKcmJsxmodMc6+SyXt2jvdcgYyLyqsvbuD+9h1c7F0eH6NoTlCRzNb69uTh/v/N7fLCmL8aNz1DTOOupHlyiU59C63jriAm8E6FJSYJB9kzO5VDcsnGbM6tUjifYvXP0vjS73G4/UJ534RpBaPll1XPGBMp5sWYEjE/8BU3M1OZTVRQzd3YU9Bwor/WSVzArxnGiQ58VVkwRztYSVGHOmkfgYqNg3RkdBgu2ypGATCbuQUXuPvkmFE4JRiHm7EjlarW6bvmNhznnleoDIdwG9/F8vJypw2jdtMTzRfFhuFtYAePNFHDrj3xZHwgsNNTzyMniyawMCv/okd5JYEr0lk50FXdFaWqZtYTr+lGhUtYU7dY+hg5p9kDSRRtDn1rE4sH50UVweQVs4WNx/Y/E8grG+R7F1Pk4GMxuB6jKjwxnf0tSW4XXN2/65WSEch3JCcfnMMglQwivWQHLxYymSQ/RTtNbESeDKtq5LXODcc6OCZbItumRJIfnJUMaKROZnRdV2yxTXlqeLmK8+hM2h2kJ0R9OUecapBE4tSmEj16A/jvoLUkeZ4JgoDd+qeKFlHaPyOHmFKR/sD11TCpscZQa3FHlGHP57EXv4RRcl8pKM8vLL6zsE0+z1vawv91u7NZWAf5gsWO7zaYheMDfw4MG/VzOR/JSID0aGMLR2nYgzqSEBiajEi6QmRQ5ZnwyKWKhlcF7OxQlBamD2y15RKD4PmjlwwS048cSX/Bk1AHQAj69A9q9P7q8lPDxetjIv1DV9QJd6QIn3OkP7nagBQoECDOY2wKynV5RAhxtH5lNlbVlpMGK2IM7EYGJjDGmvLqwYmh7KuA8UvKLZeaxPndsx7qJlDHY1Nz0Wg63MonF7O403JmxElyyoVDfKClH4YPX5FJFfyOOzetX5SC5XS6GFFTfgb6P8Ra6gxcrpQgEotFyPEnQLzfKGtd+mjxha6swKrIpolnzW9Q/32G6e7k8+ThY3E77ru3NfI+1FtbZqhsr5bvO4fv3R6dXqz///X9TD3+q7e216m/ffD1mZZP0EvXStgiWvkP9GHk3quL/Do674SLK65bbhd1Nu6A8yVK90F24WFr2cE/j6J9CsWnScWkL7ZGqsmeZJT3zSPUeXVxApRuMau/124O3uwe7YxR+5M0T9nLdTPosoV4ewO7KI2McdUjvMZPu7O7U2g3Vy6zF1Aszr8yleS6xtUzuEmIcYj4NyFlPbKcBW0wRLE8Q8xah34HXMAJPUrzNGq9jE2Rd9DRhOFxTCr31NOTUt2tZKRFRjdfr2srlC1/1zn7BdeVYdBvC6YI6A1JF5WA3KDEwckRpWGpBCddWVM3uBnVIYy9sEjqc1PqBpnK8qNlKf8xXODwGl60j1TpJcpti9miIvBvGBUeXUw7vHB3jZelOrUrLlSLPevbj8SF5QEUCoRCWQ4IZ0XW008dgxvp9BeI3LXDKIvLQ84pcA7ovoywiD73IcV6rY/ScGRIpwPDk1cHB3oF1i2TXY1vigvEywes3bbSoEz3p87CoIWUDg4d7tdqallRhf2PwfRj5Z562RiOzrCj0TaWD7do/QGjXf2sjlnmi1ox6kF0u2THQ4aQN4+wekZCmZxspMfv4DTT31tjD0N9J8MHIXImf+GxwNo7dEhRT7BMXKJlOonG4nJrocnY+ytauUooFvBWfBb2/zg9Pj046p2cfbEGZqEO3BFCURo3ZQyw8UoeG2Vkx3zvkxbbT9M7OCM42XdCGRXNhrj6AYsC/5xhKKhDHZK1m1ZqWVS+e4LqF5QZaOJAPpoH8jqx7mXJgzP/YJetiI/KSxemzJwTGX1bRxHNK2lcK1n1QDSNwbqYB4zxlT0zHaUw1oS8efYef33estpWSWp3+oh9/DxSHZIbSKfPDHtauS0VFk8WHiUVuFOdl2uwQemuFljLLxkMzdT/j3svk0sxLNNXEF9MMaYFGynIg7nMjxLm5Hd7cYlUt14TnZt2qlwN2XXPscE4SLiiyW4s2Su3lmtqczGBYTX33tbQkdjIrtRe2cvBq82bEHMVpyeDvclArA/eW+tOGpWxWZ+nQMwbm2uupRusRtf/x8Ped351d/HB0cRm1G1tFUVhaVMBbJDi4uAD8gdNWsJKvwyec6pU+v56gglW1+oTfrcqw6BYBh3CtQgt1YToq6dOKVGrzKIWJ6O6by9mgN7x+ZFMRXxhRz/m2hzBcB0Ny2nBPzUeJq9fCkIEXcyUndS7mn9pYlWawlhkcTzdkVbZ1K3att6pTYxIv5gNbhpgPqhidP8aLkdI8bNUrb9roSt5+Ufpt46cq/fky+m3rh4/ftX8bmny6FCqdS6/hRHEabRKMClr9qf9ULx+sSk35I/ptqZx9Fr1Q7aOFd4O2yRBcWpKPn2XktX/omyBl9mZnHMdKYUmSkZ5Z9ZKVw6dcfzv271tOPk8YXkw3VFn7ETQl3+UNVVWrOtMIKB4ZmCU764hHkBSLRExFESIxnn2OND6VewDyaFw0AiBRvFiw1IPKTgcbWBjzSAUb64QimS82sWAa9+ouNELZUU6hRyXt75GShlSUOxZhcaTs61r3l+iaOZCISDq8zgIEGFxj0ouOQm0sSTKHlGLOMo8tneNHSkJJnfCWhJRrRXtM55JzmhFPqLUeAq0aOWc5zlHpHkml1unrOXiN9+APg0fCnjnGns+Xs0X+CHMNBo6blNuNPCHU776IY/RLoZZHgo0OOCfgC1pcwhAyadT1KpDy3oT2msw4z6pkOeiWVbIP/RHqtyVr1bM9In/Na8GubDZnFKRFf/rAJRCtOrldc2pJKSxK7rLqz9dilLZQJC4ABZr2FnHMr0YDpFy59np3NBLZLpEF6Z+zOWMrNNG2ZbieteZVWXOOGJmAXMyTrcNqQlxDyb2FjwX29TX1WABswtOrNJpEbjMFi0lqiNJivfqo4VnGp1Naxayo6pOGTku+z2TtNuWiW/UYXt+5RRraOfVPjK+gehGtbJf1TGfzhBSrSI+v3jowrR11H4KqdgcDAJISiN+uPTf0LvlUoaB0gnsfUUW6KNNeh5ZdOig96WW9wiJxhAl5ZURN9UeZRKMOMNCm4qTRBqbLeIiekWbQFqPs4quu91U8h56STyU7jcHI42Er1L/CNgzDvOum3ln1dICAWFeHXYTvhsmwOxp0lCmjxC1BbZk33TnmFM1a/nLmDyGYzMdEYKTlsCydiIpKHyrrZ3eoOhsVa7V23lzcgd3UZHSHEw5eojyp0OdWSD4rYVvhHOEdcui94JFvCbmg0h32h3PtAt+7HfQ+gyzEKVtbXBJBGit4Nxo6uVXzTho7Ry1qINRDPjZWjUAut8WgQa3naNcpTaCZfoA6PV9p6WfWElssJwyGmp+W2iW2JKdFTCel/YZaxw21Q0dmV7sCFgU3ZiHrDA9MFy5LT1uUuzbLmgxEjJTbxoLu/anNfjK6lKV2eszJ1ltzRcgxXEkp8tsv6R5WKYP/nLskjnUfS2rrqzaMwuruk675pKs+0Q0ZlTY9qxYSxGd0fCU7y9mPRxcnh3+4tFBIx/EkviFEBthFFvpfKcZN241MWCKfRmq46v0m4tqlUoa0gbY/5Y08GE3JWc1Em3A/XAEO9zRDRsQka0nTLp6lX3zmohTBPYdDyq7EYb1FIUW6DllddNxpMvBs59W2Uf/Fsf+niSYUFm6E5RSsr5qSzB4DjpUgBpMxZK0wScyTbf1aMY4zcQFVVpjCinCa2PMLXvHu6ZCjWSlr+XHkiSh7p2mm2/LgJMXHRs8holSDi0HcuyXPFKswmu/JslERI/5QIo+UP5MJZFO3OxTGWSHHwnJwj8AgGqEGmZlGMfGgl2TlKRTM0DI87BGqw3xwj4czevc8Jr3FCPqO0RxJ1blFsHFFEhjdOMaIVpUqfLnoNXMw9K4Uht6/zwAZ5Inf+ghouidCmcW/piUg26zVNWaEvWWymI7DvEbiJo0FxS7xly/Z1y0RO2Ymg0kT16WWOprxMLffXbtKZmIBHdVRjpioyoyUeCgtdrt2i938FhW+YRMDw92T7rPEhpPVOLT9TYtPUMxYwAbdUMyyoWssDSUvnDKfEX4tejS2V3ndFG8yjNIwYDRtSucE8myrQAsLBTsGFjnNEfBSJtpbZwMIIeEtlsIQjd5giHAAAvdJe/JmOu2Tz1tRe9YexqhQqOma0vag90KPHfFNXiTabOJt+DbAREgB4Y4SuwetDiWcW5OnPadJ5BHQjuIUFjSws7cxjhxVRXiJ7vDal1Uv++QWOUsXDrT7YX9xW9zofLFoonekjDeYjZZJAOoI4bziJPWnY07LRTchYoNARXiA94W46Y7ffzwnSKrilkz2MQYbDuo1SvGFDBFpW5AJTPJnWdnA3v8YvQ0mCMSqbDLEQot7cPaD8ZKmXBxvXctyQovSLCg6TMvBO4ZWDdgLm3wNYGqHGBL/aPJ/vdXclkNDkefivJFjPWadsoRGvIVF90JyDlgf1SgHjRGEVaYzyv4mdRWAk3Q7CK5DWh6CW5VC/BnaOkL2IAflApgPMAxYakkyYvRd8mqpPBzU3tAfk8E9hzWF8yRu7Nb2X/NjtGcUzESIt6F8hQNqB3dutUOrto+vqrMB4b5U8sr0BvMFFypoox8/EhMjN5lKsuz+Lf6x8/60aTu4VsUGW1ARaLSDB+J/WAnMxOFogbgzzQ+nlw1PXZbyVU9Rlo6nDo+ig6NA65melAHJugStFKZHCppxUTlFtSjjFnlE/8CmynGMtK5SNHtfVK+XC0yDt2UZFy31Y43kxEnvLGyheM53EXTqj6ewXaeTYc9SW1DBwOuEmmOYXg4Z+ptxpkYoBwhmLIKAW1k3jCFtwnuP6suoMNhCfx7fiysc2XlL4mc6mM/LXKgcMEr5iAQNF2rc49zAFoFMPrkim4CO/CWNmyd1ORQLW8jtN00nmqYnzWx3rKku2Rp9WTnElgNcrPRn1OB5d6jMQNfAASn4kdsBUkzgJL+dLhR4CfFJgSvJqNZe7yUk0Qmo8z5buw90x1TSSlXQzo7YQDQ5gDBhFVhSmC3eG4wYaLLVU/cExtcA81PJndifwqhVb1TqbUHFm96rTDztbJ24+gNKkkyU00lu4HNV346nL30GOB7+HZpKMHAaQyOoMrKDMwou/mo2d1k8LDG7T2P+qYa5UK2c2nY2dBRhUxG0W0lD1wg8PE8s/beMXWtS/6iuJmHJ0LojApbRPglScAvRudtlvuACGZV/R5G/7SyajTZKD64RlHB4c0t8MIvMnIVj5vS4dA4zaUJMxIJFT45Pf0hR+xYY5cDN57KXyeciTxg2Gh68EWPy9cKkSsAemkQtOtlLvWYyt4wTqP1rk7gFfpnELCmnbDtHTgnnmzuKuMe7kZUxR9NJEBFa+H1ZhlUO+JckU8Af7fS+VJs4uwEVa3W3PTGdFH/J2gn093f+7yVhnJO+2HB6ynph0iQ9rTzcCFGRS5PluIvDnBGudJ3+u1tWOKOBoPI25Wa0EuaAV3HODK5Mzb+KtlCzb8VXtBpv2rIIQq9MANIIdkcvB+yV/sGd0ytD+tiqtdXaUE/qbVkfkTt8K3yMjydDYIXv5DDm9JglA1A7m9+UGJmIih6GTEl/RObMvOXEjjkAOzA6j23svkPSLXWaDgWTHY3TBaOMyWnLVJawbCIImNe/+XT06eiDlfPH40uN4r+tUzNgLfVAZ3u+Orq8Oj79zqqyTMjFkR84OZNqzU6FJolxwoujH0MFQIQXuwrpSJR6xJnMGpZ1bvFiCqRzOG95s9/KnaHZNJIOGkE3aOeo7paFIObfNLo1HQam1aZ0NEqz9TXigvojta5523uX9H+vS5hy6znsKr2OsyIBTqk7tQRt5Vu0VMZKiPgrgctG/CNsmxaxJG3nEk7mcpNNMmcF5/ngPn8dzcrIYul/nDkzFA4v6/zyh+Pzc9yj0fO2Elfi79ly1kGQ90lnXpjDMPVJwumq8OP87FlcdRbiGp+ngLi97UCnEk/uLkqcGj5hlwvShU38bdNA3bb9g2R4VXtZ5DJG/8GtK/FxZovfFpFYKBBWqyHD+RH3UxxWxvA3WeoJq/Fnm8SFn+ZBbDz38sPoSzkijoFWFnKthZYjNuNyJCtLQlIHrn85KUHdyT02D8Sk+PsOevN7j+lnMSOVYEHw7AkwDu9fGUDRAsfKgwXEcukjysM+dfeVdX9WNhcQTY3dV6bArQ1ERFMbkcDVxue9MsK/lvGvznBGPyRPEF4c4f0P3h+xuC8VscDvv1rKDR/7dTCbTh4X8XDUCE6ADT2wdVZc99G4FSzupwR0mQi2sLqimy4XBH3HYTsCF5uaGZv+zbwc1HrahxSZfXzeOTl7/0MBS7ZCNdgwSYsrh2Z8O+qsOfOnntSm/Btt/cu1lrZIeQOSbHxgWoXcp6YOpmZ6Ny3KK6WgaVJ8zQcx6LlNE9DkbNfZbZwMShwujgYSEa35mp+NW5LbNY2kquURto8ZrE+9jcTaz463qcQeU85huuwymhMZvLKpPwZooyp5jnUcJbdpQsv1DrX4D8KtKUbOkpPZ28AkBEFV9aLRXuW0pPLvbdKc5v4IGl6FxYQ+EKVIHQbcmXVO+RTyQKYNoaLCT68i6cRm4w6mJDPRum6Xo1V2dbPIid4tlLQneMKaJP8Oi58IKMDjjbbW8xPsAUP0OPCVKRBexxzKMLb+7W6tI7UcqzwzJbUOX2CdQGL8h31g8Y+hoP+svNW6q1AayZEo9Gp8yfcJVG2Uk06Gl6afu1FUr7RcxNziPhJF9zBrda5i+HVJSljG9OKgDmYanfvbwaTpqfPb44vLq877s4/nJ0dXRx+ircJFSB9xYg3obqOwYefk1MuR/m0XfsiAxrbcwF9VWd8oRYVfEzfRMPobT5cw4XfAAXOuBrJEkEE1VP96KMyOPP2zLd8iarCPWpKz/i0zuAcjP/cqw72+cDxyXE7v5VdeO5HR3lE5k4zG8qzE0TWOIKIEItPecliyc1ufH14cnpw42cco7RhaVnPcU6GGsL6zGwTvUw4kdiF+gBxDuDK6ssRARjbnykmYSnEZuZjMnoyahWtNjBwZ1F5HcF1ltfTVVjYLVkexZHuQMRBlepNDIDSLWCYGg6kvTlE36DDq2gxI1PJwgatb3NCYXu1I2G1pHD8oR7qmxbcjlk64kLtibJmShB+C2qHgFPvSHg0cmClGLu6D/Ov9aqr6q9thQulPEpFQETJDY93BmbZEFQBvn6XjfA+vqIhm+2pKnUk+cxpF2AaS8yIzWe3cQarJu8PLe8YW06OChm85bRp5tz0SBps4PiBuPB9/1aw1x2J75ImXI5SFsBtwxeNhQVJ6uFFsH/m8c4oL3VCjSE+jVVXOrNNNG2MxseZhc6zseRlRrgEJvXjmrc9t47lj20RZuMW/LK2YVCUqOl/5600UjHpb4a3T462cbHW+fars9vY+Fb+Loj26oQXPyZSX6rJHR1AbyVnWbTd7XStfyW5bpjUnV13La6/T7fkPMsWGFKK7Lv5Mo5iTLNnqob6ttDIoKzzvVU4taKMB3WmB6GQhR4wWJGuWY2050cxMrDt2DmX7rSeRstQhMIy+JIO4crFfbwOdYxRPL4S1MtaebS63XRYr6TZ3YrsNwro6yOQd+cdwXKBFGUl94jMSkS2xpS9S28pi9Gxl05fwbv3/mU42zZ9aX+V/8DZvwk5y5FsnP57ZknZM6pC7VbNmZpPWu1kZdkxSxkmEpFrUC9z4TskYqpZ9SvMiUYj+Oue8oCCs0B+geRUJQPrbXZSC2N8KGQxzHOyFajAqqME12mNGprR9dKMDSDVFZ5BADpJtYTkp2xcaykZQ9/p2vva5jivN2l4NLr9TLVhSQtOvfGdrb4WpuadcDqln6XSmis2lE0yvzzHa0qXb/pZ9HcqyLHvSWsUGB6r0l70f0t6VTZGmU/0RE3l7rRyNRDQWdWJPdk2rvAtM1YFn3kfeU+Zc8iR5KKk6rEwPVq4vvGwJSujhiPGRfGPh+lVH5dSVk5yLvsfm/umZPJZ7rHfQo7PE1QiQE21l6pP8k23yhciksMxNod7O1JTJHU8rCsXqUtpHLagoB7ZysGtDipAHk524jGlJcJo6f5mrHH47nAyT2wFmwByMQFKCv56kS9vpLm23ORu0HT6k3fTQk2c0ROfwqQnjW15j6PS0erlAfPHjs1Iqp5xrrFQaklRVBaIJduSiD4MoQXVp7BUMGlDrWOcUpaqtgPIc/zqKua2VgxcvUh9wKAK0hoyHE2lFeO72m3aWTqRznxyY0MZCiRg68oxuatLkxtTcyWh5YycWbP2Hw8q/jyt/V6u86VTaL9lrpEyphu0sp8ZDnhNs0GAMyAt6mqS69fMTOVaeVIetnI6kuD1wMI9aanZ2TkMTKyen6ZHOzLnlSLGprdTI9Vwks43fcdHLoixnRtgwN4POH5fD3meKl813NX7WtYAdCvQ3WHmFUI8Dyte9nMR3INOShI7G1B7adUmYMx6epm3UsSVfD2PZxiOy9PGMkvrKpHpL/vvBcMHYXBLCxVk2BoN5Nd/pOuuYkh1RbLw/0ZwXynZq0n8562UzvTXMtDftFWAmvqkWTVXiFoX0e/m+wX5oOCH1++ly1LeDolUUUH+APmDzRxVusQHdVegUUfmvL89OVebisBy4DoJOSStxLJZUA3RRqjbGmpCwQWvBWob84SQRa5mzEaJn7AROQWlwLC74t+EOtJQoZncoUaA90BYH6cxTvw1ajzun/tQ/JH48huWQQKTDepi/r3LxLZ2+Zi9pN2QIqb2fImWZG2jyP2ViSQyZg78zntXZo55gRIwHRVw+p+AsBJOIJDUYplvuaG2AfGMx9ykMyHeLJgvrCJcLbWb9ZcBegjgNepMLchqscMxn3AXRkm+I2e+/GpavR8vk1mPvYKmtP6Cwe2GLFMdh9bSc2sVeiRwr8VNdD7KVoUG7hJ+V08eiCl/3k5r0ld0tLTDYSWg3tuwXW/TzGI9hNpg/F3g62yeo2VRgei6P2drKgt4i2F2nI/fx5GDJVxcvOlGjEPElGd4ABar8T0l+XR5/d3V08bEstURZwCHsDwb+lDgzFZeQQWcaangiYxdT1HCqgc5pbNl9cbVzmBJlGR6gz1K1iNvq3tT3ak5XUpECJohZRw1EmSNB7RtOLYYezOp2faMeRFv/P5HHkAk='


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
    ns = {'__name__': '__bench__', '__file__': str(SELF), 'input': menu_input,
          'select_transport': select_transport, 'apply_transport': apply_transport}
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


def configure_from_benchmark(text, paired=False):
    """Use the displayed row number, including partial results and legacy Tested entries."""
    setups = parse_saved_setups(text)
    table = re.findall(r'^│\s*([0-9]+)\s*│\s*([^│]+?)\s*│', text, re.M)
    if table:
        if any(int(number) != i for i, (number, _) in enumerate(table, 1)):
            raise ValueError('Invalid benchmark row numbering.')
        by_profile = {pid: (pid, ns, cmd) for pid, ns, cmd in setups}
        setups = [by_profile.get(pid) for _, pid in table]
    if not any(setups):
        if paired:
            return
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
        print('Enter the transport number on the Iran server to establish the tunnel.')
        return
    while True:
        try:
            if paired:
                print(f'Install on both servers | tunnel 30443 | mappings {pair.maps}')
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
    if paired:
        ns.name = default_name
        ns.restart_hours = 0
    else:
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
    ns.yes = not (ROOT/'tunnels'/ns.name).exists()
    if paired and (not ns.yes or (UNITS/unit_name(ns.name)).exists()):
        raise ValueError('Tunnel name already in use. Choose a new name.')
    ns.paired = paired
    return create(ns)


def quick_core():
    global QUICK_CORE
    core = Path(os.environ['TT_QUICK_DIR']) / 'core'
    if core.is_file() and hashlib.sha256(core.read_bytes()).hexdigest() in QUICK_PINS:
        core.chmod(0o700)
        QUICK_CORE = core


def select_transport(text):
    quick_core()
    return configure_from_benchmark(text, paired=True)


def apply_transport(code, report):
    data = decode_code(code)
    if (data['iran_ip'], data['abroad_ip']) != (report['a']['chosen']['ip'],report['b']['chosen']['ip']):
        raise ValueError('Setup endpoints differ from benchmark.')
    if data['profile'] not in report['ranking'] or (ROOT/'tunnels'/data['name']).exists() or (UNITS/unit_name(data['name'])).exists():
        raise ValueError('Unmeasured profile or tunnel name already in use.')
    quick_core()
    join(argparse.Namespace(code=code, side='abroad', role='auto', name=None, dry_run=False, yes=True))


def run_benchmark_setup():
    global QUICK_CORE
    with tempfile.TemporaryDirectory(prefix='tt-quick-') as cache:
        previous = os.environ.get('TT_QUICK_DIR')
        os.environ['TT_QUICK_DIR'] = cache
        try:
            _run_benchmark_engine()
        finally:
            QUICK_CORE = None
            if previous is None:
                os.environ.pop('TT_QUICK_DIR', None)
            else:
                os.environ['TT_QUICK_DIR'] = previous


def find_best_tunnel_wizard():
    while True:
        saved = saved_benchmarks(limit=3)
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
                    state['carrier'] = 'none'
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
                    side=state['side'], role='auto', dry_run=False, yes=not (ROOT/'tunnels'/state['name']).exists()
                ))
                return
        except Back:
            step = {1: 0, 4: 0 if state.get('mode') == 'join' else 2, 10: 8}.get(step, step - 1)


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


def mesh_guard(rec,enable):
    dev=device(rec)
    table='tt_'+hashlib.sha256(dev.encode()).hexdigest()[:16]
    exists=not run(['nft','list','table','inet',table],check=False).returncode
    rules=[f'delete table inet {table}'] if exists else []
    if enable:
        a,b=private_args(rec)[3:] if rec['carrier'] in PRIVATE_KINDS else addresses(rec)
        ip='ip6' if ':' in a else 'ip'
        rules.extend([f'add table inet {table}',
            f'add chain inet {table} transit {{ type filter hook forward priority -10; policy accept; }}',
            f'add rule inet {table} transit iifname "{dev}" drop',
            f'add rule inet {table} transit oifname "{dev}" drop',
            f'add chain inet {table} host {{ type filter hook input priority -10; policy accept; }}',
            f'add chain inet {table} peer',f'add rule inet {table} host iifname "{dev}" jump peer'])
        add=f'add rule inet {table} peer '
        rules.append(add+'icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert } accept')
        local,peer=(a,b) if rec['side']=='iran' or rec['carrier'] in PRIVATE_KINDS else (b,a)
        rules.extend([add+f'{ip} saddr != {peer} drop',add+f'{ip} daddr != {local} drop',
                      add+'ct state established,related accept',add+('icmpv6' if ip=='ip6' else 'icmp')+' type echo-request accept'])
        for t in all_tunnels():
            if {t.get('iran_ip'),t.get('abroad_ip')}=={a,b} and t.get('role')=='server':
                for proto in ('tcp','udp'):
                    rules.append(add+f"{ip} saddr {peer} {ip} daddr {local} {proto} dport {port(t['port'])} accept")
        rules.append(add+'drop')
    if rules:subprocess.run(['nft','-f','-'],input='\n'.join(rules)+'\n',text=True,check=True,timeout=10)


def net_link(name, up):
    rec = next((r for r in saved_networks() if r['name'] == name), None)
    if not rec or rec.get('side') not in ('iran', 'abroad'):
        raise ValueError('Network not found (or created by an older version without boot persistence).')
    managed=SELF==Path('/etc/tuntunnel-node/manager')
    if managed and up:mesh_guard(rec,True)
    if rec['carrier'] in PRIVATE_KINDS:
        private_link(rec,up)
    else:
        data = network_data(rec)
        link_action(data, 'server' if side_for(data, 'server') == rec['side'] else 'client', up=up)
    if managed and not up:mesh_guard(rec,False)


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
        if hasattr(args, 'cdn'):
            if args.cdn:
                d['cdn'] = cdn_url(args.cdn).geturl()
            else:
                d.pop('cdn', None)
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
        if needs_framing(d):
            d['framed_udp'] = True
    if not bbr_eligible(d):
        d.pop('local_bbr3', None)
    validate(d)
    if args is not None and getattr(args, 'dry_run', False):
        print(setup_link(d))
        return
    d['name'] = name_ok(getattr(args, 'new_name', name))
    print(f"Applying {d['profile']} to {name}; waiting for service restart...", flush=True)
    with tempfile.TemporaryDirectory(prefix='te-edit-') as tmp:
        staged = Path(tmp) / 'staged'
        staged.mkdir(mode=0o700)
        naive_change = d['profile'] != previous_profile and d['profile'].startswith('naive-')
        if not naive_change and (folder / 'cert.pem').exists() and (folder / 'key.pem').exists():
            shutil.copy2(folder / 'cert.pem', staged / 'cert.pem')
            shutil.copy2(folder / 'key.pem', staged / 'key.pem')
        else:
            if d['profile'].startswith('naive-'):
                make_certificate(staged,d)
            else:
                make_certificate(staged)
            d['certificate'] = (staged / 'cert.pem').read_text()
        if (staged / 'key.pem').exists():
            d['key'] = (staged / 'key.pem').read_text()
        write(staged / 'pair.json', json.dumps(dict(d, role=role), indent=2))
        binary = stage_bundle(d, role, staged)
        tune_host = getattr(args, 'tune_host', False)
        with network_update(d['tune']) if tune_host else contextlib.nullcontext():
            with getattr(args, 'rename_guard', contextlib.nullcontext)():
                install(d, role, staged, binary)
        name = d['name']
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


def web_panel_menu():
    pm = load_panel()['panel_main']
    while True:
        configured = (ROOT / 'panel' / 'auth.json').is_file()
        opts = (
            [('status', 'Panel Status & URL'), ('password', 'Change Password'), ('remove', 'Remove Panel')]
            if configured else
            [('setup', 'Setup Web Panel')]
        )
        try:
            act = choose('Web Panel', opts)
        except Back:
            return
        try:
            pm(act)
        except (RuntimeError, ValueError, OSError, subprocess.TimeoutExpired) as exc:
            print(f'  {C_RED}Error: {exc}{C_RST}')


def manage_tunnels_wizard():
    while True:
        try:
            act = choose('Manage Tunnels', [
                ('tunnels', 'Manage Tunnels (Info, Edit, Optimize, Service)'),
                ('optimize', 'Optimize Tunnel (Apply best parameters)'),
                ('metrics', 'Tunnel Metrics & Traffic Analysis (RX/TX, health, recovery)'),
                ('restart_all', 'Restart All (Every tunnel at once)'),
                ('health', 'Health Check (All Tunnels)'),
                ('spoof_test', f'Spoof Tunnel Test  {B_SOFT}(Route & IP){C_RST}'),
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
            elif act == 'spoof_test':
                spoof_test_wizard()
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
                ('bench', 'Find Best Tunnel Method'),
                ('config', 'Install / Configure Tunnel'),
                ('panel', 'Web Panel'),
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
            elif choice == 'panel':
                web_panel_menu()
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


def remove_tunnel(name):
    root_required()
    folder = ROOT / 'tunnels' / name
    if folder.is_symlink():
        raise ValueError('Invalid tunnel directory.')
    d = load(name) if (folder / 'pair.json').exists() else None
    if d is not None and d.get('name') != name:
        raise ValueError('Tunnel name mismatch.')
    units = [watch_unit(name), unit_name(name,adapter=True), unit_name(name), unit_name(name,link=True)]
    # Legacy link/adapter names can also be independent tunnel names.
    for prefix in ('adapter-', 'link-'):
        if (ROOT / 'tunnels' / (prefix+name)).exists():
            units.remove(unit_name(prefix+name))
        if name.startswith(prefix) and (ROOT / 'tunnels' / name[len(prefix):]).exists():
            raise ValueError('Ambiguous tunnel unit name.')
    if name=='refresh' or (name.startswith('net-') and (ROOT/'networks'/(name[4:]+'.json')).exists()):
        raise ValueError('Reserved systemd unit name.')
    def loaded():
        rows = run(['systemctl','list-units','--all','--plain','--no-legend','--no-pager',*units]).stdout
        return {row[0]:row[2] for line in rows.splitlines() if len(row:=line.split())>=3 and row[0] in units}
    states = loaded()
    for u in units:
        path = UNITS / u
        if path.is_file() or states.get(u) not in (None,'inactive','failed'):
            run(['systemctl','stop',u])
        if path.is_file() and u != watch_unit(name):
            run(['systemctl','disable',u])
        if states.get(u)=='failed':
            run(['systemctl','reset-failed',u],check=False)
    if d and d['carrier'] != 'none':
        link_action(d, d.get('role','server'), up=False)
    for u in units:
        for suffix in ('wants','requires','upholds'):
            for link in UNITS.glob(f'*.{suffix}/{u}'):
                if link.is_symlink():
                    link.unlink()
        drop = UNITS / (u + '.d')
        if drop.is_symlink():
            drop.unlink()
        elif drop.is_dir():
            shutil.rmtree(drop)
        (UNITS / u).unlink(missing_ok=True)
    run(['systemctl','daemon-reload'])
    remaining = [u for u,state in loaded().items() if state!='inactive']
    if remaining:
        raise RuntimeError('Tunnel units still present: '+', '.join(remaining))
    if folder.exists():
        shutil.rmtree(folder)
    (ROOT/'backups'/'pre-monitor'/unit_name(name)).unlink(missing_ok=True)
    print(f'Tunnel {name} removed.')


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
    if action == 'remove':
        return remove_tunnel(name_ok(name))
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


PANEL_B64 = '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'


def load_panel():
    files = (json.loads(zlib.decompress(base64.b64decode(PANEL_B64))) if PANEL_B64 else
             {n: (Path(__file__).parent / n).read_text() for n in ('panel_server.py', 'panel_ops.py', 'panel.html')})
    ns = dict(globals(), PANEL_HTML=files['panel.html'])
    for name in ('panel_server.py', 'panel_ops.py'):
        exec(compile(files[name], name, 'exec'), ns)
    return ns


def parser():
    ap = argparse.ArgumentParser(prog='tuntunnel', description='Unified Multi-Engine Tunnel & Overlay Network Manager')
    ap.add_argument('--version', action='version', version=f'TunTunnel {VERSION}')
    sub = ap.add_subparsers(dest='command')
    sub.add_parser('panel', help='HTTPS admin panel').add_argument('operation', choices=('setup','status','password','serve','remove'), nargs='?', default='status')
    sub.add_parser('uninstall', help='Back up and uninstall TunTunnel on this host')
    c = sub.add_parser('create', help='Create tunnel pair and connection code')
    c.add_argument('--name', default='main')
    c.add_argument('--profile', choices=list(PROFILES))
    c.add_argument('--mode', choices=list(PROFILES), help='Alias for --profile (e.g. --mode split-xhttp)')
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
    global SELF
    if _self_path() == Path('/etc/tuntunnel-node/manager'):
        SELF = _self_path()
        if sys.argv[1:] == ['_mesh_worker']:
            root_required()
            return load_panel()['_mesh_worker']()
    if sys.argv[1:] == ['_panel_worker']:
        root_required()
        return load_panel()['panel_worker']()
    args = parser().parse_args()
    if args.command == 'panel':
        load_panel()['panel_main'](args.operation)
    elif args.command == 'create':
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
        load_panel()['panel_startup']()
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
