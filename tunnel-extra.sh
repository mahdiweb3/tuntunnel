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

VERSION = '3.6.0.0'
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
        if needs_framing(d):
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


def parser():
    ap = argparse.ArgumentParser(prog='tuntunnel', description='Unified Multi-Engine Tunnel & Overlay Network Manager')
    ap.add_argument('--version', action='version', version=f'TunTunnel {VERSION}')
    sub = ap.add_subparsers(dest='command')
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
