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

VERSION = '3.7.0.1'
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
                ('bench', 'Find Best Tunnel Method'),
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
