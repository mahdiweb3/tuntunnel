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

VERSION = '3.6.1.1'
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
