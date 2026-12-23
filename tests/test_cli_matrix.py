#!/usr/bin/env python3
"""Real loopback byte-transfer for every cli.py profile x direction.
Run isolated: unshare -n bash -c 'ip link set lo up; python3 test_cli_matrix.py [profile ...]'
Exit 1 if any profile that cli accepts fails to carry bytes. Refused combos are listed, not hidden."""
import json, shutil, socket, subprocess, sys, tempfile, threading, time
from pathlib import Path
import os
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / 'src'))
import cli

TOOLS = {'backpack': Path('/opt/tunnel-extra/bin/backpack-v1.8.5'),
         'tuntunnel-core': Path(__file__).resolve().parent.parent / '.tools' / 'tuntunnel-core'}
used = set()


def port():
    import random
    ephemeral_start = int(Path('/proc/sys/net/ipv4/ip_local_port_range').read_text().split()[0])
    upper = min(32000, ephemeral_start - 1) if ephemeral_start > 2048 else 32000
    lower = min(20000, upper - 1000)
    for _ in range(1000):
        p = random.randint(max(1024, lower), upper)
        if p in used:
            continue
        try:
            with socket.socket() as s:
                s.bind(('0.0.0.0', p))
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.bind(('0.0.0.0', p))
        except OSError:
            continue
        used.add(p)
        return p
    raise RuntimeError('No free test port below the ephemeral range')


def binary(engine, pin=None):
    if pin:  # pinned release, same code path as production install
        return str(cli.download_engine(engine, pin))
    local = Path(__file__).resolve().parent.parent / '.tools' / engine
    for cand in (TOOLS.get(engine), local):
        if cand and cand.exists():
            return str(cand)
    return shutil.which(engine)


def camouflage_server(tmp):
    # local TLS1.3 site standing in for the real camouflage host (no internet in the matrix)
    cp = port()
    subprocess.run(['openssl', 'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes', '-days', '1',
                    '-subj', '/CN=cover.test', '-addext', 'subjectAltName=DNS:cover.test', '-keyout', str(tmp / 'ck.pem'),
                    '-out', str(tmp / 'cc.pem')], capture_output=True, check=True)
    # caddy, not s_server: REALITY gRPC/XHTTP need a camouflage site that negotiates h2
    (tmp / 'Caddyfile').write_text('{\n admin off\n auto_https off\n}\nhttps://localhost:%d {\n tls %s %s\n respond "ok"\n}\n' % (cp, tmp / 'cc.pem', tmp / 'ck.pem'))
    pr = subprocess.Popen(['caddy', 'run', '--config', str(tmp / 'Caddyfile'), '--adapter', 'caddyfile'],
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(1.5)
    return cp, pr


def run_case(profile, direction, cdn=False):
    p = cli.PROFILES[profile]
    if p['engine'] == 'split-xhttp':
        # entry speaks TLS+XHTTP, not raw TCP; covered by test_split_xhttp.py + live two-host zero-DL check
        return 'refused', 'needs a VLESS+XHTTP client, not a raw TCP probe'
    network = os.environ.get('TT_TEST_NETWORK', 'tcp')
    ports = [port() for _ in range(3)]
    try:
        d = cli.new_pair('t', profile, '127.0.0.1', '127.0.0.1', ports[0],
                         [dict(entry=ports[1], target=ports[2], network=network)], direction=direction)
    except ValueError as exc:
        return 'refused', str(exc)[:90]
    d['entry_bind'] = '127.0.0.1'
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        cam = None
        if p.get('transport') in ('shadowtls', 'reality', 'reality-grpc', 'reality-xhttp'):
            cp, cam = camouflage_server(tmp)
            d['camouflage'] = f'localhost:{cp}'  # /etc/hosts, no DNS in netns
            time.sleep(.5)
        cli.make_certificate(tmp,d)
        d['certificate'], d['key'] = (tmp / 'cert.pem').read_text(), (tmp / 'key.pem').read_text()  # same as real create()
        env = None
        if cdn:
            edge = port()
            d['cdn'] = f'wss://localhost:{edge}/tuntunnel/test~edge'
            subprocess.run(['openssl', 'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256',
                            '-nodes', '-days', '1', '-subj', '/CN=localhost', '-addext', 'subjectAltName=DNS:localhost',
                            '-keyout', str(tmp / 'edge.key'), '-out', str(tmp / 'edge.pem')],
                           check=True, capture_output=True)
            (tmp / 'Caddyfile').write_text(
                '{\n admin off\n auto_https off\n}\n'
                f'https://localhost:{edge} {{\n tls {tmp}/edge.pem {tmp}/edge.key\n'
                f' reverse_proxy /tuntunnel/test~edge 127.0.0.1:{ports[0]}\n}}\n')
            env = dict(os.environ, SSL_CERT_FILE=str(tmp / 'edge.pem'), XDG_CONFIG_HOME=str(tmp), XDG_DATA_HOME=str(tmp))
        try:
            bundles = {r: cli.config_bundle(d, r, tmp) for r in ('server', 'client')}
        except ValueError as exc:
            return 'refused', str(exc)[:90]
        bins = {(i['engine'], i.get('pin')): binary(i['engine'], i.get('pin')) for b in bundles.values() for i in b}
        if not all(bins.values()):
            return 'no-binary', ','.join(e for (e, _), b in bins.items() if not b)
        stop, procs = threading.Event(), []

        def echo(proto):
            with socket.socket(type=socket.SOCK_DGRAM if proto == 'udp' else socket.SOCK_STREAM) as srv:
                srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                srv.bind(('127.0.0.1', ports[2])); srv.settimeout(.2)
                if proto == 'udp':
                    while not stop.is_set():
                        try:
                            data, peer = srv.recvfrom(65535)
                            srv.sendto(data, peer)
                        except socket.timeout:
                            continue
                    return
                srv.listen()
                while not stop.is_set():
                    try:
                        c, _ = srv.accept()
                    except OSError:
                        continue
                    with c:
                        c.settimeout(2)
                        try:
                            while (b := c.recv(65536)):
                                c.sendall(b)
                        except OSError:
                            pass
        for proto in ('tcp', 'udp') if network == 'both' else (network,):
            threading.Thread(target=echo, args=(proto,), daemon=True).start()
        try:
            if cdn:
                procs.append(subprocess.Popen(['caddy', 'run', '--config', str(tmp / 'Caddyfile'), '--adapter', 'caddyfile'],
                                              stdout=subprocess.DEVNULL, stderr=open(tmp / 'cdn.err', 'wb'), env=env))
            for role in ('server', 'client'):
                for i, item in enumerate(bundles[role]):
                    cfg = tmp / f'{role}{i}-{item["name"]}'
                    cfg.write_text(json.dumps(item['config']))
                    procs.append(subprocess.Popen(cli.engine_argv(item['engine'], bins[(item['engine'], item.get('pin'))], cfg),
                                                  stdout=subprocess.DEVNULL, stderr=open(cfg.with_suffix('.err'), 'wb'), cwd=tmp, env=env))
                time.sleep(.6)
            deadline, blob = time.monotonic() + 25, b'x' * 262144
            while True:
                try:
                    if network in ('udp', 'both'):
                        with socket.socket(type=socket.SOCK_DGRAM) as c:
                            c.settimeout(2)
                            for size in (1, 1200, 4096, 8192, 16384, 0) if network == 'both' else (1200,) * 8:
                                probe = os.urandom(size)
                                c.sendto(probe, ('127.0.0.1', ports[1]))
                                if c.recvfrom(65535)[0] != probe:
                                    raise OSError('UDP payload mismatch')
                        if network == 'udp':
                            return 'ok', '8 x 1200 UDP bytes matched'
                    with socket.create_connection(('127.0.0.1', ports[1]), timeout=1) as c:
                        def _send(sock=c):
                            try: sock.sendall(blob)
                            except OSError: pass
                        c.settimeout(4); threading.Thread(target=_send, daemon=True).start(); got = b''
                        while len(got) < len(blob):
                            chunk = c.recv(65536)
                            if not chunk:
                                break
                            got += chunk
                        if got == blob:
                            return 'ok', f'{len(blob)} TCP bytes matched' + ('; UDP datagrams matched' if network == 'both' else '')
                except OSError:
                    pass
                if time.monotonic() > deadline:
                    err = []
                    for e in sorted(tmp.glob('*.err')):
                        tail = e.read_text(errors='replace').strip().splitlines()[-2:]
                        if tail:
                            err.append(e.stem[:14] + ': ' + ' | '.join(tail))
                    return 'FAIL', ' // '.join(err)[:260] or 'procs silent (alive=%s)' % [pr.poll() is None for pr in procs]
                time.sleep(.3)
        finally:
            if cam:
                cam.terminate()
                cam.wait()
            stop.set()
            for pr in procs:
                pr.kill()
            for pr in procs:
                pr.wait()


def main():
    cdn = '--cdn' in sys.argv
    if sys.argv[1:]==['--extended']:
        names = [k for k,p in cli.PROFILES.items() if p.get('extended')]
    else:
        names = [x for x in sys.argv[1:] if x != '--cdn'] or [
        name for name, p in cli.CREATE_PROFILES.items()
        if not cdn or (p['engine'] == 'tuntunnel-core' and p['transport'] in cli.CORE_WS)
    ]
    bad = 0
    for name in names:
        p = cli.PROFILES[name]
        for direction in ([p['direction']] if sys.argv[1:]==['--extended'] else ('direct','reverse')):
            if p.get('transport') in ('paqet', 'pck', 'tun'):
                status, why = run_raw_case(name, direction)
            else:
                status, why = run_case(name, direction, cdn=cdn)
            bad += status not in ('ok', 'refused')
            print(f'{name:22} {direction:8} {status:10} {why}', flush=True)
    sys.exit(1 if bad else 0)


def run_raw_case(profile, direction):
    """Raw TCP needs two network stacks, not loopback."""
    names = [f'tt-test-{os.getpid()}-{i}' for i in range(2)]
    processes = []
    def cmd(*args):
        return subprocess.run(args, check=True, capture_output=True, text=True)
    with tempfile.TemporaryDirectory(prefix='tt-raw-') as folder:
        tmp = Path(folder)
        try:
            for name in names:
                cmd('ip', 'netns', 'add', name)
            cmd('ip', 'link', 'add', 'tta', 'type', 'veth', 'peer', 'name', 'ttb')
            for i, iface in enumerate(('tta', 'ttb')):
                cmd('ip', 'link', 'set', iface, 'netns', names[i])
                cmd('ip', '-n', names[i], 'addr', 'add', f'10.200.0.{i+1}/24', 'dev', iface)
                cmd('ip', '-n', names[i], 'link', 'set', iface, 'up')
                cmd('ip', '-n', names[i], 'link', 'set', 'lo', 'up')
            d = cli.new_pair('t', profile, '10.200.0.1', '10.200.0.2', 41800,
                             [dict(entry=41801, target=41802, network='tcp')], direction=direction)
            d['entry_bind'] = d['target'] = '127.0.0.1'
            cli.make_certificate(tmp)
            d['certificate'] = (tmp / 'cert.pem').read_text()
            d['key'] = (tmp / 'key.pem').read_text()
            echo = tmp / 'echo.py'
            echo.write_text('import socket\ns=socket.socket();s.bind(("0.0.0.0",41802));s.listen()\n'
                            'while True:\n c,_=s.accept()\n with c:\n  while b:=c.recv(65536):c.sendall(b)\n')
            processes.append(subprocess.Popen(['ip', 'netns', 'exec', names[1], sys.executable, str(echo)]))
            # ns0 = Iran (entry side), ns1 = abroad (target side); server side follows direction
            order = names if direction == 'reverse' else names[::-1]
            for role, ns in zip(('server', 'client'), order):
                for i, item in enumerate(cli.config_bundle(d, role, tmp)):
                    exe = binary(item['engine'], item.get('pin'))
                    if not exe:
                        return 'no-binary', item['engine']
                    cfg = tmp / f'{role}-{i}.json'
                    cfg.write_text(json.dumps(item['config']))
                    with open(tmp / f'{role}-{i}.log', 'wb') as log:
                        processes.append(subprocess.Popen(['ip', 'netns', 'exec', ns] +
                            cli.engine_argv(item['engine'], exe, cfg),
                            stdout=log, stderr=log, cwd=tmp))
            peer = ('10.203.88.2', 41802) if cli.PROFILES[profile]['transport'] == 'tun' else ('127.0.0.1', 41801)
            check = tmp / 'check.py'
            check.write_text('import socket,time,os\nend=time.monotonic()+30\nb=os.urandom(2097152)\n'
                f'while True:\n try:\n  with socket.create_connection({peer!r},1) as c:\n'
                '   c.settimeout(10);c.sendall(b);got=bytearray()\n'
                '   while len(got)<len(b):\n    x=c.recv(65536)\n    if not x:break\n    got.extend(x)\n'
                '   assert got==b\n   break\n except (OSError,AssertionError):\n'
                '  if time.monotonic()>end:raise\n  time.sleep(.3)\nprint("2097152 bytes matched")\n')
            result = subprocess.run(['ip', 'netns', 'exec', names[0], sys.executable, str(check)],
                                    capture_output=True, text=True, timeout=65)
            if result.returncode == 0:
                return 'ok', result.stdout.strip() + ' (veth)'
            logs = '\n'.join(p.read_text(errors='replace')[-600:] for p in tmp.glob('*.log'))
            return 'FAIL', (result.stderr + logs)[-800:]
        except (OSError, ValueError, subprocess.SubprocessError) as exc:
            return 'FAIL', str(exc)
        finally:
            for proc in processes:
                if proc.poll() is None:
                    proc.kill()
                proc.wait()
            for name in names:
                subprocess.run(['ip', 'netns', 'del', name], capture_output=True)


if __name__ == '__main__':
    main()
