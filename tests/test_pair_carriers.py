"""Integration: run inside unshare -n -m --propagation private (Linux root)."""
import json
import os
import re
import subprocess as sp
import sys
import tempfile
import time
from contextlib import ExitStack
from pathlib import Path

from test_cli_matrix import binary, cli

ROOT = Path(__file__).resolve().parents[1]

def stop(proc):
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except sp.TimeoutExpired:
            proc.kill()
            proc.wait()


def run():
    def ip(*args):
        sp.run(['ip', *args], check=True)

    def proc(ns, *args, **kw):
        return sp.Popen(['ip', 'netns', 'exec', ns, *args], **kw)

    sp.run(['mount', '-t', 'tmpfs', 'tmpfs', '/run/netns'], check=True)
    outer = {'foreign': '11.211.21.1', 'iran': '11.211.21.2'}
    with ExitStack() as stack:
        for ns in outer:
            ip('netns', 'add', ns)
            stack.callback(ip, 'netns', 'del', ns)
        ip('link', 'add', 'wf', 'netns', 'foreign', 'type', 'veth', 'peer', 'name', 'wi', 'netns', 'iran')
        for (ns, addr), dev in zip(outer.items(), ('wf', 'wi')):
            ip('-n', ns, 'addr', 'add', addr + '/24', 'dev', dev)
            for iface in ('lo', dev):
                ip('-n', ns, 'link', 'set', iface, 'up')
        for i, (kind, profile) in enumerate([('ws', 'tt-ws'), ('tcpraw', 'tt-tcpraw'), ('paqet', 'kariz-paqet')]):
            # Raw carrier reserves a TCP port; do not reuse ports in TCP TIME_WAIT.
            tunnel, entry, target = (41800 + 10*i + offset for offset in range(3))
            with tempfile.TemporaryDirectory() as tmp, ExitStack() as procs:
                tmp = Path(tmp)
                log = tmp / 'iran.log'
                iran = proc('iran', sys.executable, '-u', str(ROOT/'src/bench.py'), '--role', 'iran',
                            '--pair-bind', '127.0.0.1', '--pair-port', str(target), '--pair-timeout', '5',
                            stdout=procs.enter_context(log.open('wb')), stderr=sp.STDOUT)
                procs.callback(stop, iran)
                for _ in range(50):
                    match = re.search(r'One-Use Key\s*:\s*([A-Za-z0-9_-]{86})',
                                      re.sub(r'\x1b\[[0-9;]*m', '', log.read_text()))
                    if match:
                        break
                    time.sleep(.1)
                assert match, 'Iran pairing listener did not start'
                # Forward Foreign loopback to Iran loopback, independently of benchmark data direction.
                d = cli.new_pair('pair-test', profile, outer['foreign'], outer['iran'], tunnel,
                                 cli.parse_maps(f'{entry}={target}', 'tcp'), direction='direct')
                d['entry_bind'] = '127.0.0.1'
                for role, ns in [('server', 'iran'), ('client', 'foreign')]:
                    for i, item in enumerate(cli.config_bundle(d, role, tmp)):
                        exe = binary(item['engine'], item.get('pin'))
                        assert exe, item['engine']
                        config = tmp / f'{role}-{i}.json'
                        config.write_text(json.dumps(item['config']))
                        p = proc(ns, *cli.engine_argv(item['engine'], exe, config),
                                 stdout=procs.enter_context((tmp/f'{role}-{i}.log').open('wb')), stderr=sp.STDOUT)
                        procs.callback(stop, p)
                time.sleep(2)
                env = dict(os.environ, TE_SUBPROCESS='1')
                result = sp.run(['ip', 'netns', 'exec', 'foreign', sys.executable, str(ROOT/'src/bench.py'),
                                 '--role', 'abroad', '--iran-host', outer['iran'], '--pair-port', str(target),
                                 '--pair-timeout', '5', '--pair-via', f'{kind}=127.0.0.1:{entry}', '--inventory'],
                                input=match[1]+'\n', text=True, capture_output=True, timeout=20, env=env)
                assert result.returncode == 0 and f'Pairing connected via {kind} (pinned TLS)' in result.stdout, (kind, result.stderr, [(f.name, f.read_text()[-1400:]) for f in tmp.glob('*.log') if f != log])
                assert '11.211.21.2' in result.stdout, kind  # Iran inventory RPC crossed carrier.
                print(f'PASS {kind}: pinned TLS, one-use key and remote inventory over actual carrier', flush=True)


if __name__ == '__main__':
    run()
