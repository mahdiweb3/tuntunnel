"""Root on Linux: unshare -n -m --propagation private python3 test_gretap.py."""
from pathlib import Path
import socket
import subprocess
import sys
from pathlib import Path
import os
_SRC = str(Path(__file__).resolve().parent.parent / 'src')
sys.path.insert(0, _SRC)
os.environ['PYTHONPATH'] = _SRC + (':' + os.environ['PYTHONPATH'] if os.environ.get('PYTHONPATH') else '')

import cli


def run(*args):
    return subprocess.check_output(args, text=True).strip()


def main():
    run('mount', '-t', 'tmpfs', 'tmpfs', '/run/netns')
    sides = {'ir': ('client', '192.0.2.1'), 'ab': ('server', '192.0.2.2')}
    for ns in sides:
        run('ip', 'netns', 'add', ns)
    try:
        run('ip', 'link', 'add', 'wire', 'netns', 'ir', 'type', 'veth', 'peer', 'name', 'wire', 'netns', 'ab')
        data = cli.new_pair('gretaptest', 'tt-tcp', '192.0.2.1', '192.0.2.2', 30443,
                            cli.parse_maps('30444=30445'), carrier='gretap', subnet='10.91.85.0/30')
        dev = cli.device(data)
        for ns, (role, public) in sides.items():
            run('ip', '-n', ns, 'link', 'set', 'lo', 'up')
            run('ip', '-n', ns, 'addr', 'add', public + '/24', 'dev', 'wire')
            run('ip', '-n', ns, 'link', 'set', 'wire', 'up')
            # Match the GRE fixture: veth offloads distort same-kernel overlay traffic.
            run('ip', 'netns', 'exec', ns, 'ethtool', '-K', 'wire', 'tso', 'off', 'gso', 'off', 'gro', 'off')
            run('ip', 'netns', 'exec', ns, 'python3', '-c', f'import cli; cli.link_action({data!r}, {role!r})')
            assert 'mtu 1458' in run('ip', '-n', ns, 'link', 'show', 'dev', dev)
        for ns, peer in zip(sides, reversed(cli.addresses(data))):
            run('ip', 'netns', 'exec', ns, 'ping', '-c', '1', '-W', '2', peer)
            # ARP resolution proves Ethernet frames traverse the overlay.
            assert 'lladdr' in run('ip', '-n', ns, 'neigh', 'show', 'to', peer, 'dev', dev)
        payload = b'tuntunnel-gretap' * 16384
        for source, dest, peer in (('ir', 'ab', cli.addresses(data)[1]), ('ab', 'ir', cli.addresses(data)[0])):
            server = ('import socket,sys; s=socket.create_server((sys.argv[1], 0)); '
                      'print(s.getsockname()[1], flush=True); c,_=s.accept(); '
                      'sys.stdout.buffer.write(c.makefile("rb").read())')
            with subprocess.Popen(['ip', 'netns', 'exec', dest, 'python3', '-c', server, peer],
                                  stdout=subprocess.PIPE) as proc:
                port = int(proc.stdout.readline())
                sender = ('import socket,sys; s=socket.create_connection((sys.argv[1],int(sys.argv[2])), 3); '
                          's.sendall(sys.stdin.buffer.read()); s.close()')
                subprocess.run(['ip', 'netns', 'exec', source, 'python3', '-c', sender, peer, str(port)],
                               input=payload, timeout=8, check=True)
                assert proc.communicate(timeout=8)[0] == payload and proc.returncode == 0
                print(f'{source} to {dest}: {len(payload)} TCP bytes matched, ARP resolved')
        for ns, (role, _) in sides.items():
            run('ip', 'netns', 'exec', ns, 'python3', '-c', f'import cli; cli.link_action({data!r}, {role!r}, False)')
            assert dev not in run('ip', '-n', ns, '-o', 'link', 'show')
        print('GRETAP create, transfer and delete: PASS')
    finally:
        for ns in sides:
            run('ip', 'netns', 'del', ns)


if __name__ == '__main__':
    main()
