import socket
import subprocess
import sys
import threading
from pathlib import Path

src = Path(__file__).resolve().parents[1] / 'src'
sys.path.insert(0, str(src))
import bench


def check_error(port, stage):
    p = subprocess.run([sys.executable, str(src / 'bench.py'), '--role', 'abroad',
                        '--iran-host', '127.0.0.1', '--pair-port', str(port),
                        '--inventory'], input='A' * 86 + '\n', capture_output=True, text=True, timeout=20)
    assert p.returncode == 1 and stage in p.stderr, (p.returncode, p.stderr)
    assert 'A' * 86 not in p.stderr


with socket.socket() as listener:
    listener.bind(('127.0.0.1', 0))
    port = listener.getsockname()[1]
    check_error(port, 'Pairing TCP connection failed')
    listener.listen()

    def reply():
        with listener.accept()[0] as conn:
            conn.recv(4096)
            conn.sendall(b'HTTP/1.1 400 Bad Request\r\n\r\n')

    worker = threading.Thread(target=reply, daemon=True)
    worker.start()
    check_error(port, 'Pairing TLS handshake failed')
    worker.join(2)

server = bench.PairServer('127.0.0.1', 0, timeout=3)
thread = threading.Thread(target=server.serve_forever, daemon=True)
thread.start()
try:
    try:
        bench.PairedNode('127.0.0.1', server.server_address[1], '!!!!' + server.code, timeout=3)
    except ValueError as exc:
        assert 'invalid pairing key format' in str(exc), exc
    else:
        raise AssertionError('malformed key encoding accepted')
    context = bench.ssl._create_unverified_context()  # Local fixture only.
    with context.wrap_socket(socket.create_connection(server.server_address), server_hostname='localhost') as conn:
        conn.settimeout(3)
        conn.sendall(b'[]\n')
        with conn.makefile('rb') as reply:
            assert reply.readline() == b'{"ok": false, "error": "invalid pairing key"}\n', 'malformed authentication did not receive a rejection'
    raw = bench.base64.urlsafe_b64decode(server.code + '==')
    wrong = bench.base64.urlsafe_b64encode(bytes(x ^ 255 for x in raw[:32]) + raw[32:]).decode().rstrip('=')
    try:
        bench.PairedNode('127.0.0.1', server.server_address[1], wrong, timeout=3)
    except RuntimeError as exc:
        assert 'Pairing authentication failed' in str(exc) and wrong not in str(exc)
    else:
        raise AssertionError('wrong token was accepted')
    with socket.socket() as unused:
        unused.bind(('127.0.0.1', 0))
        failed_port = unused.getsockname()[1]
        cmd = [sys.executable, str(src / 'bench.py'), '--role', 'abroad',
               '--iran-host', '127.0.0.1', '--pair-port', str(failed_port),
               '--pair-timeout', '3', '--pair-via', f'reality=127.0.0.1:{server.server_address[1]}', '--inventory']
        attempt = subprocess.run(cmd, input=wrong + '\n', capture_output=True, text=True, timeout=15)
        assert attempt.returncode == 1 and 'Pairing authentication failed' in attempt.stderr, attempt.stderr
        assert 'TCP/TLS' in attempt.stderr and 'reality' in attempt.stderr and wrong not in attempt.stderr
        # Real closed TCP endpoints exercise the configured attempt order;
        # the last endpoint is pinned TLS, not an engine provisioning test.
        last = cmd.index('--pair-via')
        cmd[last:] = ['--inventory', '--pair-via', f'paqet=127.0.0.1:{server.server_address[1]}']
        for kind in ('tcpraw', 'xhttp', 'ws', 'udp', 'stealth', 'http', 'reality', 'reality'):
            cmd += ['--pair-via', f'{kind}=127.0.0.1:{failed_port}']
        attempt = subprocess.run(cmd, input=server.code + '\n', capture_output=True, text=True, timeout=15)
        assert attempt.returncode == 0 and 'Pairing connected via paqet' in attempt.stdout, attempt.stderr
        order = [line.rsplit('trying ', 1)[-1] for line in attempt.stderr.splitlines() if '; trying ' in line]
        assert order == ['reality', 'reality', 'stealth', 'udp', 'xhttp', 'http', 'ws', 'tcpraw', 'paqet'], order
    assert server.consumed
finally:
    server.shutdown()
    thread.join(3)
    server.close()
print('PASS: pairing TCP/TLS diagnostics, rejected auth, valid pinned pairing')
