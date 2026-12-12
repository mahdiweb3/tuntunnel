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
    raw = bench.base64.urlsafe_b64decode(server.code + '==')
    wrong = bench.base64.urlsafe_b64encode(bytes(x ^ 255 for x in raw[:32]) + raw[32:]).decode().rstrip('=')
    try:
        bench.PairedNode('127.0.0.1', server.server_address[1], wrong, timeout=3)
    except RuntimeError as exc:
        assert 'Pairing authentication failed' in str(exc) and wrong not in str(exc)
    else:
        raise AssertionError('wrong token was accepted')
    node = bench.PairedNode('127.0.0.1', server.server_address[1], server.code, timeout=3)
    try:
        assert node.call('inventory')['tools']['ip']
    finally:
        node.close()
finally:
    server.shutdown()
    thread.join(3)
    server.close()
print('PASS: pairing TCP/TLS diagnostics, rejected auth, valid pinned pairing')
