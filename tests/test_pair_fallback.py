import sys, threading, socket
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'src'))
import bench

attempts = []
def dial(host, port, *a, **kw):
    attempts.append(host)
    if host != '2001:db8::2':
        raise bench.PairTransportError('closed')
    return True

with patch.object(bench, 'PairedNode', side_effect=dial):
    assert bench.pair_connect('192.0.2.1', 80, 'key', {}, 1,
        [('ws','2001:db8::2',81), ('ws','192.0.2.2',81)], ipv6=['2001:db8::1'])
assert attempts == ['192.0.2.1','192.0.2.2','2001:db8::1','2001:db8::2'], attempts
with patch.object(bench, 'PairedNode', side_effect=RuntimeError('pin mismatch')) as connect:
    try: bench.pair_connect('192.0.2.1', 80, 'key', {}, 1, [], ipv6=['::1'])
    except RuntimeError as exc: assert str(exc) == 'pin mismatch'
    assert connect.call_count == 1
if socket.has_dualstack_ipv6():
    server = bench.PairServer('::1', 0, 3)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        node = bench.pair_connect('127.0.0.2', server.server_address[1], server.code, {}, 2, [], ipv6=['::1'])
        assert node.call('root') == node.root
        node.close()
    finally:
        server.shutdown(); thread.join(3); server.close()
print('PASS: family order, auth stop, paired agent')
