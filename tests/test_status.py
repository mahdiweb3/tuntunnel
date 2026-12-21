import socket, threading, io, sys
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'src'))
import cli

with socket.socket() as listener:
    listener.bind(('127.0.0.1', 0))
    listener.listen()
    port = listener.getsockname()[1]
    d = dict(entry_bind='0.0.0.0', target='127.0.0.1', profile='tt-tcp',
             maps=[dict(entry=port, target=port, network='tcp')])
    def serve():
        for reply in (b'SSH-2.0-test', b''):
            with listener.accept()[0] as c:
                c.sendall(reply)
    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    assert cli.forward_checks(d, 'iran')[0][0] == 'RESPONSE'
    assert cli.forward_checks(d, 'iran')[0][0] == 'UNVERIFIED'
    thread.join(2)
assert cli.forward_checks(d, 'abroad')[0][0] == 'FAILED'
d['maps'][0]['network'] = 'udp'
assert cli.forward_checks(d, 'iran')[0][0] == 'UNVERIFIED'
d.update(port=34567, iran_ip='127.0.0.1', abroad_ip='127.0.0.2')
with patch.object(cli, 'load', return_value=d), patch.object(cli, 'matching_benchmark_for_tunnel', return_value=None), patch.object(cli.subprocess, 'run'), patch.object(cli, 'health_check') as health, patch.object(cli, 'status_table') as status, patch('builtins.input', side_effect=['health', 'status', '0']), redirect_stdout(io.StringIO()):
    cli.single_tunnel_menu('example')
    health.assert_called_once_with('example')
    status.assert_called_once_with('example')
print('PASS: response, EOF, refusal, UDP, menu dispatch')

from types import SimpleNamespace

d.update(name='example', role='server', carrier='none', port=34567, iran_ip='127.0.0.1',
         abroad_ip='127.0.0.2', direction='direct', secret='never-print-this')
def inspect_command(args, **kw):
    assert 'restart' not in args
    out = {'is-active': 'failed', 'show': 'MainPID=0\nNRestarts=3', '-u': 'authentication failed never-print-this'}
    return SimpleNamespace(stdout=out.get(args[1], ''), stderr='', returncode=0)
with patch.object(cli, 'load', return_value=d), patch.object(cli.subprocess, 'run', side_effect=inspect_command), redirect_stdout(io.StringIO()) as buf:
    assert not cli.health_check('example')
report = buf.getvalue()
assert 'never-print-this' not in report
for label in ('Congestion control', 'Socket buffers', 'Ephemeral ports', 'Open file limit', 'Service', 'Restarts', 'Forward', 'Summary', 'not listening', 'authentication failed'):
    assert label in report, label
print('PASS: detailed report, failure hints, no restart or secret disclosure')
