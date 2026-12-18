from pathlib import Path
import sys, socket
from unittest.mock import patch
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'src'))
import cli, bench

report = dict(a={'chosen': {'ip':'192.0.2.1'}}, b={'chosen': {'ip':'192.0.2.2'}}, ranking=['tt-httpsmux'])
cmd = bench.setup_commands(report)[0][1]
with patch.object(cli, 'local_ips', return_value={'192.0.2.2'}), patch.object(cli, 'menu_input', return_value='0'), \
     patch.object(cli, 'create') as create, patch.object(cli, 'join') as join:
    cli.configure_from_benchmark(cmd)
    create.assert_not_called()
    join.assert_not_called()
    pair = cli.new_pair('qa','tt-httpsmux','192.0.2.1','192.0.2.2',30443,cli.parse_maps('29766=29766'))
    with patch.object(cli, 'menu_input', return_value=cli.setup_link(pair)):
        cli.configure_from_benchmark(cmd)
    assert join.call_args.args[0].side == 'abroad'
    create.assert_not_called()
assert '--side iran' in cmd
ns = cli.parse_saved_setups(cmd)[0][1]
with patch.object(cli,'local_ips',return_value={'192.0.2.2'}), patch.object(cli,'install') as install:
    try: cli.create(ns)
    except ValueError as e: assert 'Iran' in str(e)
    else: raise AssertionError('Foreign server accepted create')
    install.assert_not_called()
for direction, iran in [('direct','client'), ('reverse','server')]:
    d = cli.new_pair('qa','tt-httpsmux',ns.iran_ip,ns.abroad_ip,30443,cli.parse_maps('29766=29766'),direction=direction)
    with patch.object(cli,'local_ips',return_value={ns.iran_ip}):
        assert cli.install_role(d,'iran','auto') == iran
    with patch.object(cli,'local_ips',return_value={ns.abroad_ip}):
        assert cli.install_role(d,'abroad','auto') != iran
with socket.socket() as busy:
    busy.bind(('127.0.0.1',0));busy.listen()
    d['maps'][0]['entry']=busy.getsockname()[1]
    with patch.object(cli,'all_tunnels',return_value=[dict(d,name='shomal-rgrpc',role='server')]):
        try: cli.check_entry_ports(d,'server')
        except RuntimeError as exc: assert 'shomal-rgrpc' in str(exc)
        else: raise AssertionError('busy port accepted')
print('PASS: benchmark roles, foreign create refused, port owner identified')
