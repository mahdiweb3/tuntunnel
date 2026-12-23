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
    with patch.object(cli, 'menu_input', side_effect=AssertionError('unexpected prompt')):
        cli.configure_from_benchmark(cmd)
    join.assert_not_called()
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
ids = ['tt-tcp','tt-ws','tt-httpsmux','tt-tcpmux','tt-reverse-tcp','tt-reverse-ws']
rows = [dict(profile=p, status='partial' if i == 5 else 'ok', speed_orientation='reverse' if i >= 4 else 'direct',
             summary=dict(down_mbps=900 if i==5 else 50-i, up_mbps=100+i, rtt_p95_ms=10)) for i,p in enumerate(ids)]
body = bench.format_saved_table(dict(report, results=rows[::-1], ranking=ids[::-1], objective='balance-speed'))
assert [pid for pid, _, _ in cli.parse_saved_setups(body)] == ids
assert body.index('tt-reverse-tcp') < body.index('tt-reverse-ws')
with patch.object(cli, 'local_ips', return_value={'192.0.2.1'}), patch.object(cli,'create') as create:
    for number in (5,6):
        with patch.object(cli,'menu_input',side_effect=['7',str(number),'qa','30443','443=443','0']):
            cli.configure_from_benchmark(body)
        selected=create.call_args.args[0]
        assert (selected.profile,selected.direction,selected.side)==(ids[number-1],'reverse','iran')
with patch.object(cli, 'local_ips', return_value={'192.0.2.1'}), patch.object(cli,'create',return_value='selected') as create, patch.object(cli,'menu_input',side_effect=['5']):
    assert cli.configure_from_benchmark(body,paired=True)=='selected'
    ns=create.call_args.args[0]
    assert ns.yes and ns.paired and ns.profile==ids[4] and ns.carrier=='none'
print('PASS: benchmark roles, one-input paired selection and saved rows')
