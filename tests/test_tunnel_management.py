from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
from types import SimpleNamespace
import io
import json
from contextlib import redirect_stdout
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / 'src'))

import bench
import cli


def row(inside, local, remote):
    link = dict(ifname='gre0', linkinfo=dict(info_kind='gre', info_data=dict(local=local, remote=remote)),
                addr_info=[dict(family='inet', local=inside)])
    return bench.addresses([link])[0]


def test_missing_tunnel():
    with TemporaryDirectory() as tmp, patch.object(cli, 'ROOT', Path(tmp)):
        folder = Path(tmp) / 'tunnels' / 'old.bak'
        folder.mkdir(parents=True)
        (folder / 'pair.json').write_text(json.dumps({'name': 'old'}))
        with patch.object(cli, 'choose', side_effect=['tunnels', cli.Back()]) as menu, \
             patch.object(cli, 'select_tunnel_prompt', return_value='old'), \
             patch('builtins.print', side_effect=[None, AssertionError('error loop')]) as output:
            cli.manage_tunnels_wizard()
            assert output.call_count == 1 and 'Tunnel not found.' in output.call_args.args[0]
            assert menu.call_count == 2 and menu.call_args.args[0] == 'Manage Tunnels'
        assert cli.all_tunnels() == []
        assert (folder / 'pair.json').exists()


def test_exact_overlay():
    d = cli.new_pair('test', 'tt-tcp', '192.0.2.1', '192.0.2.2', 30443, cli.parse_maps('443=443', 'tcp'),
                     carrier='gre', subnet='10.1.0.0/30')
    a = row('10.1.0.1', '192.0.2.1', '192.0.2.2')
    b = row('10.1.0.2', '192.0.2.2', '192.0.2.1')
    report = dict(a=dict(chosen=a), b=dict(chosen=b), ranking=['tt-ws', 'tt-tcp'],
                  settings=dict(pool=48), objective='gaming')
    with TemporaryDirectory() as tmp:
        f = Path(tmp) / 'benchmark-test.txt'
        f.write_text(bench.format_saved_table(report).replace('192.0.2.1', '192.0.2.3'))
        assert cli.matching_benchmark_for_tunnel(d, tmp) is None, 'same /30 is not same servers'
        f.write_text(bench.format_saved_table(report))
        result = cli.matching_benchmark_for_tunnel(d, tmp)
        assert result and result[1][0][0] == 'tt-ws'
        assert bench.server_pair(a, dict(b, outer_remote='192.0.2.3')) is None
        assert cli.matching_benchmark_for_tunnel(d, tmp, purpose='switch')[1][0][0] == 'tt-ws'
        existing = dict(d, carrier='none', iran_ip='10.1.0.1', abroad_ip='10.1.0.2', role='client')
        links = [dict(linkinfo=dict(info_kind='gre', info_data=dict(local='192.0.2.1', remote='192.0.2.2')),
                      addr_info=[dict(local='10.1.0.1')])]
        with patch.object(cli, 'run', side_effect=lambda argv: SimpleNamespace(stdout=json.dumps(links if 'link' in argv else [{'dev': 'gre0'}]))):
            assert cli.matching_benchmark_for_tunnel(existing, tmp, purpose='switch')
            links[0]['linkinfo']['info_data']['remote'] = '192.0.2.3'
            assert not cli.matching_benchmark_for_tunnel(existing, tmp, purpose='switch')
        report['ranking'] = ['tt-ws', 'tt-wss', 'tt-tcpmux', 'tt-httpsmux', 'tt-tcp']
        f.write_text(bench.format_saved_table(report))
        assert cli.matching_benchmark_for_tunnel(d, tmp, purpose='optimize')[1][0][0] == 'tt-tcp'
        with patch.object(cli, 'load', return_value=dict(d, role='client')), \
             patch.object(cli, 'matching_benchmark_for_tunnel', return_value=result), \
             patch.object(cli.subprocess, 'run', return_value=SimpleNamespace(stdout='active')), \
             patch.object(cli, 'choose', side_effect=cli.Back) as menu:
            cli.single_tunnel_menu('test')
            assert {'optimize', 'switch_best'} <= dict(menu.call_args.args[1]).keys()
        with patch.object(cli, 'load', return_value=dict(d, role='client')), \
             patch.object(cli, 'choose', return_value='gaming'), patch.object(cli, 'prompt', return_value='y'), \
             patch.object(cli, 'edit_tunnel') as edit:
            with redirect_stdout(io.StringIO()) as out:
                cli.optimize_tunnel_wizard('test', result)
            assert 'Benchmark-tested' in out.getvalue()
            assert (edit.call_args.args[1].tune, edit.call_args.args[1].pool) == ('gaming', 48)
            with patch.object(cli, 'choose', return_value='1'):
                cli.switch_best_transport_wizard('test', result)
            assert edit.call_args.args[1].profile == 'tt-ws'


def test_create_summary():
    args = cli.parser().parse_args(['create', '--profile', 'tt-tcp', '--carrier', 'gre',
                                    '--iran-ip', '192.0.2.1', '--abroad-ip', '192.0.2.2',
                                    '--subnet', '10.1.0.0/30', '--maps', '443=443'])
    with patch.object(cli, 'confirm_install', side_effect=cli.Back), redirect_stdout(io.StringIO()) as out:
        try:
            cli.create(args)
        except cli.Back:
            pass
        else:
            raise AssertionError('confirmation was bypassed')
    assert 'Network: gre | Servers: Iran 192.0.2.1 <-> Abroad 192.0.2.2' in out.getvalue()
    assert 'Private endpoints: 10.1.0.1 <-> 10.1.0.2' in out.getvalue()


def test_beta():
    data = [dict(tag_name=t, prerelease=b, draft=d) for t,b,d in
            [('v4.0', False, False), ('v3.0.9', True, True), ('v3.0.2', True, False),
             ('v3.0.10', True, False), ('v99-rc', True, False)]]
    with patch.object(cli.urllib.request, 'urlopen', side_effect=lambda *a, **k: io.StringIO(json.dumps(data))):
        assert cli.latest_beta_version(1) == 'v3.0.10'
    with patch.object(cli, 'root_required'), patch.object(cli, 'latest_beta_version', return_value='v2.8.3'):
        assert cli.update(beta=True) is False


def test_ipv6_pair_listener():
    server = bench.PairServer('::1', 0)
    try:
        assert server.server_address[0] == '::1'
    finally:
        server.close()


def test_choose_numeric_key_collision():
    with TemporaryDirectory() as tmp:
        f1 = Path(tmp) / 'benchmark-20261208-000002-balance.txt'
        f2 = Path(tmp) / 'benchmark-20261208-000001-balance.txt'
        f1.write_text('FIRST_SAVED\n')
        f2.write_text('SECOND_SAVED\n')
        saved = [(f1, 'newest'), (f2, 'older')]
        with patch.object(cli, 'saved_benchmarks', return_value=saved), \
             patch.object(cli, '_run_benchmark_engine') as run_bench, \
             patch.object(cli, 'configure_from_benchmark') as cfg, \
             patch('builtins.input', side_effect=['1', '2', '0']), \
             redirect_stdout(io.StringIO()) as out:
            cli.find_best_tunnel_wizard()
        run_bench.assert_called_once()
        cfg.assert_called_once_with('FIRST_SAVED\n')
        assert 'FIRST_SAVED' in out.getvalue() and 'SECOND_SAVED' not in out.getvalue()


def test_all_interactive_menus():
    def run_inputs(fn, inputs, *args, **kwargs):
        buf = io.StringIO()
        with patch('builtins.input', side_effect=list(inputs)), redirect_stdout(buf):
            return fn(*args, **kwargs), buf.getvalue()

    # 1. Main menu 1..7 + tuntunnel:// link + 0
    calls = []
    with patch.object(cli, 'latest_release_version', side_effect=OSError), \
         patch.object(cli, 'show_system_header'), \
         patch.object(cli, 'all_tunnels', return_value=[]), \
         patch.object(cli, 'find_best_tunnel_wizard', side_effect=lambda: calls.append('bench')), \
         patch.object(cli, 'configure_tunnel_wizard', side_effect=lambda: calls.append('config')), \
         patch.object(cli, 'web_panel_menu', side_effect=lambda: (calls.append('panel'), cli.choose('Panel submenu', []))[1]), \
         patch.object(cli, 'create_network_wizard', side_effect=lambda: calls.append('network')), \
         patch.object(cli, 'manage_tunnels_wizard', side_effect=lambda: calls.append('manage')), \
         patch.object(cli, 'update_menu', side_effect=lambda: calls.append('update')), \
         patch.object(cli, 'uninstall', side_effect=lambda: (calls.append('uninstall'), False)[1]), \
         patch.object(cli, 'join', side_effect=lambda ns: calls.append(('join', ns.code))):
        run_inputs(cli.wizard, ['1', '2', '3', '0', '4', '5', '6', '7', 'tuntunnel://abc', '0'])
    assert calls == ['bench', 'config', 'panel', 'network', 'manage', 'update', 'uninstall', ('join', 'tuntunnel://abc')], calls

    # 2. configure_from_benchmark
    body = (
        'tuntunnel create --profile tt-ws --iran-ip 1.1.1.1 --abroad-ip 2.2.2.2 --maps 443=443 --tune gaming --pool 16 -y\n'
        'tuntunnel create --profile tt-tcp --iran-ip 1.1.1.1 --abroad-ip 2.2.2.2 --maps 443=443 --tune balance --pool 48 -y\n'
    )
    created = []
    with patch.object(cli, 'local_ips', return_value={'1.1.1.1'}), patch.object(cli, 'create', side_effect=lambda ns: created.append((ns.profile, ns.name, ns.tunnel_port, ns.maps, ns.tune, ns.pool, ns.side, ns.restart_hours))):
        run_inputs(cli.configure_from_benchmark, ['2', 'my-t', '31443', '80=80', '6'], body)
        run_inputs(cli.configure_from_benchmark, ['0'], body)
    assert created == [('tt-tcp', 'my-t', 31443, '80=80', 'balance', 48, 'iran', 6)], created

    # 3. manage_tunnels_wizard + numeric tunnel name collision
    dummy = dict(cli.new_pair('1', 'tt-tcp', '1.1.1.1', '2.2.2.2', 30443, cli.parse_maps('443=443', 'tcp')), role='client')
    with patch.object(cli, 'all_tunnels', return_value=[dict(dummy, name='2'), dummy]), \
         patch.object(cli.subprocess, 'run', return_value=SimpleNamespace(stdout='active')):
        p1, _ = run_inputs(cli.select_tunnel_prompt, ['1'], 'Pick')
        p2, _ = run_inputs(cli.select_tunnel_prompt, ['2'], 'Pick')
    assert (p1, p2) == ('2', '1'), (p1, p2)

    mcalls = []
    with patch.object(cli, 'all_tunnels', return_value=[dummy]), \
         patch.object(cli, 'load', return_value=dummy), \
         patch.object(cli, 'matching_benchmark_for_tunnel', return_value=None), \
         patch.object(cli.subprocess, 'run', return_value=SimpleNamespace(stdout='active')), \
         patch.object(cli, 'single_tunnel_menu', side_effect=lambda n: mcalls.append(('single', n))), \
         patch.object(cli, 'optimize_tunnel_wizard', side_effect=lambda n, matched=None: mcalls.append(('opt', n))), \
         patch.object(cli, 'status_table', side_effect=lambda: mcalls.append('status')), \
         patch.object(cli, 'health_check', side_effect=lambda fix=False: mcalls.append('health')), \
         patch.object(cli, 'link_test', side_effect=lambda n: mcalls.append(('test', n))), \
         patch.object(cli, 'tunnel_metrics', side_effect=lambda: mcalls.append('metrics')), \
         patch.object(cli, 'restart_all', side_effect=lambda: mcalls.append('restart_all')), \
         patch.object(cli, 'spoof_test_wizard', side_effect=lambda: mcalls.append('spoof_test')), \
         patch.object(cli, 'auto_refresh', side_effect=lambda **kw: mcalls.append(('ar', kw))):
        _, overview = run_inputs(cli.manage_tunnels_wizard, ['1', '1', '2', '1', '3', '4', '5', '6', '0'])
    assert 'Auto Refresh' not in overview and 'Live tunnel table' not in overview
    assert mcalls == [('single', '1'), ('opt', '1'), 'metrics', 'restart_all', 'health', 'spoof_test'], mcalls

    # Per-tunnel menu
    scalls = []
    matched = (Path('benchmark-x.txt'), cli.parse_saved_setups(body))
    with patch.object(cli, 'load', return_value=dummy), \
         patch.object(cli, 'matching_benchmark_for_tunnel', return_value=matched), \
         patch.object(cli.subprocess, 'run', return_value=SimpleNamespace(stdout='active')), \
         patch.object(cli, 'edit_tunnel', side_effect=lambda n, a=None: scalls.append((getattr(a, 'profile', None), getattr(a, 'tune', None), getattr(a, 'pool', None), getattr(a, 'restart_hours', None)))), \
         patch.object(cli, 'manage', side_effect=lambda act, n: scalls.append(act)):
        _, sout = run_inputs(cli.single_tunnel_menu, ['1', '2', '3', '1', 'y', '4', '1', 'y', '0'], '1')
    assert 'Servers: Iran 1.1.1.1 <-> Abroad 2.2.2.2' in sout and 'Pool: 48' in sout
    assert not any(x in sout for x in ('Setup Link', 'Link Test', 'tuntunnel://'))
    assert scalls == [(None, None, None, None), (None, 'gaming', 48, None), ('tt-ws', 'gaming', 16, None)], scalls
    assert not any(x in sout for x in ('Enable traffic', 'Start Service', 'Stop Service', 'Restart Service', 'Auto-Restart'))

    with TemporaryDirectory() as units, patch.object(cli, 'UNITS', Path(units)), patch.object(cli, 'load', return_value=dummy) as load, patch.object(cli, 'matching_benchmark_for_tunnel', return_value=None), patch.object(cli.subprocess, 'run', return_value=SimpleNamespace(stdout='inactive')), patch.object(cli, 'manage') as manage, patch.object(cli, 'health_check') as health, patch.object(cli, 'status_table') as status:
        run_inputs(cli.single_tunnel_menu, ['4','5','6','delete','n','delete','y'], '1')
        _, screen = run_inputs(cli.edit_tunnel, ['start','stop','restart','0'], '1')
        assert not any(label in screen for label in ('Logs (', 'Status (', 'Health Check'))
        assert 'Direction (' not in screen and 'Auto-Restart' in screen
        health.assert_called_once_with('1')
        status.assert_called_once_with('1')
        assert [x.args for x in manage.call_args_list] == [(a,'1') for a in ('logs','remove','start','stop','restart')]
        load.return_value = dict(dummy, profile='split-xhttp')
        with patch.object(cli, 'share_split_xhttp') as share:
            run_inputs(cli.single_tunnel_menu,['share','','0'],'1')
            assert share.call_count == 1
        load.return_value = dict(dummy, profile='spoof-wg')
        with patch.object(cli,'spoof_ips_cmd') as ips, patch.object(cli,'_spoof_last_test_path', return_value=Path(units)/'last.json'), patch.object(cli,'_save_spoof_ips') as save:
            (Path(units)/'last.json').write_text('{"feasible":true,"best_ips":["192.0.2.1"]}')
            run_inputs(cli.single_tunnel_menu,['spoof_ips','list','add','192.0.2.2','remove','192.0.2.2','set','192.0.2.1','last','reset','0','0'],'1')
            save.assert_called_once_with('1',['192.0.2.1'])
            assert [x.args[1] for x in ips.call_args_list]==['list','add','list','remove','set','reset']
    with patch.object(cli,'load',return_value=dummy), patch.object(cli.subprocess,'run',side_effect=KeyboardInterrupt) as logs:
        cli.manage('logs','1')
        assert logs.call_args.args[0][-4:]==['-n','all','-f','--no-pager']

    with patch.object(cli,'all_tunnels',return_value=[dummy]),patch.object(cli,'unit_props',return_value={'MainPID':'42'}),patch.object(cli.os,'geteuid',return_value=0),patch.object(cli.subprocess,'run',return_value=SimpleNamespace(stdout=':443 pid=123,fd=1\n:8080 pid=42,fd=3\n',returncode=0)):
        _, metrics=run_inputs(cli.tunnel_metrics,[])
        assert metrics.splitlines()[-2].split()[5]=='1'
    # Edit menu
    installed = []
    with TemporaryDirectory() as etmp, \
         patch.object(cli, 'ROOT', Path(etmp)), \
         patch.object(cli, 'load', side_effect=lambda n: dict(dummy)), \
         patch.object(cli, 'make_certificate', side_effect=lambda p: ((p/'cert.pem').write_text('C'), (p/'key.pem').write_text('K'))), \
         patch.object(cli, 'stage_bundle', return_value=Path('/bin/true')), \
         patch.object(cli, 'install', side_effect=lambda d, r, st, b: installed.append((d['profile'], d['port']))), \
         patch.object(cli, 'show'):
        run_inputs(cli.edit_tunnel, ['0'], '1')
        assert installed == []
        run_inputs(cli.edit_tunnel, ['save'], '1')
        run_inputs(cli.edit_tunnel, ['4', '192.0.2.10', '0', 'save'], '1')
        assert installed == []
        run_inputs(cli.edit_tunnel, ['2', '31999', 'save'], '1')
        run_inputs(cli.edit_tunnel, ['ports','tcp','8080=80','ips','192.0.2.1','192.0.2.2','pool','64','pp','v1','restart_hours','6','save'], '1')
    assert installed == [('tt-tcp', 31999), ('tt-tcp', 30443)], installed
    assert run_inputs(cli.prompt, ['0'], 'Interval', '4', validator=cli.restart_interval, zero_is_value=True)[0] == 0

    # 5. update_menu + create_network_wizard + configure_tunnel_wizard + bench prompts
    ucalls = []
    with patch.object(cli, 'update', side_effect=lambda tag=None, beta=False: (ucalls.append((tag, beta)), False)[1]):
        run_inputs(cli.update_menu, ['1'])
        run_inputs(cli.update_menu, ['2'])
        run_inputs(cli.update_menu, ['3', '0', '3', '2.8.3'])
        run_inputs(cli.update_menu, ['0'])
    assert ucalls == [(None, False), (None, True), ('v2.8.3', False)], ucalls

    recs = [{'name': 'net1', 'carrier': 'gre', 'iran_ip': '192.0.2.1', 'abroad_ip': '192.0.2.2', 'subnet': '10.9.0.0/30', 'link_id': 100, 'vxlan_port': 4789}]
    with patch.object(cli, 'saved_networks', return_value=recs), \
         patch.object(cli, 'run', return_value=SimpleNamespace(returncode=0)):
        _, out = run_inputs(cli.create_network_wizard, ['5', '1', '1', 'g1', '192.0.2.1', '192.0.2.2', '10.9.0.0/30', '100', 'n', '0'])
    assert '192.0.2.1 <-> 192.0.2.2' in out

    cfg_created = []
    with patch.object(cli, 'create', side_effect=lambda ns: cfg_created.append(ns)):
        direct = [k for k in cli.CREATE_PROFILES if cli.profile_direction(k) == 'direct']
        run_inputs(cli.configure_tunnel_wizard, ['1', '2', str(direct.index('tt-tcp') + 1), 'mygre', '192.0.2.1', '192.0.2.2', '30443', '1', '443=443', '1', '4'])
    assert len(cfg_created) == 1 and cfg_created[0].profile == 'tt-tcp' and cfg_created[0].carrier == 'none' and cfg_created[0].yes and cfg_created[0].restart_hours == 4

    def missing_engine(action, **kw):
        if action == 'which':
            return {name: '/bin/true' for name in kw['names'] if name in bench.CORE_TOOLS}
        if action == 'identity':
            return 0
        raise RuntimeError('unavailable engine')
    with redirect_stdout(io.StringIO()) as out:
        assert bench.confirm_and_install_test_cores([('Foreign', SimpleNamespace(call=missing_engine))], {'spoof-wg'}, auto_yes=True)
    assert 'will show N/A' in out.getvalue()

    with TemporaryDirectory() as tmp:
        engine = Path(tmp) / 'spoof'
        engine.symlink_to('/bin/true')  # Discovery only; no spoof traffic in this test.
        with patch.dict(bench.os.environ, {'TT_BIN_DIR': tmp}):
            node = bench.Node('local')
            try:
                assert node.call('which', names=['spoof'])['spoof'] == str(engine)
                assert node.inventory()['tools'].get('spoof') == str(engine), 'installed spoof missing from agent inventory'
            finally:
                node.close()

    for inp, want in [('1', 'gaming'), ('2', 'ultra-speed'), ('3', 'balance-speed'), ('4', 'balance'), ('', 'balance')]:
        assert run_inputs(bench.choose_objective, [inp])[0] == want


def test_benchmark_rejects_stale_staged_core():
    with TemporaryDirectory() as tmp:
        core = Path(tmp) / 'tuntunnel-core'
        core.symlink_to('/bin/false')
        with patch.dict(bench.os.environ, {'TT_BIN_DIR': tmp}):
            node = bench.Node('local')
            try:
                assert node.call('which', names=['tuntunnel-core'])['tuntunnel-core'] != str(core)
            finally:
                node.close()


if __name__ == '__main__':
    import sys
    for test in (test_missing_tunnel, test_exact_overlay, test_create_summary, test_beta, test_ipv6_pair_listener, test_choose_numeric_key_collision, test_all_interactive_menus, test_benchmark_rejects_stale_staged_core):
        if len(sys.argv) == 1 or test.__name__ in sys.argv:
            test()
    print('Management and beta checks passed')
