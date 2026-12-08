from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
from types import SimpleNamespace
import io
import json
from contextlib import redirect_stdout

import bench
import cli


def row(inside, local, remote):
    link = dict(ifname='gre0', linkinfo=dict(info_kind='gre', info_data=dict(local=local, remote=remote)),
                addr_info=[dict(family='inet', local=inside)])
    return bench.addresses([link])[0]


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


if __name__ == '__main__':
    import sys
    for test in (test_exact_overlay, test_create_summary, test_beta, test_ipv6_pair_listener):
        if len(sys.argv) == 1 or test.__name__ in sys.argv:
            test()
    print('Management and beta checks passed')
