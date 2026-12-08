#!/usr/bin/env python3
"""Benchmark -> one-command setup: tune presets reach generated configs; top-4 commands parse back into `create`."""
import shlex
import tempfile
from pathlib import Path

import bench
import cli


def test_tune_reaches_configs():
    assert set(cli.TUNES) == set(bench.OBJECTIVES)
    for obj, t in cli.TUNES.items():
        b = bench.OBJECTIVES[obj]
        assert all(b[k] == t[k] for k in t), obj  # cli presets must equal what the bench measured
    with tempfile.TemporaryDirectory() as tmp:
        maps = [{'entry': 443, 'target': 443, 'network': 'tcp'}]
        d = cli.new_pair('k1', 'kcp-aes', '1.1.1.1', '2.2.2.2', 30443, maps)
        d['tune'] = 'gaming'
        cfg = cli.make_config(d, 'client', tmp)
        assert cfg['kcp_interval'] == 10 and cfg['kcp_sndwnd'] == 512 and cfg['mux_con'] == 4
        d['tune'] = 'bogus'
        try:
            cli.validate(d)
            raise AssertionError('invalid tune accepted')
        except ValueError:
            pass
        d = cli.new_pair('s1', 'smux-tls', '1.1.1.1', '2.2.2.2', 30443, maps)
        cli.make_certificate(Path(tmp))
        d.update(tune='ultra-speed', certificate=(Path(tmp) / 'cert.pem').read_text())
        out = cli.make_config(d, 'client', tmp)['outbounds'][0]
        assert out['multiplex']['max_connections'] == 16
        cmds = cli.link_commands(cli.new_pair('g1', 'tcp-tls', '1.1.1.1', '2.2.2.2', 30443, maps, carrier='gre'), 'client')
        assert 'txqueuelen' in cmds[-1]


def test_setup_commands_parse():
    report = dict(objective='balance-speed', settings=dict(pool=32, maps='8443=443'),
                  a=dict(chosen=dict(ip='94.184.42.243')), b=dict(chosen=dict(ip='89.213.119.201')),
                  ranking=['tt-tcpmux', 'reality-grpc', 'httpupgrade-tls', 'kcp-aes', 'xray-wss'],
                  results=[dict(profile='kcp-aes', speed_orientation='direct')])
    cmds = bench.setup_commands(report)
    assert [p for p, _ in cmds] == report['ranking'][:4]
    for pid, cmd in cmds:
        argv = shlex.split(cmd)
        assert argv[:2] == ['tuntunnel', 'create']
        args = cli.parser().parse_args(argv[1:])
        assert args.profile == pid and args.tune == 'balance-speed' and args.pool == 32 and args.yes
    assert '--direction direct' in dict(cmds)['kcp-aes']  # backpack default is reverse; bench measured direct
    assert bench.setup_commands(dict(report, a={})) == []


def test_text_report_keep3_and_table():
    rep = dict(
        objective='balance-speed', duration_seconds=12.4,
        settings=dict(pool=48, maps='8443=443'),
        a=dict(chosen=dict(ip='94.184.42.243')), b=dict(chosen=dict(ip='89.213.119.201')),
        ranking=['tt-httpsmux'],
        results=[
            dict(profile='tt-httpsmux', engine='tuntunnel-core', status='ok',
                 summary=dict(up_mbps=333.4, down_mbps=362.5, rtt_p50_ms=88.2, rtt_p95_ms=95.1, rss_peak_mib=55.3)),
            dict(profile='gost-relay-h2', engine='gost', status='partial',
                 direct=dict(mbps=120.5), reverse=dict(mbps=0.0),
                 summary=dict(rtt_p50_ms=110.0, rtt_p95_ms=130.0, rss_peak_mib=92.0)),
            dict(profile='dead-proto', engine='xray', status='failed',
                 direct=dict(mbps=0.0), reverse=dict(mbps=0.0), summary={}),
            dict(profile='filt-proto', engine='sing-box', status='filtered', summary={}),
        ],
    )
    tbl = bench.format_saved_table(rep)
    assert 'Profile: Balance speed (balance-speed)' in tbl
    assert 'tt-httpsmux' in tbl and '333.4 Mbps' in tbl and '362.5 Mbps' in tbl and 'BOTH' in tbl
    assert 'gost-relay-h2' in tbl and '120.5 Mbps' in tbl and '✗' in tbl and '1-WAY' in tbl
    assert 'dead-proto' not in tbl and 'filt-proto' not in tbl
    assert 'ONE-COMMAND SETUP' in tbl
    parsed = cli.parse_saved_setups(tbl)
    assert len(parsed) == 1 and parsed[0][0] == 'tt-httpsmux' and parsed[0][1].tune == 'balance-speed'

    with tempfile.TemporaryDirectory() as tmp:
        rdir = Path(tmp) / 'tuntunnel'
        saved = []
        for i in range(4):
            p = bench.save_text_report(tbl, directory=rdir, filename=f'benchmark-20261208-00000{i}-balance-speed.txt', keep=3)
            saved.append(p)
        rem = sorted(x.name for x in rdir.glob('benchmark-*.txt'))
        assert len(rem) == 3 and saved[0].name not in rem, rem
        menu_items = cli.saved_benchmarks(limit=3, directory=rdir)
        assert len(menu_items) == 3 and 'Balance speed' in menu_items[0][1]
        # Exact server-pair matching for "Switch to Best Transport"
        same = dict(iran_ip='94.184.42.243', abroad_ip='89.213.119.201', carrier='none')
        swapped = dict(iran_ip='89.213.119.201', abroad_ip='94.184.42.243', carrier='none')
        other = dict(iran_ip='1.2.3.4', abroad_ip='89.213.119.201', carrier='none')
        assert cli.matching_benchmark_for_tunnel(same, directory=rdir) is not None
        assert cli.matching_benchmark_for_tunnel(swapped, directory=rdir) is None
        assert cli.matching_benchmark_for_tunnel(other, directory=rdir) is None
        # Auto-restart hours sync via tuntunnel:// link & validate bounds
        dp = cli.new_pair('r1', 'tt-tcp', '1.1.1.1', '2.2.2.2', 30443, [{'entry': 443, 'target': 443, 'network': 'tcp'}])
        dp['restart_hours'] = 6
        dec = cli.decode_code(cli.setup_link(dp))
        assert dec['restart_hours'] == 6
        dp['restart_hours'] = 200
        try:
            cli.validate(dp)
            raise AssertionError('restart_hours > 168 accepted')
        except ValueError:
            pass


if __name__ == '__main__':
    test_tune_reaches_configs()
    test_setup_commands_parse()
    test_text_report_keep3_and_table()
    print('ok')
