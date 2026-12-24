#!/usr/bin/env python3
"""Benchmark -> one-command setup: tune presets reach generated configs; all commands parse back into `create`."""
import shlex
import tempfile
from pathlib import Path
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / 'src'))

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
    assert [p for p, _ in cmds] == report['ranking']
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
            dict(profile='link-only', engine='tuntunnel-core', status='failed', connection=dict(direct=dict(status='failed'), reverse=dict(status='ok'))),
            dict(profile='not-supported', engine='native', status='unsupported', connection=dict(direct=dict(status='unsupported'), reverse=dict(status='unsupported'))),
        ],
    )
    tbl = bench.format_saved_table(rep)
    assert all(label in tbl for label in ('UPLOAD (IR-AB)', 'DOWNLOAD (AB-IR)')), 'payload directions mislabeled as carrier modes'
    assert 'Profile: Balance speed (balance-speed)' in tbl
    assert 'tt-httpsmux' in tbl and '333.4 Mbps' in tbl and '362.5 Mbps' in tbl and 'OK' in tbl
    assert 'gost-relay-h2' in tbl and '120.5 Mbps' in tbl and '✗' in tbl and 'PARTIAL' in tbl
    assert not any(pid in tbl for pid in ('dead-proto', 'filt-proto', 'link-only', 'not-supported'))
    import io, contextlib
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        bench.print_results(rep)
    text = buf.getvalue()
    assert not any(s in text for s in ('dead-proto', 'filt-proto', 'BEST TRANSPORT', 'tuntunnel create'))
    title, stats = text.split('\n1. ', 1)[1].splitlines()[:2]
    assert title.startswith('tt-httpsmux') and 'Mbps' not in title
    assert all(s in stats for s in ('↓362.5', '↑333.4', 'Ping 95.1', 'Stability', '/10'))
    assert {p['id'] for p in bench.PROFILES} == set(cli.CREATE_PROFILES) and len(bench.PROFILES) == 163
    assert 'ONE-COMMAND SETUP' in tbl
    parsed = cli.parse_saved_setups(tbl)
    assert [p for p, _, _ in parsed] == ['tt-httpsmux', 'gost-relay-h2'] and parsed[0][1].tune == 'balance-speed'

    with tempfile.TemporaryDirectory() as tmp:
        import json
        invalid = dict(results=[dict(cv=float('inf'), loss=float('nan'), ping=3.0)])
        output = bench.save_report(Path(tmp) / 'test.json', invalid)
        assert json.loads(output.read_text()) == dict(results=[dict(cv=None, loss=None, ping=3.0)]), 'report contains invalid JSON numbers'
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


def test_ranking_priorities():
    def row(up=100, down=80, ping=20, cv=.1, stability=1, **fields):
        return dict(status='ok' if down else 'partial', gaming_udp_ok=True,
                    summary=dict(up_mbps=up, down_mbps=down, loaded_rtt_p95_ms=ping,
                                 throughput_cv=cv, stability=stability,
                                 udp_loss_percent=0, udp_jitter_ms=1, **fields))

    def ahead(profile, first, second):
        assert bench.rank_key(first, profile) > bench.rank_key(second, profile), profile

    ahead('gaming', row(ping=10, cv=.2), row(ping=20, cv=.01))
    ahead('gaming', row(cv=.01), row(cv=.2))
    for profile in ('ultra-speed', 'balance-speed'):
        ahead(profile, row(up=5, down=101), row(up=900, down=100))
        ahead(profile, row(up=5, down=1), dict(row(down=900), status='partial'))
    ahead('balance-speed', dict(row(ping=50), stability_score=9), dict(row(ping=5), stability_score=7))
    ahead('gaming', dict(row(ping=10), stability_score=1), dict(row(ping=11), stability_score=10))
    ahead('gaming', dict(row(cv=.2), stability_score=9), dict(row(cv=.01), stability_score=7))
    split = dict(row(up=400, down=0), one_way='up', foreign_download=dict(status='ok', mbps=9999))
    assert bench.rank_key(split, 'ultra-speed') == bench.rank_key(row(up=400, down=0), 'ultra-speed')
    assert bench.download_label(split, '-') == '9999.00 AB'
    ahead('balance', row(cv=.01, ping=50), row(cv=.2, ping=10))
    ahead('balance', row(ping=10), row(ping=20))
    ahead('balance', row(cv=.2), row(cv=.01, stability=.5))
    for profile in ('gaming', 'balance'):
        assert not bench.rank_key(row(ping=None), profile)[0]
    ahead('gaming', row(ping=20), dict(row(ping=1), status='partial', gaming_udp_ok=False))
    assert not bench.rank_key(row(up=float('nan'), down=0), 'ultra-speed')[0]


def test_live_metrics_and_direction():
    profiles = {p['id']: p for p in bench.PROFILES}
    for direct, reverse in [('tt-tcp', 'tt-reverse-tcp'), ('gost-relay-tls', 'gost-reverse-tls')]:
        assert bench.benchmark_directions(profiles[direct]) == ('direct',)
        assert bench.benchmark_directions(profiles[reverse]) == ('reverse',)
    assert bench.benchmark_directions(profiles['bp-quic']) == ('reverse',)
    assert bench.benchmark_directions(profiles['bp-quic-direct']) == ('direct',)
    assert bench.benchmark_directions(profiles['tcp-stealth']) == ('reverse',)
    assert bench.benchmark_directions(profiles['tcp-stealth-direct']) == ('direct',)
    assert bench.benchmark_directions(profiles['smux-tls']) == ('direct',)
    assert bench.benchmark_directions(profiles['smux-tls-reverse']) == ('reverse',)
    row = dict(status='ok', speed_orientation='direct', latency_ms=[20], loaded_latency_ms=[24],
               summary=dict(stability=1, throughput_cv=0))
    assert bench.display_metrics(row) == ('24.0', '10/10')
    assert bench.display_metrics(dict(row, loaded_failures=1)) == ('24.0', '7/10')
    assert bench.display_metrics(dict(row, latency_ms=[], loaded_latency_ms=[])) == ('-', '0/10')
    assert bench.display_metrics(dict(status='filtered')) == ('-', '0/10')
    assert bench.display_metrics(dict(status='unsupported')) == ('-', '-')
    assert bench.display_metrics(dict(latency_ms=[12])) == ('12.0', '-')
    assert bench.display_metrics({}) == ('-', '-')
    report = dict(ranking=['bp-quic'], results=[dict(row, profile='bp-quic')])
    assert bench.top_recommendations(report) == [('bp-quic', 'Direct (Iran initiates)')]


def test_matching_payload_and_profile_pairs():
    for p in bench.PROFILES:
        assert len(bench.benchmark_directions(p)) == 1, p['id']
        assert p['id'] in cli.PROFILES, p['id']
        if p['engine'] not in ('native', 'spoof') and p['id'] != 'split-xhttp':
            assert bench.direction_pair(p), p['id']
    up = dict(direction='up', status='ok', mbps=80, interval_mbps=[80])
    dn = dict(direction='down', status='ok', mbps=100, interval_mbps=[100])
    result = bench.summarize_directions([up, dn], [], [10], [12], 1)
    assert result['status'] == 'ok' and result['summary']['up_mbps'] == 80 and result['summary']['down_mbps'] == 100


def test_core_wrapped_direct_udp():
    for prof in ('bp-quic', 'rathole-tcp', 'rathole-direct-tcp'):
        d = cli.new_pair('t', prof, '192.0.2.1', '192.0.2.2', 30443,
                         [dict(entry=443, target=443, network='both')], direction='direct')
        cli.validate(d)
        bundle = cli.config_bundle(d, 'client', Path('/tmp'))
        assert bundle[1]['engine'] == 'tuntunnel-core'
        assert bundle[1]['config']['maps'][0]['network'] == 'both'
        bundle_udp = cli.new_pair('t', prof, '192.0.2.1', '192.0.2.2', 30443,
                                  [dict(entry=443, target=443, network='udp')], direction='direct')
        cli.validate(bundle_udp)


if __name__ == '__main__':
    from unittest.mock import patch
    events = []
    with patch.object(bench.time, 'sleep', side_effect=lambda n: events.append(('pause', n))):
        for group in bench.benchmark_batches(list(range(25)), 12):
            events.append(('run', group))
    assert events == [('run', list(range(12))), ('pause', 8), ('run', list(range(12, 24))),
                      ('pause', 8), ('run', [24])], events

    assert [g for g in bench.benchmark_batches(list(range(25)), 12, pause=0)] == \
        [list(range(12)), list(range(12, 24)), [24]]
    assert bench.worker_count(0, 200) == 25
    assert bench.DEFAULT_WORKERS == 25 and bench.MAX_WORKERS == 100
    assert bench.worker_count(0, 121) == 25
    assert bench.worker_count(64, 121) == 64
    assert bench.worker_count(100, 121) == 100
    assert bench.worker_count(150, 121) == 100
    assert bench.worker_count(0, 5) == 5
    with patch('builtins.input', side_effect=['abc', '101', '17']):
        assert bench.choose_workers() == 17
    with patch('builtins.input', side_effect=['']):
        assert bench.choose_workers() == 25

    test_core_wrapped_direct_udp()
    test_matching_payload_and_profile_pairs()
    test_live_metrics_and_direction()
    test_tune_reaches_configs()
    test_setup_commands_parse()
    test_ranking_priorities()
    test_text_report_keep3_and_table()
    # Single live table: all 91 rows visible in-place in compact 3-col grid on 125x40 TTY
    import io, os
    from unittest.mock import patch
    fake_rows = ['+---+', '| # | PROFILE | ENGINE | DIRECT | REVERSE | STATUS | CRYPTO |', '+---+']
    for i in range(1, 92):
        fake_rows.append(f'| {i:>2} | proto-{i:<12} | core      |               OK |                ✗ | 1-WAY      | Test                             |')
    fake_rows.append('+---+')
    class FakeTTY(io.StringIO):
        def isatty(self): return True
        def fileno(self): return 1
    out = FakeTTY()
    with patch('os.get_terminal_size', return_value=os.terminal_size((125, 40))):
        shown = bench.draw_bench_board(out, 0, live='  Checking links  91/182', rows=fake_rows)
    txt = out.getvalue()
    assert 'proto-1 ' in txt and 'proto-91 ' in txt and 'Showing' not in txt and shown <= 40, (shown, len(txt))
    assert not bench.both_links_failed({'direct': {'status': 'failed'}, 'reverse': {'status': 'ok'}})
    import re
    grid = ['---','| # | PROFILE | ENGINE | MODE | LINK | STATUS | RTT ms | STAB |','---']
    grid += [f'| {i} | proto-{i} | core | DIR | OK | {"QUEUED" if i>128 else "OK"} | - | - |' for i in range(1,164)] + ['---']
    with patch('os.get_terminal_size', return_value=os.terminal_size((168,39))), patch.dict(os.environ,TERM='xterm'):
        for snapshot in (True,False):
            out = FakeTTY()
            shown = bench.draw_bench_board(out,0,line='results' if snapshot else None,live=None if snapshot else 'live',rows=grid if snapshot else [s.replace(' OK | OK ', ' OK | QUEUED ') for s in grid])
            ids = sorted(map(int,re.findall(r'proto-(\d+)',out.getvalue())))
            assert ids == list(range(1,164 if snapshot else 129)), ids[30:36]
            assert shown < 39
            assert out.getvalue().count('Table 2/') == int(snapshot)
        for dropped,first,last in [(0,129,163),(1,2,129)]:
            out = FakeTTY()
            rows = grid[:3]+grid[3+dropped:]
            bench.draw_bench_board(out,0,live='live',rows=rows)
            assert sorted(map(int,re.findall(r'proto-(\d+)',out.getvalue()))) == list(range(first,last+1))
        import contextlib
        rep = dict(results=[dict(status='ok',direct=dict(mbps=100),reverse=dict(mbps=80),summary={})])
        final = {}
        with contextlib.redirect_stdout(io.StringIO()):
            bench.print_results(dict(rep,results=[dict(bench.measured_rows(rep)[0],profile=f'proto-{n}') for n in range(1,164)] + [dict(profile='blocked',status='failed')]), final)
        out = FakeTTY()
        assert bench.draw_bench_board(out,0,**final) == 0
        text = out.getvalue()
        assert 'blocked' not in text and 'Table 2/2' in text
        assert sorted(map(int,re.findall(r'proto-(\d+)',text))) == list(range(1,164))
    assert not bench.both_links_failed({'direct': {'status': 'failed'}})
    assert bench.both_links_failed({'direct': {'status': 'failed'}, 'reverse': {'status': 'failed'}})

    d_st = cli.new_pair('st', 'tcp-stealth', '1.1.1.1', '2.2.2.2', 30443, [{'entry': 443, 'target': 443, 'network': 'both'}], direction='direct')
    with tempfile.TemporaryDirectory() as td:
        assert 'local_addr' not in cli.config_bundle(d_st, 'server', Path(td))[0]['config']
        assert cli.config_bundle(d_st, 'client', Path(td))[0]['config']['local_addr'] == '1.1.1.1'
    print('ok')
