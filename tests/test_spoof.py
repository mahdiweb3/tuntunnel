#!/usr/bin/env python3
"""Verify spoof-wg tunnel config, WG link commands, IP list management, and spoof feasibility tester."""
import json
import os
import subprocess
import tempfile
import threading
from pathlib import Path
from unittest import mock
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / 'src'))

import bench
import cli


def test_spoof_config_and_wg():
    assert any(p['id'] == 'spoof-wg' for p in bench.PROFILES), 'spoof-wg missing in bench.py'
    with tempfile.TemporaryDirectory() as tmp:
        tdir = Path(tmp)
        d = cli.new_pair('sp1', 'spoof-wg', '193.228.169.173', '149.104.83.93', 8090,
                         [{'entry': 2040, 'target': 2040, 'network': 'both'}],
                         subnet='10.78.0.0/30', spoof_ips=['185.166.104.30', '2.189.68.126'],
                         spoof_send='tcp', spoof_recv='udp', spoof_port=443)
        assert d['carrier'] == 'wg'
        assert d['spoof_ips'] == ['185.166.104.30', '2.189.68.126']
        assert cli.device(d) == 'wg-sp1'

        # Iran (client) & Foreign (server) bundles
        ib = cli.config_bundle(d, 'client', tdir)
        assert len(ib) == 1 and ib[0]['engine'] == 'spoof'
        assert ib[0]['config']['mode'] == 'local'
        assert ib[0]['config']['remote'] == '149.104.83.93'
        assert (tdir / 'spoof-ips.txt').read_text().splitlines() == ['185.166.104.30', '2.189.68.126']

        fb = cli.config_bundle(d, 'server', tdir)
        assert len(fb) == 1 and fb[0]['config']['mode'] == 'remote'
        assert fb[0]['config']['client_ip'] == '193.228.169.173'
        assert fb[0]['config']['send_transport'] == 'udp' and fb[0]['config']['recv_transport'] == 'tcp'

        # With Proxy Protocol v2 on Iran
        d_pp = dict(d, proxy_protocol='v2')
        ib_pp = cli.config_bundle(d_pp, 'client', tdir)
        assert len(ib_pp) == 2 and ib_pp[1]['engine'] == 'tuntunnel-core'
        assert ib_pp[1]['config']['mode'] == 'pp' and ib_pp[1]['config']['proxy_protocol'] == 'v2'
        assert ib_pp[1]['config']['maps'][0]['target'] == '10.78.0.2:2040'

        # Deterministic WG link commands
        icmds = cli.link_commands(d, 'client')
        fcmds = cli.link_commands(d, 'server')
        assert icmds[0] == ['ip', 'link', 'add', 'wg-sp1', 'type', 'wireguard']
        assert 'endpoint' in icmds[1] and 'listen-port' in fcmds[1]


def test_spoof_ips_management():
    with tempfile.TemporaryDirectory() as tmp:
        old_root = cli.ROOT
        cli.ROOT = Path(tmp)
        try:
            d = cli.new_pair('sp2', 'spoof-wg', '1.1.1.1', '2.2.2.2', 8090,
                             [{'entry': 443, 'target': 443, 'network': 'tcp'}],
                             spoof_ips=['185.166.104.30'])
            folder = cli.ROOT / 'tunnels' / 'sp2'
            folder.mkdir(parents=True)
            (folder / 'pair.json').write_text(json.dumps(d))
            with mock.patch('cli.os.geteuid', return_value=1000):
                assert cli.spoof_ips_cmd('sp2', 'add', '2.189.68.126, 5.106.8.151') == ['185.166.104.30', '2.189.68.126', '5.106.8.151']
                assert cli.spoof_ips_cmd('sp2', 'remove', '2.189.68.126') == ['185.166.104.30', '5.106.8.151']
                assert cli.spoof_ips_cmd('sp2', 'set', '91.99.0.1') == ['91.99.0.1']
                assert (folder / 'spoof-ips.txt').read_text().strip() == '91.99.0.1'
                assert len(cli.spoof_ips_cmd('sp2', 'reset')) == len(cli.DEFAULT_SPOOF_IPS)
        finally:
            cli.ROOT = old_root


def test_spoof_tester_parse_and_recommend():
    sample = "2026/12/06 [tester-receiver] done\n185.166.104.30 10/10 0.0%\n2.189.68.126 8/10 20.0%\n"
    rows = cli.parse_spoof_tester_output(sample)
    assert [r['ip'] for r in rows] == ['185.166.104.30', '2.189.68.126']
    rec = cli.recommend_spoof_route({'tcp': rows, 'icmp': []})
    assert rec['feasible'] and rec['best_send'] == 'tcp' and rec['best_ips'] == ['185.166.104.30']
    blocked = cli.recommend_spoof_route({'tcp': [], 'icmp': []})
    assert not blocked['feasible'] and blocked['best_send'] is None


if __name__ == '__main__':
    test_spoof_config_and_wg()
    test_spoof_ips_management()
    test_spoof_tester_parse_and_recommend()
    print('PASS: spoof-wg config/WG/PP, spoof-ips CRUD, and spoof feasibility/recommendation')
