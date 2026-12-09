#!/usr/bin/env python3
"""Verify optional Proxy Protocol (v1/v2) across all tunnel-creation transports and wizard/menu fixes."""
import io
import json
import subprocess
import tempfile
from pathlib import Path
from unittest import mock
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / 'src'))

import cli


def test_proxy_protocol_all_profiles():
    core = Path(__file__).resolve().parent.parent / '.tools' / 'tuntunnel-core'
    assert core.exists(), 'missing .tools/tuntunnel-core'
    with tempfile.TemporaryDirectory() as tmp:
        tdir = Path(tmp)
        cli.make_certificate(tdir)
        checked = 0
        for pname, p in cli.CREATE_PROFILES.items():
            if p['engine'] == 'native':
                continue
            for pp in ('v1', 'v2'):
                direction = p.get('direction', 'direct')
                net = 'tcp' if (p['engine'] == 'backhaul' or (p['engine'] in cli.CORE_WRAPPED and direction == 'direct')) else 'both'
                d = cli.new_pair('pp1', pname, '1.1.1.1', '2.2.2.2', 30443,
                                 [{'entry': 443, 'target': 443, 'network': net}],
                                 direction=direction, proxy_protocol=pp)
                iran_role = 'server' if cli.side_for(d, 'server') == 'iran' else 'client'
                bundle = cli.config_bundle(d, iran_role, tdir)
                core_items = [x for x in bundle if x['engine'] == 'tuntunnel-core']
                assert core_items, f'no tuntunnel-core item for {pname}'
                assert any(x['config'].get('proxy_protocol') == pp for x in core_items), f'missing proxy_protocol={pp} for {pname}'
                for item in core_items:
                    cfg_p = tdir / f'{pname}-{pp}-{item["name"]}'
                    cfg_p.write_text(json.dumps(item['config']))
                    r = subprocess.run([str(core), '-check', str(cfg_p)], capture_output=True, text=True)
                    assert r.returncode == 0, f'{pname} {pp} core -check failed: {r.stderr}'
                checked += 1
        assert checked >= 100
    # native-ipip and udp-only must reject proxy_protocol != off
    for kwargs in (
        dict(profile='native-ipip', carrier='ipip', maps=[{'entry': 443, 'target': 443, 'network': 'tcp'}]),
        dict(profile='tt-tcp', carrier='none', maps=[{'entry': 443, 'target': 443, 'network': 'udp'}]),
    ):
        try:
            cli.new_pair('bad', kwargs['profile'], '1.1.1.1', '2.2.2.2', 30443,
                         kwargs['maps'], carrier=kwargs['carrier'], proxy_protocol='v2')
            raise AssertionError(f'expected ValueError for {kwargs}')
        except ValueError:
            pass


def test_wizard_fixes():
    # create_network_wizard: IPv6 rejected at step 3, ipip Back from step 7 goes to step 5 (not infinite loop), then exit
    inputs = iter([
        '4',        # ipip
        '1',        # iran
        'net9',     # name
        '2001:db8::1',  # invalid IPv6 -> re-prompts
        '1.1.1.1',  # valid IPv4
        '2.2.2.2',  # abroad IPv4
        '10.203.88.0/30',
        '0',        # Back from step 7 (should go to step 5, not loop on step 6)
        '0',        # Back to step 4
        '0', '0', '0', '0', '0',  # back out cleanly
    ])
    with mock.patch('builtins.input', side_effect=lambda *a: next(inputs)):
        with mock.patch('sys.stdout', new_callable=io.StringIO):
            cli.create_network_wizard()


if __name__ == '__main__':
    test_proxy_protocol_all_profiles()
    test_wizard_fixes()
    print('PASS: proxy_protocol (all profiles, v1/v2, core -check) + wizard fixes')
