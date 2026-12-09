#!/usr/bin/env python3
"""Verify httpmux, httpsmux, quantum (no 'block'), pcap+NOTRACK, and tun+ipx in both cli.py and bench.py."""
import json
import shlex
import subprocess
import tempfile
from pathlib import Path
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / 'src'))

import bench
import cli

NEW_PROFILES = [
    'tt-httpmux', 'tt-reverse-httpmux',
    'tt-httpsmux', 'tt-reverse-httpsmux',
    'tt-quantum', 'tt-reverse-quantum',
    'tt-pcap', 'tt-reverse-pcap',
    'tt-tun', 'tt-reverse-tun',
]


def test_registry_and_configs():
    bids = {p['id'] for p in bench.PROFILES}
    assert 'split-xhttp' in cli.CREATE_PROFILES and 'split-xhttp' in bids, 'zero-dl split-xhttp missing'
    assert all('block' not in k.lower() for k in cli.PROFILES), 'unexpected "block" in profile name'
    assert all('block' not in k.lower() for k in bids), 'unexpected "block" in bench profile name'
    for pid in NEW_PROFILES:
        assert pid in cli.CREATE_PROFILES, f'{pid} missing from cli.CREATE_PROFILES'
        assert pid in bids, f'{pid} missing from bench.PROFILES'

    core = Path(__file__).resolve().parent.parent / '.tools' / 'tuntunnel-core'
    assert core.exists(), 'missing .tools/tuntunnel-core'
    maps = [{'entry': 8443, 'target': 443, 'network': 'tcp'}]

    with tempfile.TemporaryDirectory() as tmp:
        tdir = Path(tmp)
        cli.make_certificate(tdir)
        cert_txt = (tdir / 'cert.pem').read_text()
        for pid in ('tt-httpmux', 'tt-reverse-httpmux', 'tt-httpsmux', 'tt-reverse-httpsmux',
                    'tt-quantum', 'tt-reverse-quantum', 'tt-tun', 'tt-reverse-tun'):
            d = cli.new_pair('x1', pid, '192.0.2.1', '198.51.100.2', 30443, maps)
            d['certificate'] = cert_txt
            d['tune'] = 'balance-speed'
            for role in ('server', 'client'):
                cfg = cli.make_config(d, role, tdir)
                p = tdir / f'{pid}-{role}.json'
                p.write_text(json.dumps(cfg))
                r = subprocess.run([str(core), '-check', str(p)], capture_output=True, text=True)
                assert r.returncode == 0, f'{pid} {role} -check failed: {r.stderr}'

        # Verify gaming vs ultra-speed tuning knobs
        dg = cli.new_pair('qg', 'tt-quantum', '192.0.2.1', '198.51.100.2', 30443, maps)
        dg.update(certificate=cert_txt, tune='gaming')
        cg = cli.make_config(dg, 'client', tdir)
        assert cg['quantum_size'] == 4096 and cg['quantum_flush_ms'] == 0

        du = cli.new_pair('qu', 'tt-quantum', '192.0.2.1', '198.51.100.2', 30443, maps)
        du.update(certificate=cert_txt, tune='ultra-speed')
        cu = cli.make_config(du, 'client', tdir)
        assert cu['quantum_size'] == 65536 and cu['quantum_flush_ms'] == 2

        # Verify ipx-icmp tun encapsulation
        dt = cli.new_pair('ti', 'tt-tun', '192.0.2.1', '198.51.100.2', 30443, maps)
        dt['tun_encap'] = 'ipx-icmp'
        ct = cli.make_config(dt, 'server', tdir)
        assert ct['mode'] == 'tun' and ct['transport'] == 'ipx-icmp'

        # Verify tt-pcap carries notrack flag
        assert cli.PROFILES['tt-pcap'].get('notrack') and cli.PROFILES['tt-reverse-pcap'].get('notrack')

        # Verify benchmark one-command parses back cleanly
        rep = dict(objective='ultra-speed', settings=dict(pool=48, maps='8443=443'),
                   a=dict(chosen=dict(ip='94.184.42.243')), b=dict(chosen=dict(ip='89.213.119.201')),
                   ranking=['tt-quantum', 'tt-httpsmux', 'tt-pcap', 'tt-tun'], results=[])
        cmds = bench.setup_commands(rep)
        assert len(cmds) == 4
        for pid, cmd in cmds:
            args = cli.parser().parse_args(shlex.split(cmd)[1:])
            assert args.profile == pid and args.tune == 'ultra-speed'


if __name__ == '__main__':
    test_registry_and_configs()
    print('ok')
