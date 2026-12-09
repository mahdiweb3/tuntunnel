#!/usr/bin/env python3
"""Verify Zero-DL Resilient Split-XHTTP (split-xhttp) config, core -check, share link, and bench registration."""
import json
import subprocess
import tempfile
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlsplit
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / 'src'))

import bench
import cli


def test_split_xhttp_bundles_and_core_check():
    core = Path(__file__).resolve().parent.parent / '.tools' / 'tuntunnel-core'
    assert core.exists(), 'missing .tools/tuntunnel-core'
    assert any(p['id'] == 'split-xhttp' for p in bench.PROFILES), 'split-xhttp missing in bench.py'

    with tempfile.TemporaryDirectory() as tmp:
        tdir = Path(tmp)
        cli.make_certificate(tdir)
        for uplink, carrier in (('reality', 'none'), ('h2tls', 'none'), ('carrier', 'gre')):
            d = cli.new_pair('sx1', 'split-xhttp', '193.228.169.173', '149.104.83.93', 30443,
                             [{'entry': 443, 'target': 10443, 'network': 'tcp'}],
                             carrier=carrier, split_uplink=uplink,
                             download_address='dl.example.com', download_tls_name='cdn.example.com', download_port=8443)
            assert d['xhttp_path'].startswith('/s/') and len(d['xhttp_path']) >= 10
            for role in ('client', 'server'):
                bundle = cli.config_bundle(d, role, tdir)
                core_items = [x for x in bundle if x['engine'] == 'tuntunnel-core']
                assert len(core_items) == 1
                cfg = core_items[0]['config']
                assert 'cp-exit.internal' not in json.dumps(bundle)
                cfg_p = tdir / f'{uplink}-{role}.json'
                cfg_p.write_text(json.dumps(cfg))
                r = subprocess.run([str(core), '-check', str(cfg_p)], capture_output=True, text=True)
                assert r.returncode == 0, f'{uplink}/{role} core -check failed: {r.stderr}'


def test_share_link():
    with tempfile.TemporaryDirectory() as tmp:
        old_root = cli.ROOT
        cli.ROOT = Path(tmp)
        try:
            d = cli.new_pair('sx2', 'split-xhttp', '193.228.169.173', '149.104.83.93', 30443,
                             [{'entry': 443, 'target': 10443, 'network': 'tcp'}],
                             xhttp_path='/s/deadbeef12345678',
                             download_address='dl.example.com', download_tls_name='cdn.example.com', download_port=8443)
            folder = cli.ROOT / 'tunnels' / 'sx2'
            folder.mkdir(parents=True)
            (folder / 'pair.json').write_text(json.dumps(d))
            uid = '550e8400-e29b-41d4-a716-446655440000'
            link = cli.share_split_xhttp('sx2', uid)
            assert link.startswith(f'vless://{uid}@193.228.169.173:443?')
            q = parse_qs(urlsplit(link).query)
            assert q['type'] == ['xhttp'] and q['path'] == ['/s/deadbeef12345678']
            extra = json.loads(unquote(q['extra'][0]))
            dl = extra['downloadSettings']
            assert dl['address'] == 'dl.example.com' and dl['port'] == 8443
            assert dl['tlsSettings']['serverName'] == 'cdn.example.com'
            assert dl['xhttpSettings']['path'] == '/s/deadbeef12345678'
        finally:
            cli.ROOT = old_root


if __name__ == '__main__':
    test_split_xhttp_bundles_and_core_check()
    test_share_link()
    print('PASS: split-xhttp bundles (reality/h2tls/carrier), core -check, share link, and bench registration')
