import sys, tempfile
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'src'))
import cli, bench

catalog = {p['id']:p for p in bench.PROFILES}
with tempfile.TemporaryDirectory() as tmp:
    folder = Path(tmp)
    cli.make_certificate(folder)
    for name in ['gost-relay-wt', 'gost-relay-h3-masque', 'gost-relay-h3', 'gost-relay-ssh', 'gost-relay-phts', 'gost-relay-h2c', 'gost-relay-mtcp', 'gost-relay-mtls', 'gost-relay-mws', 'gost-relay-mwss', 'gost-relay-ohttp', 'gost-relay-ohttps', 'gost-relay-otls', 'gost-relay-utls', 'anytls', 'snell', 'naive-h2', 'naive-h3', 'ssh-ws', 'masque-udp', 'masque-ip']:
        peer = bench.direction_pair(catalog[name])
        assert peer and bench.direction_pair(catalog[peer]) == name
        for pid, side in ((name, 'iran'), (peer, 'abroad')):
            d = cli.new_pair('test',pid,'192.0.2.1','192.0.2.2',30443,cli.parse_maps('9080=80'))
            d['certificate'] = (folder/'cert.pem').read_text()
            assert cli.side_for(d,'client') == side
            for role in ('server','client'):
                items = cli.watch_bundle(d,role,folder)
                assert {i['engine'] for i in items} == set(bench.profile_engines(catalog[pid])),pid
                assert len(items[-1]['config']['maps']) == 2
                assert items[-1]['config']['mode'] == cli.direction_for(d)
print('extended pairs OK')
