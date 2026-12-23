import sys, io
from pathlib import Path
from contextlib import redirect_stdout
from unittest.mock import patch
sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'src'))
import cli, bench

scopes = bench.benchmark_scopes()
ids = {key:set(items) for key, (_,items) in scopes.items()}
assert list(ids) == ['all','reverse','direct','sing-box-xray','gost','tuntunnel-core','other']
assert ids['all'] == set(cli.PROFILES) == ids['reverse'] | ids['direct']
assert ids['reverse'].isdisjoint(ids['direct'])
assert sum(map(len,list(ids.values())[3:])) == len(ids['all'])
for p in bench.PROFILES:
    eng = p['engine']
    key = 'sing-box-xray' if eng in ('sing-box', 'xray') else eng if eng in ('gost', 'tuntunnel-core') else 'other'
    assert p['id'] in ids[key] and p['id'] in ids[bench.benchmark_directions(p)[0]]
assert bench.resolve_scope('all','reverse') == bench.resolve_scope('reverse','all') == 'reverse'
try: bench.resolve_scope('direct','reverse')
except ValueError: pass
else: raise AssertionError('mismatched scope')
with patch.object(bench,'input',side_effect=['2','0','3','0','0']), redirect_stdout(io.StringIO()) as output:
    with patch.object(sys,'argv',['bench']): bench.main()
assert output.getvalue().count('Select Benchmark Scope')==3
print('PASS: benchmark categories, pairing, Back')
