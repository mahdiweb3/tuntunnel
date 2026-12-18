import sys, tempfile
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'src'))
import cli

pair=cli.new_pair('qa','tt-tcp','192.0.2.1','192.0.2.2',30555,cli.parse_maps('8080=80','tcp'))
assert cli.bbr_eligible(pair)
for name in ['tt-tun','native-ipip','mkcp-aes','spoof-wg']:
    assert not cli.bbr_eligible(dict(pair,profile=name))
assert not cli.bbr_eligible(dict(pair,cdn='wss://example.org/x'))
assert not cli.is_bbr3(bytes(20)) and not cli.is_bbr3(bytes(52))
assert cli.is_bbr3(bytes(39)+bytes([3])+bytes(12))
with tempfile.TemporaryDirectory() as tmp:
    for key in cli.TUNES:
        d = dict(pair, tune=key)
        with patch.object(cli, 'supported_cc', side_effect=lambda name: name == 'cubic'):
            for role in ('server', 'client'):
                assert cli.make_config(d, role, tmp)['congestion'] == 'cubic'
        with patch.object(cli, 'supported_cc', return_value=False):
            assert 'congestion' not in cli.make_config(d, 'client', tmp)
    with patch.object(cli, 'load', return_value=pair), patch.object(cli, 'choose', return_value='balance-speed') as select, patch.object(cli, 'confirm_tunnel_change', return_value=True), patch.object(cli, 'edit_tunnel') as edit:
        cli.optimize_tunnel_wizard('qa')
        assert set(dict(select.call_args.args[1])) == set(cli.TUNES)
        assert edit.call_args.args[1].tune == 'balance-speed'
print('PASS: integrated profiles, both roles and kernel fallback')
with tempfile.TemporaryDirectory() as tmp, patch.object(cli, 'bbr3_name', return_value='bbr'):
    pair['local_bbr3']=True
    assert 'local_bbr3' not in cli.decode_code(cli.setup_link(pair))
    for role in ['server','client']:
        assert cli.make_config(pair,role,tmp)['congestion']=='bbr'
print('PASS: BBR version, eligibility, local scope, both roles, unsupported guard')

with patch.object(cli,'all_tunnels',return_value=[pair]*8),patch.object(cli.os,'sysconf',side_effect=lambda n: {'SC_PHYS_PAGES':524288,'SC_PAGE_SIZE':4096}[n]):
    assert cli.go_memory_policy(pair)=='Environment=GOMEMLIMIT=128MiB'
    assert cli.go_memory_policy(pair,600)=='Environment=GOMEMLIMIT=900MiB'
    assert cli.go_memory_policy(dict(pair,profile='native-ipip'))==''
print('PASS soft GC targets')
