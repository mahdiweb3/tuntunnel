from pathlib import Path
import sys, json
from unittest.mock import patch, Mock
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'src'))
import cli, bench

links = [dict(ifname=name, operstate=state, addr_info=[dict(local=ip, scope='global')])
         for name, state, ip in [('eth0','UP','192.0.2.1'), ('old','DOWN','192.0.2.3'), ('gre1','UNKNOWN','10.0.0.1')]]
with patch.object(cli, 'run', return_value=Mock(stdout=json.dumps(links))), patch.object(cli, 'menu_input', side_effect=['9','2','192.0.2.1']):
    assert cli.choose_iran_network(None) == '10.0.0.1'
    assert cli.choose_iran_network(None) == '192.0.2.1'
rows = [dict(ip=ip, family='inet', state='UP') for ip in ('192.0.2.2','10.0.0.2')]
a = Mock()
a.call.return_value = '10.0.0.1'
with patch('builtins.input', return_value='2'), patch.object(bench, 'show_networks', return_value=rows):
    ar, br = bench.choose_test_network(a, {}, [dict(rows[1], ip='10.0.0.1')], rows)
    assert (ar['ip'], br['ip']) == ('10.0.0.1','10.0.0.2')
print('PASS: network selection, manual IP, down interface excluded, matched peer')


def row(ip, kind='physical/virtual', local=None, remote=None):
    return dict(ip=ip, family='inet6' if ':' in ip else 'inet', state='UP', scope='global',
                kind=kind, outer_local=local, outer_remote=remote)

ir = row('10.77.0.2', 'gre', '1.1.1.1', '8.8.8.8')
ab = row('10.77.0.1', 'gre', '8.8.8.8', '1.1.1.1')
other = dict(ab, outer_remote='9.9.9.9')
public = [row('8.8.8.8'), row('2606:4700:4700::1111')]
assert bench.visible_networks(public + [other, ab, row('172.17.0.1', 'bridge'),
    row('2002:1234::1', 'gre'), row('100.64.0.1')], [ir]) == public + [ab]
assert not bench.visible_networks([ab], [dict(ir, state='DOWN')])
assert bench.match_iran_network(a, ab, [dict(ir, outer_local='9.9.9.9'), ir])[0] == ir
print('PASS: public IPs, reciprocal peers only, empty list stays empty')
