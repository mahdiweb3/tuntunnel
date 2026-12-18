import sys, tempfile, time, socket
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'src'))
import cli

with tempfile.TemporaryDirectory() as tmp:
    root=Path(tmp)
    cli.make_certificate(root)
    for name,p in cli.PROFILES.items():
        d=cli.new_pair('qa',name,'192.0.2.1','192.0.2.2',30555,cli.parse_maps('8080=80'))
        d['certificate']=(root/'cert.pem').read_text()
        for role in ('server','client'):
            items=cli.watch_bundle(d,role,root)
            assert items or p['engine']=='native'
        assert len(d['maps'])==1
    print('Watch bundles:',len(cli.PROFILES))
    d = cli.new_pair('qa', 'tt-tcp', '192.0.2.1', '192.0.2.2', 30555, cli.parse_maps('8080=80'))
    d['role'] = 'client'
    with patch.multiple(cli, ROOT=root, UNITS=root), patch.object(cli, 'run') as run:
        cli.install_watch(d)
        assert 'watch-run qa' in (root / cli.watch_unit('qa')).read_text()
        assert cli.watch_action(d, 2, 0, 0, 5) == (0, 0)
        run.assert_not_called()
        assert cli.watch_action(d, 3, 0, 0, 5) == (1, 125)
        assert cli.watch_action(d, 4, 1, 125, 124) == (1, 125)
        run.assert_called_once_with(['systemctl','--no-block','try-restart',cli.unit_name('qa')])
        assert cli.watch_action(d, 6, 8, 125, 125) == (9, 1925)
        assert cli.watch_action(dict(d, role='server'), 4, 0, 0, 10) == (0, 0)
        assert cli.watch_action(dict(d, role='server'), 5, 0, 0, 10) == (1, 130)
        path = root / 'tunnels' / 'qa' / 'watch.json'
        with patch.object(cli, 'unit_props', return_value={'ActiveState':'active'}):
            for age in (0, 100):
                cli.write(path, cli.json.dumps(dict(checked=int(time.time())-age, ok=True, scope='test')))
                assert cli.watch_status('qa')[0] == (age == 0)
    with socket.socket() as s:
        s.bind(('127.0.0.1', 0))
        s.listen()
        d['maps'][0]['entry'] = s.getsockname()[1]
        try:
            cli.check_entry_ports(d,'client')
        except RuntimeError as exc:
            assert 'already in use' in str(exc)
        else:
            raise AssertionError('busy entry accepted')
    d['maps'] = cli.parse_maps(','.join(f'{i}=80' for i in range(8000,8064)))
    assert len(cli.watch_bundle(d,'client',root)[0]['config']['maps']) == 65
    assert len(d['maps']) == 64
    print('PASS: watchdog thresholds, cooldown, stale state, busy port and full map capacity')
