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
        stats = cli.traffic_sample(d, dict(IPIngressBytes='1000', IPEgressBytes='500', InvocationID='a'), None, 1)
        stats = cli.traffic_sample(d, dict(IPIngressBytes='1001000', IPEgressBytes='500500', InvocationID='a'), stats, 3)
        assert stats['rx']==4 and stats['tx']==2
        assert cli.traffic_sample(d, dict(IPIngressBytes='0', IPEgressBytes='0', InvocationID='b'), stats, 4)['rx'] is None
        assert cli.traffic_sample(d, {}, stats, 4)['tx'] is None
        cli.install_watch(d)
        assert 'watch-run qa' in (root / cli.watch_unit('qa')).read_text()
        service = root / cli.unit_name('qa')
        service.write_text('[Unit]\n[Service]\n')
        watch = root / cli.watch_unit('qa')
        watch.unlink()
        with patch.object(cli, 'unit_props', return_value={'ActiveState':'inactive'}):
            cli.ensure_monitor(d)
        assert 'IPAccounting=yes' in service.read_text() and watch.name in service.read_text()
        assert 'TT_TRAFFIC_ONLY=1' in watch.read_text()
        run.assert_called_once_with(['systemctl','daemon-reload'])
        run.reset_mock()
        with patch.object(cli, 'unit_props', side_effect=[{'ActiveState':'active'}, {'ActiveState':'inactive'}]):
            cli.ensure_monitor(d)
        run.assert_called_once_with(['systemctl','start',watch.name])
        run.reset_mock()
        cli.install_watch(d)
        assert 'TT_TRAFFIC_ONLY=1' not in watch.read_text()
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
        for replies,step,expected in [([True]*5,0,0),([False]*7,1000000,0),([False]*4+[True]*3,0,1)]:
            run.reset_mock()
            samples=[]
            def props(unit):
                n=len(samples)*step
                return dict(ActiveState='inactive' if len(samples)==len(replies) else 'active',InvocationID='a',IPIngressBytes=str(n),IPEgressBytes=str(n))
            with patch.object(cli,'watch_ports',return_value=[]), patch.object(cli, 'unit_props',side_effect=props), patch.object(cli,'watch_probe',side_effect=replies), patch.object(cli.time,'sleep',side_effect=lambda n:samples.append(cli.json.loads(path.read_text()))),patch.object(cli.time,'monotonic',side_effect=lambda:100+len(samples)*25):
                cli.watch_run(d)
            assert run.call_count==expected and samples[-1]['retries']==0
            if expected:assert samples[2]['analysis']=='reconnect requested' and samples[-1]['ok']
            elif step:assert 'traffic present' in samples[-1]['analysis']
            else:assert 'idle' in samples[-1]['analysis']
        for probe,expected in [(None,0),(True,1)]:
            run.reset_mock()
            samples=[]
            replies=[probe]*4
            with patch.object(cli,'watch_ports',return_value=['tcp:40406']), patch.object(cli,'unit_props',side_effect=props), patch.object(cli,'watch_probe',return_value=probe), patch.object(cli.time,'sleep',side_effect=lambda n:samples.append(cli.json.loads(path.read_text()))):
                cli.watch_run(d)
            assert run.call_count==expected and samples[2]['missing_ports']==['tcp:40406']
    with socket.socket() as good, socket.socket() as bad:
        good.bind(('127.0.0.1',0)); good.listen()
        bad.bind(('127.0.0.1',0))
        a,b = good.getsockname()[1],bad.getsockname()[1]
        pair = dict(d,entry_bind='127.0.0.1',maps=cli.parse_maps(f'{a}={b},{b}={a}'))
        assert cli.watch_ports(pair,True)==[f'tcp:{b}']
        assert cli.watch_ports(pair,False)==[f'tcp:{b}']
        bad.listen()
        assert not cli.watch_ports(pair,True)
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
