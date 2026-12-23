import json, sys, tempfile
from pathlib import Path
from unittest.mock import patch
from types import SimpleNamespace
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'src'))
import cli

with tempfile.TemporaryDirectory() as tmp, patch.object(cli, 'ROOT', Path(tmp)), patch.object(cli, 'UNITS', Path(tmp)), patch.object(cli, 'root_required'), patch.object(cli, 'status_table'):
    folder = cli.ROOT / 'tunnels' / 'qa'
    pair, ips = folder / 'pair.json', folder / 'spoof-ips.txt'
    cli.write(pair, json.dumps(dict(name='qa', profile='spoof-wg', carrier='wg', spoof_ips=['192.0.2.1'])))
    cli.write(ips, '192.0.2.1\n')
    unit = cli.UNITS / cli.unit_name('qa')
    unit.touch()
    with patch.object(cli.subprocess, 'run', return_value=SimpleNamespace(returncode=0)) as run:
        for action in ('stop', 'restart'):
            cli.manage(action, 'qa')
            assert any(c.args[0][1] == action and c.kwargs['timeout'] > 90 for c in run.call_args_list)
        cli.run(['true'])
        assert run.call_args.kwargs['timeout'] == 60
    before = pair.read_bytes(), ips.read_bytes()
    with patch.object(cli.os, 'geteuid', return_value=0), patch.object(cli.shutil, 'which', return_value='systemctl'), patch.object(cli.subprocess, 'run', return_value=SimpleNamespace(returncode=1)):
        for action in (lambda: cli.spoof_ips_cmd('qa','set','192.0.2.2'), lambda: cli.manage('remove','qa')):
            try: action()
            except RuntimeError: pass
            else: raise AssertionError('ignored systemctl failure')
            assert unit.exists() and before == (pair.read_bytes(), ips.read_bytes())
    for value in ('', '::1', '224.0.0.1', '255.255.255.255','0.0.0.0','192.0.2.999'):
        try: cli.parse_spoof_ips(value)
        except ValueError: pass
        else: raise AssertionError(value)
    assert not cli.parse_spoof_tester_output('999.1.1.1 1/1 0%\n192.0.2.1 2/1 0%\n192.0.2.1 1/1 ..%\n192.0.2.1 0/0 0%')
    drop = unit.with_name(unit.name + '.d') / 'guard.conf'
    cli.write(drop, '[Service]')
    cli.write(pair, json.dumps(dict(name='qa', carrier='none')))
    watch = cli.watch_unit('qa')
    stale = cli.UNITS / 'multi-user.target.wants' / watch
    stale.parent.mkdir()
    stale.symlink_to(cli.UNITS/watch)
    config = cli.UNITS / (watch+'.d') / 'extra.conf'
    cli.write(config,'[Service]')
    other = cli.UNITS / cli.watch_unit('qa2')
    other.touch()
    active = {watch,unit.name}
    def system(argv,**kwargs):
        if argv[1]=='stop': active.discard(argv[2])
        if argv[1]=='list-units': return SimpleNamespace(stdout=''.join(u+' loaded active running test\n' for u in active))
        return SimpleNamespace(returncode=0,stdout='')
    with patch.object(cli,'run',side_effect=system):
        cli.manage('remove','qa')
        assert not active and not stale.is_symlink() and not config.exists()
        assert not folder.exists() and not unit.exists() and not drop.exists() and other.exists()
        assert not list(cli.ROOT.glob('backups/qa-*'))
        (cli.UNITS/watch).touch()
        active.add(watch)
        cli.manage('remove','qa')
        assert not active and not (cli.UNITS/watch).exists() and other.exists()
print('PASS: timeouts, failure rollback, removal guard, invalid input')
