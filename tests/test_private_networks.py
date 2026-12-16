import sys, tempfile, os, json
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'src'))
import cli


def sample(kind):
    v6 = kind.startswith('ip6')
    return dict(name='qa-'+kind, carrier=kind, side='iran', link_id=301,
                iran_ip='2001:db8::1' if v6 else '192.0.2.1',
                abroad_ip='2001:db8::2' if v6 else '192.0.2.2',
                subnet='fd91:11::/64' if kind in ('sit','isatap','ip6ip6') else '10.81.0.0/30',
                port=cli.PRIVATE_KINDS[kind][1], mtu=cli.PRIVATE_KINDS[kind][2])


def test_validation():
    for kind in cli.PRIVATE_KINDS:
        rec = sample(kind)
        assert cli.private_args(rec)[1:] == cli.private_args(dict(rec,side='abroad'))[1:3][::-1]+cli.private_args(dict(rec,side='abroad'))[3:][::-1]
        for bad in [dict(side='oops'),dict(abroad_ip=rec['iran_ip']),dict(mtu=9999),dict(subnet='0.0.0.0/0'),dict(link_id=-1),dict(name='../x')]:
            try: cli.private_args(dict(rec, **bad))
            except ValueError: pass
            else: raise AssertionError((kind,bad))
    assert len(cli.PRIVATE_KINDS)==14
    print('PASS validation, endpoint symmetry and 14 network types')


def test_menu():
    import base64, contextlib, io, subprocess
    with tempfile.TemporaryDirectory() as tmp, contextlib.ExitStack() as scope:
        root = Path(tmp)
        key = root / 'test.key'
        cli.write(key, base64.b64encode(os.urandom(32)).decode())
        for attr, value in [('ROOT',root),('UNITS',root),('SELF','/bin/true')]:
            scope.enter_context(patch.object(cli,attr,value))
        for attr in ('root_required','install_manager','all_tunnels','private_link'):
            scope.enter_context(patch.object(cli,attr,return_value=[]))
        scope.enter_context(patch.object(cli,'run',side_effect=lambda cmd,**kw: subprocess.CompletedProcess(cmd,int(cmd[0]=='ip'))))
        for i,kind in enumerate(cli.PRIVATE_KINDS,7):
            rec=sample(kind)
            answers=[str(i),'1',rec['name'],rec['iran_ip'],rec['abroad_ip'],'']
            if kind not in ('sit','ip6ip6','isatap','wireguard','ipip-fou'): answers.append('')
            if rec['port']: answers.append('')
            answers.append('')
            if kind=='wireguard': answers.extend([str(key),base64.b64encode(os.urandom(32)).decode()])
            if kind=='easytier': answers.append(str(key))
            unit=cli.network_unit(rec['name'])
            with contextlib.redirect_stdout(io.StringIO()), patch('builtins.input',side_effect=answers+['y','1','y']):
                cli.create_network_wizard()
                assert [d['carrier'] for d in cli.list_networks()]==[kind],kind
                assert 'net-up '+rec['name'] in unit.read_text()
                if __import__('shutil').which('systemd-analyze'):
                    subprocess.run(['systemd-analyze','verify',str(unit)],check=True,capture_output=True)
                cli.delete_network()
                assert not unit.exists() and not cli.saved_networks()
    print('PASS numeric menu, create/list/delete, mocked systemctl for 14 methods')

if __name__ == '__main__':
    test_validation()
    test_menu()
