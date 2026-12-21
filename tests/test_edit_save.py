import io, json, sys, tempfile, subprocess
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'src'))
import cli

with tempfile.TemporaryDirectory() as tmp:
    cli.ROOT = cli.UNITS = Path(tmp)
    name = 'tt-httpsmux'
    folder = cli.ROOT / 'tunnels' / name
    folder.mkdir(parents=True)
    data = cli.new_pair(name, name, '192.0.2.1', '192.0.2.2', 23678,
                        cli.parse_maps('29766=29766,40406=40406,37710=37710', 'both'))
    data.update(role='client', restart_hours=0)
    cli.write(folder/'pair.json', json.dumps(data))
    unit = cli.unit_name(name)
    (cli.UNITS/unit).touch()
    def system(argv, **kw):
        if argv[:2] == ['systemctl', 'stop'] and argv[-1] == unit and kw['timeout'] <= 90:
            raise subprocess.TimeoutExpired(argv, kw['timeout'])
        return subprocess.CompletedProcess(argv, 0, '', '')
    def apply(d,role,staged,binary):
        cli.write(folder/'pair.json', (staged/'pair.json').read_text())
    with patch('builtins.input', side_effect=['3','2','save']), patch.object(cli,'stage_bundle'), \
         patch.object(cli,'_install',side_effect=apply), patch.object(cli,'check_entry_ports'), \
         patch.object(cli,'make_certificate',side_effect=lambda p:(p/'cert.pem').touch()), \
         patch.object(cli,'prerequisites'), patch.object(cli,'root_required'), \
         patch.object(cli.subprocess,'run',side_effect=system), patch.object(cli,'show'), redirect_stdout(io.StringIO()):
        cli.edit_tunnel(name)
    assert cli.load(name) == dict(data, profile='gost-relay-tls', framed_udp=True, certificate='')
print('PASS: edit 3/2/save survives 90s stop, preserves ports, pool and direction')
