import sys, tempfile, json
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'src'))
import cli, bench
for item in bench.PROFILES:
    if cli.PROFILES[item['id']].get('raw'):
        assert item.get('raw'), item['id']
with tempfile.TemporaryDirectory() as tmp:
    path = Path(tmp)
    cli.make_certificate(path)
    total = 0
    for name,p in cli.PROFILES.items():
        d = cli.new_pair('qa', name, '192.0.2.1', '192.0.2.2', 30443, cli.parse_maps('8080=80'), carrier='wg' if p['engine']=='spoof' else 'none')
        d['certificate'] = (path/'cert.pem').read_text()
        outputs = set()
        for goal in cli.TUNES:
            d['tune'] = goal
            assert cli.policy_label(d), (name,goal)
            configs = []
            for role in ('server','client'):
                cfg = cli.config_bundle(d, role, path)
                if p['engine'] in ('native','spoof'):
                    cfg = cli.link_commands(d, role)[-1]
                configs.append(cfg)
                total += 1
            outputs.add(json.dumps(configs,sort_keys=True))
        assert len(outputs) == len(cli.TUNES), name
    print('PASS:',len(cli.PROFILES),'profiles,',total,'role configs')
