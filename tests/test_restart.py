import sys, tempfile
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'src'))
import cli

with tempfile.TemporaryDirectory() as tmp:
    root=Path(tmp)
    d=cli.new_pair('retry','tt-tcp','192.0.2.1','192.0.2.2',30555,cli.parse_maps('443=443'))
    with patch.multiple(cli,ROOT=root,UNITS=root,root_required=lambda:None,install_manager=lambda:None,run=lambda *args,**kwargs:None):
        for role,hours in [('server',4),('client',4),('client',0)]:
            d['restart_hours']=hours
            staged=root/'stage'; staged.mkdir()
            cli._install(d,role,staged,'/bin/true')
            text=(root/cli.unit_name('retry')).read_text()
            assert ('RuntimeMaxSec=' in text)==(role=='client' and hours>0),role
            assert 'Restart=always' in text and 'StartLimitIntervalSec=0' in text
print('PASS: listener stays up; only dialer rotates; off and crash recovery')
