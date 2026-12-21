"""Run with unshare -n python3 tests/test_optimize_system.py"""
import os, sys, tempfile
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'src'))
import cli
assert not os.path.samefile('/proc/self/ns/net','/proc/1/ns/net'), 'Use unshare -n'
with tempfile.TemporaryDirectory() as tmp:
    cli.ROOT=Path(tmp)
    cli.NET_CONF=cli.ROOT/'99-tuntunnel.conf'
    values=set()
    for goal in cli.TUNES:
        plan=cli.network_plan(goal)
        with cli.network_update(goal):
            for k,v in plan.items(): assert cli.read_net(k)==v,k
        values.add(cli.read_net('net.ipv4.tcp_notsent_lowat'))
        assert goal in cli.NET_CONF.read_text()
    assert len(values)==len(cli.TUNES)
    before=cli.NET_CONF.read_bytes()
    plan=cli.network_plan('gaming')
    orig={k:cli.read_net(k) for k in plan}
    try:
        with cli.network_update('gaming'): raise RuntimeError('install failed')
    except RuntimeError as err: assert str(err)=='install failed'
    assert cli.NET_CONF.read_bytes()==before and orig=={k:cli.read_net(k) for k in plan}
    assert (cli.ROOT/'backups/network-original.conf').exists()
    import json, subprocess
    cli.UNITS=cli.ROOT/'units'
    pair=cli.new_pair('qa','tt-tcp','192.0.2.1','192.0.2.2',30555,cli.parse_maps('8080=80','tcp'))
    folder=cli.ROOT/'tunnels/qa'
    cli.make_certificate(cli.ROOT)
    def apply(d,role,stage,binary):
        assert cli.read_net('net.ipv4.tcp_notsent_lowat') == plan['net.ipv4.tcp_notsent_lowat']
        assert d['tune']=='gaming' and d['pool']==64
        cli.write(folder/'pair.json',(stage/'pair.json').read_text())
    for role in ('client','server'):
        cli.write(folder/'pair.json',json.dumps(dict(pair,role=role,pool=64)))
        with patch.object(cli,'stage_bundle'),patch.object(cli,'install',side_effect=apply) as install,patch('builtins.input',side_effect=['gaming','n','gaming','y']):
            cli.optimize_tunnel_wizard('qa');assert not install.called
            cli.optimize_tunnel_wizard('qa');assert install.call_count==1 and cli.load('qa')['role']==role
    with patch.object(cli,'install_manager'),patch.object(cli,'run') as run:
        cli.SELF=Path('/bin/true')
        cli.auto_refresh(hours=3)
        timer=cli.UNITS/'tunnel-extra-refresh.timer'
        assert 'OnActiveSec=3h' in timer.read_text()
        subprocess.run(['systemd-analyze','verify',str(timer),str(timer.with_suffix('.service'))],check=True)
        cli.auto_refresh(off=True); assert not timer.exists()
print('PASS: netns profiles, readback, rollback, both roles, timer')
