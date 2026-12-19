"""Isolated Linux pair smoke + per-direction iperf3. Run via tests/private_matrix.sh only."""
import os, subprocess as sp, json, sys, time, signal
from pathlib import Path
from test_private_networks import sample, cli

assert os.getpid()==1 and not Path('/run/systemd/system').exists(), 'use tests/private_matrix.sh'
root = Path('/run/nettest')
root.mkdir()
source = Path('tunnel-extra.sh').read_text().split("<<'__TUNNEL_EXTRA_PY__'\n",1)[1].rsplit('\n__TUNNEL_EXTRA_PY__',1)[0]
assert source.count("ROOT = Path('/etc/tunnel-extra')")==1
runner = root / 'cli.py'
runner.write_text(source.replace("ROOT = Path('/etc/tunnel-extra')", "ROOT = Path('/run/nettest') / os.environ['END']"))

def call(*args, check=True, timeout=18, **kw):
    proc=sp.run(args, capture_output=True, text=True, timeout=timeout, **kw)
    if check and proc.returncode:
        raise RuntimeError((args[:7],proc.stderr[-220:],proc.stdout[-190:]))
    return proc

def ns(end,*args):
    return ['ip','netns','exec',end,'env','END='+end,*args]

def test(kind):
    r=sample(kind)
    dev,_,_,a,b=cli.private_args(r)
    ends=['iran','abroad']
    for end in ends:
        call('ip','netns','add',end)
    call('ip','link','add','ir', 'type','veth','peer','name','ab')
    files=[]
    if kind=='wireguard':
        for end in ends:
            f=root/end/'priv'; f.parent.mkdir(exist_ok=True); f.write_text(call('wg','genkey').stdout);f.chmod(0o600);files.append(f)
    if kind=='easytier':
        f=root/'secret';f.write_text(os.urandom(24).hex());f.chmod(0o600);r['secret_file']=str(f)
    for i,end in enumerate(ends):
        path=root/end/'networks';path.mkdir(parents=True,exist_ok=True)
        rec=dict(r,side=end)
        if files:rec.update(private_file=str(files[i]),peer_key=call('wg','pubkey',input=files[1-i].read_text()).stdout.strip())
        (path/(r['name']+'.json')).write_text(json.dumps(rec))
        call('ip','link','set',end[:2],'netns',end)
        def ip(*args):return call('ip','-n',end,*args)
        ip('link','set','lo','up');ip('link','set',end[:2],'name','wire');ip('link','set','wire','up')
        ip('addr','add',f'192.0.2.{i+1}/24','dev','wire')
        ip('-6','addr','add',f'2001:db8::{i+1}/64','dev','wire','nodad')
        call(*ns(end,'ethtool','-K','wire','tso','off','gso','off','gro','off'))
    def action(up):
        for end in ends:
            call(*ns(end,'python3',str(runner),'net-up' if up else 'net-down',r['name']))
            assert (call('ip','-n',end,'link','show','dev',dev,check=False).returncode==0)==up
    action(True);action(True)
    for end,target in zip(ends,[b,a]):
        for _ in range(12):
            probe=call(*ns(end,'ping','-I',dev,'-c1','-W1',target),check=False)
            if probe.returncode==0:break
            time.sleep(.25)
        else:raise RuntimeError(('no ping',end,probe.stderr[:100],call('ip','-n',end,'-br','addr','show','dev',dev).stdout))
        payload=r['mtu']-(48 if ':' in target else 28)
        call(*ns(end,'ping','-I',dev,'-M','do','-s',str(payload),'-c2','-i0.2','-W2',target))
    row={'kind':kind,'mtu':r['mtu']}
    for rev in (False,True):
        server=sp.Popen(ns('abroad','iperf3','-s','-B',b,'-1'),stdout=sp.DEVNULL,stderr=sp.DEVNULL)
        try:
            time.sleep(.15)
            client=call(*ns('iran','iperf3','-B',a,'-c',b,'-t','5','-O','1','-J',*(['-R'] if rev else [])),check=False)
            stats=json.loads(client.stdout)
            if 'error' in stats:raise RuntimeError(stats['error'])
            rate=stats['end']['sum_received'];assert rate['bytes']>0 and rate['seconds']>=4.5,rate
            row['down' if rev else 'up']={'Mbps':round(rate['bits_per_second']/1e6,2),'bytes':rate['bytes']}
        finally:
            if server.poll() is None:server.terminate()
            server.wait(timeout=3)
    action(False);action(False);action(True);action(False)
    for end in ends:(root/end/'networks'/(r['name']+'.json')).unlink()
    return row

failed=0
for kind in (sys.argv[1:] or cli.PRIVATE_KINDS):
    try:print(json.dumps(test(kind)),flush=True)
    except Exception as exc:
        failed+=1;print(json.dumps(dict(kind=kind,error=repr(exc)[:440])),flush=True)
    finally:
        call('ip','link','del','ir',check=False)
        for end in ['iran','abroad']:
            for pid in call('ip','netns','pids',end,check=False).stdout.split():
                try:os.kill(int(pid),signal.SIGKILL)
                except ProcessLookupError:pass
            call('ip','netns','del',end,check=False)
        for p in root.glob('*/networks/*'+kind+'.json'):p.unlink()
        for p in root.glob('*/networks/.runtime/*.state'):p.unlink()
sys.exit(bool(failed))
