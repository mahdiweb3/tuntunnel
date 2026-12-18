import sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'src'))
import bench

a,b = bench.Node('local'),bench.Node('local')
try:
    def row(ip):
        return dict(ip=ip, interface='lo', family='inet', prefix=8, state='UNKNOWN')
    seen=[]
    call=a.call
    def record(op,**kw):
        if op=='latency':
            seen.append(kw['ip'])
            if kw['ip']=='127.0.0.2':return {'ms':[]}
        return call(op,**kw)
    a.call=record
    other=b.call
    def reverse(op,**kw):
        if op=='latency' and kw.get('source')=='127.0.0.2':return {'ms':[]}
        return other(op,**kw)
    b.call=reverse
    ar,br=bench.first_path(a,b,[row('127.0.0.1')],[row('127.0.0.2'),row('127.0.0.3'),row('127.0.0.4')])
    assert br['ip']=='127.0.0.3' and seen==['127.0.0.2','127.0.0.3'],seen
    try:bench.first_path(a,b,[ar],[row('127.0.0.2')])
    except RuntimeError as err:assert 'No working' in str(err)
    else:raise AssertionError('unreachable path accepted')
    assert not a.call('status') and not b.call('status')
finally:
    a.close();b.close()
print('PASS: fallback, stop at first successful echo, exhaustion and cleanup')
