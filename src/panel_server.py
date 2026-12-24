# Executed in cli.py's namespace.
import getpass as _panel_getpass
import http.server as _panel_http
import ssl as _panel_ssl
import threading as _panel_threading
import warnings as _panel_warnings


_PANEL_UNIT = 'tunnel-extra-panel@local.service'
_PANEL_COOKIE = '__Host-TunTunnel'
_PANEL_TTL = 30 * 24 * 3600


# One authenticated administrator; _panel_lock serializes job transitions.
_panel_job = None
_panel_tail = b''
_panel_reader = None


def _panel_collect(proc):
    global _panel_tail
    with proc.stdout as pipe:
        while True:
            chunk = pipe.read1(8192)
            if not chunk:
                break
            _panel_tail = (_panel_tail + chunk)[-65536:]
    proc.duration=time.monotonic()-proc.start_clock


def _panel_bench():
    if globals().get('_preview_worker') or not PANEL_B64:
        import bench
        return vars(bench)
    ns = {'__name__': '__bench__', '__file__': str(_self_path())}
    exec(compile(zlib.decompress(base64.b64decode(BENCH_ZLIB_B64)), 'bench.py', 'exec'), ns)
    return ns


_NODE_CLIENT = r"""
import contextlib, hashlib, http.client, json, os, socket, ssl, subprocess, sys, time, secrets, threading
from pathlib import Path

def connect(host,pin,ident,key,join=False):
    ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version=ssl.TLSVersion.TLSv1_2
    ctx.check_hostname=False
    ctx.verify_mode=ssl.CERT_NONE
    conn=http.client.HTTPSConnection(host,context=ctx,timeout=12)
    conn.connect()
    if hashlib.sha256(conn.sock.getpeercert(True)).hexdigest()!=pin:
        raise ValueError('Panel certificate changed')
    conn.request('POST','/node',json.dumps(dict(id=ident,key=key,join=join,managed=True,revision=2)),{} if join else {'Connection':'Upgrade','Upgrade':'tt-node'})
    response=conn.getresponse()
    if response.status==403: raise SystemExit('Invite expired or node revoked')
    if response.status!=(200 if join else 101): raise OSError('Panel busy')
    return conn.sock,response

def install(host,pin,ident,invite):
    if os.getuid(): raise SystemExit('Run as root')
    if not Path('/usr/bin/setpriv').exists():raise SystemExit('util-linux required')
    key=secrets.token_hex(32)
    cfg=[host,pin,ident,key]
    unit=Path('/etc/systemd/system/tuntunnel-node.service')
    home=Path('/etc/tuntunnel-node')
    if unit.exists() and 'ExecStart=/usr/bin/python3 -I /etc/tuntunnel-node/node.py' not in unit.read_text():
        raise SystemExit('Existing unit not managed by TunTunnel')
    if unit.is_symlink():raise SystemExit('Unsafe service file')
    if home.is_symlink() or (home.exists() and (home.stat().st_uid or home.stat().st_mode & 0o022)):
        raise SystemExit('Unsafe node directory')
    sock,res=connect(host,pin,ident,invite,key)
    if not json.loads(res.read())['ok']: raise SystemExit('Join failed')
    if sock:sock.close()
    home.mkdir(mode=0o755,exist_ok=True)
    home.chmod(0o755)
    import base64
    for filename,body,mode in [('manager',base64.b64decode(MANAGER),0o700),('node.py',Path(__file__).read_bytes(),0o644)]:
        temp=home/secrets.token_hex(12)
        temp.write_bytes(body);temp.chmod(mode);temp.replace(home/filename)
    core=Path('/usr/local/lib/tunnel-extra')/('tuntunnel-core-linux-'+{'aarch64':'arm64','x86_64':'amd64'}.get(os.uname().machine,'unknown'))
    if core.is_file() and core.stat().st_uid==0 and not core.stat().st_mode & 0o022:
        dest=home/core.name
        import shutil
        temp=home/secrets.token_hex(12)
        shutil.copyfile(core,temp);temp.chmod(0o755);temp.replace(dest)
    os.umask(0o077)
    temp=home/secrets.token_hex(12)
    temp.write_text(json.dumps(cfg));temp.replace(home/'key')
    unit.write_text('''[Unit]
Description=TunTunnel managed node
After=network-online.target
Wants=network-online.target
[Service]
UMask=0077
RuntimeDirectory=tuntunnel-node
Environment=TMPDIR=/run/tuntunnel-node
ExecStart=/usr/bin/python3 -I /etc/tuntunnel-node/node.py
Restart=always
RestartSec=5
PrivateTmp=yes
NoNewPrivileges=yes
[Install]
WantedBy=multi-user.target
''')
    unit.chmod(0o644)
    for args in (['daemon-reload'],['enable',unit.name],['restart',unit.name]):
        subprocess.run(['systemctl',*args],check=True)

def session(cfg):
    sock,res=connect(*cfg)
    with sock,res:
        sock.settimeout(60)
        stream=res.fp
        while True:
            cmd=stream.readline(32)
            if cmd==b'ping\n':sock.sendall(b'pong\n');continue
            if cmd==b'mesh\n':
                req=stream.readline(131073)
                if not req.endswith(b'\n'):return
                try:
                    p=subprocess.run(['/etc/tuntunnel-node/manager','_mesh_worker'],input=req,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=240)
                    reply=p.stdout if not p.returncode and p.stdout.count(b'\n')==1 else b'{"ok":false}\n'
                except (OSError,subprocess.TimeoutExpired):reply=b'{"ok":false}\n'
                sock.sendall(reply);continue
            if cmd!=b'start\n':return
            import tempfile
            with tempfile.TemporaryDirectory(dir='/run') as scratch, contextlib.ExitStack() as stack:
                os.chown(scratch,65534,65534)
                proc=stack.enter_context(subprocess.Popen(['/usr/bin/setpriv','--reuid=65534','--regid=65534','--clear-groups','--no-new-privs',sys.executable,'-I','-u','-c',AGENT],env=dict(os.environ,HOME='/nonexistent',TMPDIR=scratch),stdin=subprocess.PIPE,stdout=subprocess.PIPE))
                try:
                    sock.settimeout(300)
                    while True:
                        line=stream.readline(67108865)
                        if not line.endswith(b'\n'):return
                        if line==b'end\n':break
                        proc.stdin.write(line);proc.stdin.flush()
                        reply=proc.stdout.readline()
                        if not reply:return
                        sock.sendall(reply)
                finally:
                    proc.stdin.close()
                    try:proc.wait(8)
                    except subprocess.TimeoutExpired:proc.kill()
            sock.settimeout(60)

if len(sys.argv)>1:
    install(*sys.argv[1:],sys.stdin.read(65))
else:
    cfg=json.loads(Path('/etc/tuntunnel-node/key').read_text())
    while True:
        try:session(cfg)
        except (OSError,ValueError,http.client.HTTPException):pass
        time.sleep(3)
"""


import functools as _node_functools

@_node_functools.lru_cache(maxsize=1)
def _node_script():
    manager=Path(__file__).parent.parent/'tunnel-extra.sh' if not PANEL_B64 else _self_path()
    return ('MANAGER='+repr(base64.b64encode(manager.read_bytes()))+'\nAGENT='+repr(_panel_bench()['AGENT'])+'\n'+_NODE_CLIENT).encode()


_node_live={}
_node_managed=set()
_node_current=set()


def _node_relay(handler):
    try:
        size=int(handler.headers.get('Content-Length','0'))
        if not 0<size<1024:raise ValueError
        msg=json.loads(handler.rfile.read(size))
        ident,key,join=msg['id'],msg['key'],msg['join']
        if not re.fullmatch('node-[a-f0-9]{16}',ident) or not re.fullmatch('[0-9a-f]{64}',key):raise ValueError
        if join is not False and not re.fullmatch('[0-9a-f]{64}',join):raise ValueError
    except (KeyError,ValueError,TypeError):return handler._reply(403,'Forbidden')
    handler.close_connection=True
    digest=hashlib.sha256(key.encode()).hexdigest()
    path=ROOT/'panel'/ident
    with _panel_lock():
        rows=_node_rows()
        row=next((r for r in rows if r['id']==ident),None)
        if join:
            if not row or row.get('expires',0)<time.time() or not secrets.compare_digest(row.get('invite',''),digest):return handler._reply(403,'Forbidden')
            if ident in _node_live:
                with contextlib.suppress(OSError):_node_live[ident].shutdown(socket.SHUT_RDWR)
            row.pop('invite');row.pop('expires');row['credential']=hashlib.sha256(join.encode()).hexdigest()
            write(ROOT/'panel'/'nodes.json',json.dumps(rows))
            return handler._reply(200,{})
        if not row or not secrets.compare_digest(row.get('credential',''),digest):return handler._reply(403,'Forbidden')
        if len(_node_live)>=48 or ident in _node_live:return handler._reply(409,'Busy')
        _node_live[ident]=handler.connection
        if msg.get('managed') is True:
            _node_managed.add(ident)
            if msg.get('revision')==2:_node_current.add(ident)
    handler.server.slots.release()
    try:
        with socket.socket(socket.AF_UNIX) as listener:
            path.unlink(missing_ok=True)
            listener.bind(str(path));listener.listen(1);listener.settimeout(8)
            handler.protocol_version='HTTP/1.1'
            handler.send_response_only(101);handler.send_header('Connection','Upgrade');handler.send_header('Upgrade','tt-node');handler.end_headers()
            while True:
                try:local,_=listener.accept()
                except socket.timeout:
                    handler.wfile.write(b'ping\n')
                    if handler.rfile.readline(8)!=b'pong\n':break
                    continue
                with local,local.makefile('rb') as inp:
                    handler.connection.settimeout(300)
                    first=inp.readline(67108865)
                    if first==b'mesh\n':
                        request=inp.readline(131073)
                        if not request.endswith(b'\n'):continue
                        handler.wfile.write(b'mesh\n'+request)
                        reply=handler.rfile.readline(2097153)
                        if not reply.endswith(b'\n'):return
                        local.sendall(reply);handler.connection.settimeout(10);continue
                    if not first:continue
                    handler.wfile.write(b'start\n'+first)
                    local.sendall(handler.rfile.readline(67108865))
                    for line in inp:
                        handler.wfile.write(line)
                        reply=handler.rfile.readline(67108865)
                        if not reply.endswith(b'\n'):return
                        local.sendall(reply)
                    handler.wfile.write(b'end\n')
                    handler.connection.settimeout(10)
    finally:
        path.unlink(missing_ok=True)
        _node_managed.discard(ident)
        _node_current.discard(ident)
        _node_live.pop(ident,None)
        handler.server.slots.acquire()



def _mesh_call(ident,op,data=None):
    if ident not in _node_managed:raise ValueError('نود آفلاین است یا نیاز به ارتقا دارد.')
    with socket.socket(socket.AF_UNIX) as conn:
        conn.settimeout(250 if op!='inventory' else 12)
        conn.connect(str(ROOT/'panel'/ident))
        conn.sendall(b'mesh\n'+json.dumps([op,data or {}]).encode()+b'\n')
        with conn.makefile('rb') as src:reply=json.loads(src.readline(2097153))
    if not reply.get('ok'):raise ValueError('نود درخواست را نپذیرفت. نام، IP، پورت‌ها و تداخل شبکه را بررسی کنید.')
    return reply['result']


def _mesh_list():
    import concurrent.futures
    nodes=_panel_nodes()
    def read(n):
        if n['managed']:
            try:return _mesh_call(n['id'],'inventory')
            except (ValueError,OSError,KeyError,TypeError):pass
        return None
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        live=dict(zip((n['id'] for n in nodes),pool.map(read,nodes)))
    networks=[];tunnels=[];seen=set()
    for a in nodes:
        inv=live[a['id']]
        if not inv:continue
        for r in inv['nets']:
            key=(a['id'],r['name'])
            if key in seen:continue
            matches=[(b,q) for b in nodes if b!=a for q in (live[b['id']] or {}).get('nets',[])
                     if r['local']==q['remote'] and r['remote']==q['local'] and r['peer']==q['ip'] and r['ip']==q['peer']
                     and r['kind']==q['kind'] and r['subnet']==q['subnet'] and r.get('link_id')==q.get('link_id')
                     and r.get('vxlan_port')==q.get('vxlan_port') and r.get('mtu')==q.get('mtu')]
            b,q=matches[0] if len(matches)==1 else (None,None)
            if b:seen.add((b['id'],q['name']))
            editable=bool(q and r['managed'] and q['managed'] and r['name']==q['name'])
            item=dict(r,left=a['id'],right=b['id'] if b else '',editable=editable,active=bool(q and q['active'] and r['active']))
            item['ref']=hashlib.sha256(json.dumps(item,sort_keys=True).encode()).hexdigest()
            networks.append(item)
        if a['side']=='iran':
            for r in inv['tunnels']:
                for b in nodes:
                    if b['side']=='abroad' and r in (live[b['id']] or {}).get('tunnels',[]):
                        tunnels.append(dict(r,left=a['id'],right=b['id']))
    return dict(networks=networks,tunnels=tunnels,offline=[n['id'] for n in nodes if not live[n['id']]],
                ips={i:v['ips'] for i,v in live.items() if v})


def _mesh_manage(action,d):
    if _panel_job and _panel_job.poll() is None:raise ValueError('ابتدا بنچمارک را متوقف کنید.')
    if not isinstance(d,dict) or not all(isinstance(v,(str,int)) for v in d.values()):raise ValueError('ورودی نامعتبر است.')
    view=_mesh_list()
    if action=='mesh':return view
    nodes={r['id']:r for r in _panel_nodes() if r['id'] in view['ips']}
    ref=d.pop('ref','')
    old=next((r for r in view['networks'] if r['ref']==ref and r['editable']),None)
    if ref and not old:raise ValueError('وضعیت شبکه تغییر کرده است. فهرست را تازه کنید.')
    if action!='meshdelete':
        left,right=d.pop('left',''),d.pop('right','')
        if left==right or left not in nodes or right not in nodes:raise ValueError('دو نود آنلاین متفاوت انتخاب کنید.')
        a,b=nodes[left],nodes[right]
    if action=='meshtunnel':
        if not a['current'] or not b['current']:raise ValueError('ابتدا هر دو نود را ارتقا دهید.')
        if a['side']!='iran' or b['side']!='abroad':raise ValueError('یک سرور ایران و یک سرور خارج انتخاب کنید.')
        path=next((r for r in view['networks'] if r['ref']==d.get('path') and r['active'] and {left,right}=={r['left'],r['right']}),None)
        if d.pop('path','') and not path:raise ValueError('مسیر خصوصی فعال نیست.')
        x,y=(a['host'],b['host']) if not path else ((path['ip'],path['peer']) if path['left']==left else (path['peer'],path['ip']))
        d.update(iran_ip=x,abroad_ip=y)
        name=_po_name(d['name'])
        for i,ip in ((left,x),(right,y)):_mesh_call(i,'checktunnel',dict(name=name,ip=ip))
        link=_mesh_call(left,'create',d)
        try:
            if not re.fullmatch(r'tuntunnel://[A-Za-z0-9_-]{1,65536}',link):raise ValueError()
            body=link.split('://')[1]
            pair=_po_pair(json.loads(base64.urlsafe_b64decode(body+'='*(-len(body)%4))))
            expected=dict(name=name,iran_ip=x,abroad_ip=y,profile=d['profile'],port=d['port'],maps=parse_maps(d['maps'],d['network']),direction=profile_direction(d['profile']))
            if any(pair[k]!=v for k,v in expected.items()) or (pair.get('cdn') or '')!=(d.get('cdn') or ''):raise ValueError()
            _mesh_call(right,'join',dict(link=link))
        except (OSError,ValueError) as exc:
            try:
                other=_mesh_call(right,'inventory')
                if any(t['name']==name for t in other['tunnels']):raise RuntimeError()
                _mesh_call(left,'undo',dict(name=name,link=link))
            except Exception:raise ValueError('وضعیت دو سمت قطعی نیست؛ قبل از تکرار، هر دو نود را بررسی کنید.') from None
            raise ValueError('نصب سمت خارج ناموفق بود؛ تغییر سمت ایران برگشت.') from exc
        return {'text':'تانل روی هر دو نود ساخته شد.'}
    fields=set('name kind subnet link_id vxlan_port local remote'.split())
    def endpoints(i,j,cfg):
        row={k:cfg[k] for k in fields}
        if row['kind'] in PRIVATE_KINDS:row['mtu']=cfg['mtu']
        name=_po_name(row['name'])
        if row['kind']=='easytier':
            path=ROOT/'panel'/('et-'+'-'.join(sorted((i,j)))+'-'+name)
            if not path.exists():write(path,secrets.token_hex(32))
            row['secret']=path.read_text()
        other=dict(row,local=row['remote'],remote=row['local'])
        if row['kind']=='wireguard':
            for target,peer in ((row,j),(other,i)):
                key=_mesh_call(peer,'wgpublic',dict(name=name))
                if not re.fullmatch('[A-Za-z0-9+/]{43}=',key):raise ValueError('کلید عمومی نامعتبر است.')
                target['peer_key']=key
        return [(i,row),(j,other)]
    before=endpoints(old['left'],old['right'],old) if old else []
    after=[]
    if action=='meshdelete':
        if not before or d:raise ValueError('شبکه را انتخاب کنید.')
    else:
        if set(d)!=fields|({'mtu'} if d.get('kind') in PRIVATE_KINDS else set()):raise ValueError('مشخصات شبکه ناقص است.')
        for k,i in [('local',left),('remote',right)]:
            if d[k] not in view['ips'][i]:raise ValueError('آدرس انتخاب‌شده روی نود تنظیم نشده است.')
        if not a['current'] or not b['current']:raise ValueError('ابتدا هر دو نود را ارتقا دهید.')
        after=endpoints(left,right,d)
        for i,cfg in after:_mesh_call(i,'checknet',cfg)
    if before==after:return {'text':'تغییری ثبت نشده است.'}
    undo=[]
    try:
        for op,back,rows in [('dropnet','putnet',before),('putnet','dropnet',after)]:
            for i,cfg in rows:
                _mesh_call(i,op,cfg);undo.append((i,back,cfg))
    except (ValueError,OSError) as exc:
        incomplete=isinstance(exc,OSError)
        for args in reversed(undo):
            try:_mesh_call(*args)
            except Exception:incomplete=True
        if incomplete:raise ValueError('ارتباط یا بازگردانی ناقص بود؛ وضعیت دو سمت را بررسی کنید.') from None
        raise ValueError('تغییر انجام نشد. نام، زیرشبکه، شناسه و وابستگی تانل‌ها را بررسی کنید.') from exc
    return {'text':'شبکه روی هر دو نود حذف شد.' if not after else 'شبکه روی هر دو نود ذخیره شد.'}


def _node_rows():
    file = ROOT/'panel'/'nodes.json'
    return json.loads(file.read_text()) if file.exists() else []


def _panel_nodes():
    return [dict(id=r['id'],alias=r['alias'],side=r['side'],host=r['host'],
                 ready=r['id'] in _node_live,managed=r['id'] in _node_managed,current=r['id'] in _node_current,paired=bool(r.get('credential'))) for r in _node_rows()]


def _panel_register(action,d):
    folder = ROOT/'panel'
    rows = _node_rows()
    if action == 'forgetnode':
        conn=_node_live.get(d.get('id'))
        if conn:
            with contextlib.suppress(OSError):conn.shutdown(socket.SHUT_RDWR)
            (folder/d['id']).unlink(missing_ok=True)
        rows = [r for r in rows if r['id'] != d.get('id')]
        write(folder/'nodes.json',json.dumps(rows))
        return {'text':'دسترسی نود لغو شد.'}
    current=next((r for r in rows if r['id']==d.get('id')),None)
    if action in ('renamenode','invite') and not current:
        raise ValueError('سرور پیدا نشد.')
    if action in ('renamenode','savenode'):
        alias=d.get('alias')
        if not isinstance(alias,str) or not re.fullmatch(r'[\w .‌-]{1,48}',alias.strip()):
            raise ValueError('نام سرور را وارد کنید.')
        alias=alias.strip()
        if any(r['alias']==alias and (action=='savenode' or r is not current) for r in rows):
            raise ValueError('نام سرور تکراری است.')
        if action=='renamenode':
            current['alias']=alias
            write(folder/'nodes.json',json.dumps(rows))
            return {'text':'نام سرور تغییر کرد.'}
        if set(d)!={'alias','side','host'} or d['side'] not in ('iran','abroad') or not isinstance(d['host'],str):
            raise ValueError('موقعیت و IP را بررسی کنید.')
        try:
            ip=ipaddress.ip_address(d['host'].strip())
            if ip.is_multicast or ip.is_loopback or ip.is_link_local or ip.is_unspecified or '%' in str(ip):raise ValueError
        except ValueError:raise ValueError('آدرس IP معتبر نیست.')
        if any(r['host']==str(ip) for r in rows):raise ValueError('این IP قبلاً ثبت شده است.')
        current=dict(id='node-'+secrets.token_hex(8),alias=alias,host=str(ip),side=d['side'])
        rows.append(current)
    elif set(d)!={'id'} or current['id'] in _node_current:
        raise ValueError('نود متصل است.')
    cfg=_panel_auth()
    host=f"{cfg['bind']}:{cfg['port']}"
    key=secrets.token_hex(32)
    cert=_panel_ssl.PEM_cert_to_DER_cert((folder/'cert.pem').read_text())
    pin=hashlib.sha256(cert).hexdigest()
    checksum=hashlib.sha256(_node_script()).hexdigest()
    current.update(invite=hashlib.sha256(key.encode()).hexdigest(),expires=time.time()+900)
    write(folder/'nodes.json',json.dumps(rows))
    cmd=f'''(set -e; umask 077; f=$(mktemp /etc/.tuntunnel-node.XXXXXXXX); trap 'rm -f "$f"' EXIT; curl -qfkSs https://{host}/node.py -o "$f"; printf "%s  %s\\n" {checksum} "$f" | sha256sum -c -; printf %s {key} | /usr/bin/python3 -I "$f" {host} {pin} {current["id"]})'''
    return dict(command=cmd,node=current['id'])


def _panel_pair(d,bench):
    if set(d)!={'iran_node','abroad_node','scope','objective','concurrency'}:
        raise ValueError('دو سرور را انتخاب کنید.')
    nodes=_node_rows()
    args=['bench','--role','abroad','--yes']
    for side in ('iran','abroad'):
        row=next((r for r in nodes if r['id']==d[side+'_node'] and r['side']==side),None)
        if not row or not (ROOT/'panel'/row['id']).is_socket():raise ValueError('سرور انتخابی در این سمت ثبت نشده است.')
        bench['PANEL_NODES'][side]=str(ROOT/'panel'/row['id'])
        args.extend(['--a-ip' if side=='iran' else '--b-ip',row['host']])
    n=d['concurrency']
    if type(n) is not int or not 1<=n<=100 or d['objective'] not in bench['OBJECTIVES']:
        raise ValueError('تنظیمات بنچمارک معتبر نیست.')
    if d['scope']=='quick':
        args+=['--profiles','tt-tcp,tt-reverse-tcp','--rounds','1','--seconds','5','--streams','1']
    elif d['scope'] in bench['benchmark_scopes']():args+=['--scope',d['scope']]
    else:raise ValueError('محدودهٔ آزمون معتبر نیست.')
    return args+['--objective',d['objective'],'--concurrency',str(n),'--output',str(ROOT/'panel'/'last-pair.json')]


def _panel_args(d, bench):
    if 'iran_node' in d:return _panel_pair(d,bench)
    if set(d) != {'role','scope','objective','concurrency','iran_host','pair_key'}:
        raise ValueError('Invalid benchmark fields.')
    if not all(isinstance(d[k], str) for k in d if k != 'concurrency'):
        raise ValueError('Invalid selection.')
    n = d['concurrency']
    if (d['scope'] not in bench['benchmark_scopes']() or d['objective'] not in bench['OBJECTIVES']
            or type(n) is not int or not 1 <= n <= 100 or d['role'] not in ('iran','abroad')):
        raise ValueError('Invalid benchmark settings.')
    args = ['bench','--scope',d['scope'],'--role',d['role']]
    if d['role'] == 'abroad':
        if not re.fullmatch(r'[a-zA-Z0-9:][a-zA-Z0-9.:-]{0,252}',d['iran_host']):
            raise ValueError('Invalid Iran host.')
        if not re.fullmatch(r'[A-Za-z0-9_-]{86}(?:,[0-9a-fA-F:]{2,45}){0,16}',d['pair_key']):
            raise ValueError('Invalid pairing key.')
        args += ['--iran-host='+d['iran_host'],'--pair-key='+d['pair_key'],'--yes',
                 '--objective',d['objective'],'--concurrency',str(n)]
    return args


def panel_worker():
    from io import StringIO
    action, data = json.loads(sys.stdin.readline())
    if action == 'benchmark':
        if 'iran_node' in data:
            os.environ['TT_REPORT_DIR']=str(ROOT/'panel'/'pair-reports')
        bench = _panel_bench()
        sys.argv = _panel_args(data, bench)
        os.environ['TE_SUBPROCESS'] = '1'
        try:
            with tempfile.TemporaryDirectory(prefix='tt-panel-') as tmp:
                os.environ['TT_QUICK_DIR'] = tmp
                sys.exit(bench['main']())
        except KeyboardInterrupt:
            sys.exit(130)
        except (RuntimeError, ValueError, OSError) as exc:
            print('Benchmark failed:', str(exc)[:300])
            sys.exit(1)
    try:
        with contextlib.redirect_stdout(StringIO()):
            result = panel_op(action, data)
        print(json.dumps(result))
    except ValueError as exc:
        print(json.dumps({'error':str(exc)}))


def panel_dispatch(action, data):
    global _panel_job, _panel_reader, _panel_tail
    job = _panel_job
    running = job is not None and job.poll() is None
    if action in ('cancel','progress'):
        if running and action == 'cancel':
            import signal
            try:
                os.killpg(job.pid, signal.SIGINT)
                job.wait(timeout=6)
            except subprocess.TimeoutExpired:
                os.killpg(job.pid, signal.SIGKILL)
                job.wait()
            except ProcessLookupError:
                pass
            running = False
        text = re.sub(r'\x1b\[[0-9;?]*[A-Za-z]', '', _panel_tail.decode(errors='replace'))
        if job is not None and not running:
            text = re.sub(r'One-Use Key[^\n]*', '', text) + f'\nExit: {job.returncode}'
        saved=ROOT/'panel'/'last-pair.json'
        summary=None
        code=job.returncode if job and not running else None
        if not running and code in (None,0,2) and saved.exists() and (not job or saved.stat().st_mtime_ns>=job.started_ns):
            report=json.loads(saved.read_text())
            summary=dict(iran=report['a']['chosen']['ip'],abroad=report['b']['chosen']['ip'],time=report['created_utc'],ranking=report['ranking'][:5])
        board=None
        with contextlib.suppress(OSError,ValueError):
            board=json.loads((ROOT/'panel'/'live.json').read_text())
        if not job and board and (not summary or (ROOT/'panel'/'live.json').stat().st_mtime_ns>saved.stat().st_mtime_ns):
            summary=None
        error='اجرای قبلی ناتمام ماند.' if board and not job and not summary else ''
        if job and not running and code!=0:
            error=('آزمون لغو شد.' if code in (-9,-2,130) else 'هیچ مسیر قابل اندازه‌گیری نبود.' if code==2 else
                   'دسترسی ابزار محدود است؛ نود را ارتقا دهید.' if 'Permission denied' in text else
                   'روی هر دو نود iperf3 با پشتیبانی دوطرفه لازم است.' if 'iperf3: Not Installed' in text else
                   'آزمون متوقف شد. اتصال نودها و گزارش اجرا را بررسی کنید.')
        return dict(text=text,running=running,last=summary,board=board,error=error,elapsed=int((time.monotonic()-job.start_clock) if running else getattr(job,'duration',0)))
    if running and action not in ('state','logs','report','latest'):
        raise ValueError('Stop the current benchmark first.')
    if action in ('invite','forgetnode','savenode','renamenode'):
        return _panel_register(action,data)
    if action not in ('state','logs','link','latest','report','benchmark','update','network','delnetwork','create','join','delete','start','stop','restart','edit'):
        raise ValueError('Unknown action.')
    cmd = globals().get('_preview_worker') or [str(_self_path()), '_panel_worker']
    payload = (json.dumps([action,data])+'\n').encode()
    if action == 'benchmark':
        _panel_args(data, _panel_bench())
        if _panel_reader:
            _panel_reader.join(timeout=1)
            if _panel_reader.is_alive():
                raise ValueError('Previous test still closing.')
        _panel_tail = b''
        live=ROOT/'panel'/'live.json'
        live.unlink(missing_ok=True)
        started_ns=time.time_ns()
        job = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                               stderr=subprocess.STDOUT, start_new_session=True,
                               env=dict(os.environ, PYTHONUNBUFFERED='1',TT_PANEL_LIVE=str(live),TT_REPORT_DIR=str(live.parent/'pair-reports'),TMPDIR=str(live.parent)))
        job.started_ns=started_ns;job.start_clock=time.monotonic()
        _panel_job = job
        _panel_reader = _panel_threading.Thread(target=_panel_collect, args=(job,), daemon=True)
        _panel_reader.start()
        job.stdin.write(payload)
        job.stdin.close()
        return dict(text='Started', running=True)
    proc = subprocess.run(cmd, input=payload, capture_output=True, timeout=360)
    if proc.returncode:
        raise ValueError('Operation failed. Check the CLI.')
    result = json.loads(proc.stdout)
    if 'error' in result:
        raise ValueError(result['error'])
    if action == 'update' and result.get('text','').startswith('Updated.'):
        run(['systemctl', '--no-block', 'restart', _PANEL_UNIT])
    if action == 'state':
        result['scopes'] = [dict(id=k,label=v[0],count=len(v[1]))
                            for k,v in _panel_bench()['benchmark_scopes']().items()]
    return result



def _panel_hash(password, salt):
    return hashlib.pbkdf2_hmac('sha256', password.encode(), bytes.fromhex(salt), 600000).hex()


def _panel_save(username, password, port, bind='127.0.0.1'):
    if not isinstance(password, str) or not 12 <= len(password) <= 256 or not password.strip():
        raise ValueError('Use a password of 12 to 256 characters.')
    salt = secrets.token_hex(16)
    write(ROOT / 'panel' / 'auth.json', json.dumps(dict(
        username=username, bind=bind, salt=salt, digest=_panel_hash(password, salt), port=port)))


def _panel_password():
    with _panel_warnings.catch_warnings():
        _panel_warnings.simplefilter('error', _panel_getpass.GetPassWarning)
        try:
            password = _panel_getpass.getpass('New panel password (12–256 characters): ')
            if password != _panel_getpass.getpass('Confirm password: '):
                raise ValueError('Passwords do not match.')
            return password
        except _panel_getpass.GetPassWarning:
            raise RuntimeError('A terminal with hidden input is required.') from None


def _panel_credentials():
    if not sys.stdin.isatty():
        raise RuntimeError('Run tuntunnel panel setup in a terminal.')
    username = input('Panel username: ').strip()
    if not re.fullmatch(r'[a-zA-Z0-9_.-]{1,64}', username):
        raise ValueError('Use 1–64 letters, digits, dots, dashes or underscores.')
    return username, _panel_password()


def _panel_auth():
    path = ROOT / 'panel' / 'auth.json'
    if not path.is_file():
        raise RuntimeError('Panel not configured. Run tuntunnel panel setup.')
    return json.loads(path.read_text())


@contextlib.contextmanager
def _panel_lock():
    fd = os.open(ROOT / 'panel', os.O_DIRECTORY | os.O_RDONLY)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)


def _panel_traffic(names):
    units = {unit_name(n):n for n in names if re.fullmatch('[a-z0-9][a-z0-9_-]{0,19}', n)}
    if not units:
        return {}
    fields = 'Id,InvocationID,ActiveState,IPIngressBytes,IPEgressBytes'
    text = run(['systemctl','show','-p',fields,*units],check=False,timeout=4).stdout
    out = {}
    for block in text.strip().split('\n\n'):
        row = dict(line.split('=',1) for line in block.splitlines() if '=' in line)
        name = units.get(row.get('Id'))
        if not name or row.get('ActiveState')!='active' or not row.get('InvocationID'):
            continue
        values = [row.get(k,'') for k in ('IPIngressBytes','IPEgressBytes')]
        if all(v.isdigit() and int(v)<2**64-1 for v in values):
            out[name] = [row['InvocationID'], *values]
    return out


class _PanelHandler(_panel_http.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _reply(self, code, data=None, cookie=None):
        html = data is None
        payload = PANEL_HTML.encode() if html else json.dumps(
            {'ok': True, 'data': data} if code == 200 else {'ok': False, 'error': data}).encode()
        self.send_response_only(code)
        self.send_header('Content-Type', ('text/html' if html else 'application/json') + '; charset=utf-8')
        self.send_header('Content-Length', str(len(payload)))
        self.send_header('Cache-Control', 'no-store')
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.send_header('Referrer-Policy', 'no-referrer')
        self.send_header('Content-Security-Policy',
                         "default-src 'none'; script-src 'unsafe-inline'; script-src-attr 'none'; "
                         "style-src 'unsafe-inline'; connect-src 'self'; img-src data:; font-src data:; "
                         "base-uri 'none'; frame-ancestors 'none'; form-action 'none'")
        if cookie is not None:
            self.send_header('Set-Cookie', f'{_PANEL_COOKIE}={cookie}; Path=/; Secure; HttpOnly; '
                             'SameSite=Strict' + ('' if cookie and not getattr(self,'remember',True) else f'; Max-Age={_PANEL_TTL if cookie else 0}'))
        self.end_headers()
        self.wfile.write(payload)

    def send_error(self, code, *args):
        self._reply(code, 'Invalid request.')

    def do_GET(self):
        assert isinstance(self.server, _PanelServer)
        if self.path=='/node.py':
            payload=_node_script()
            self.send_response_only(200);self.send_header('Content-Type','application/octet-stream')
            self.send_header('Content-Length',str(len(payload)));self.end_headers();self.wfile.write(payload);return
        if self.path != '/' or self.headers.get_all('Host') != [self.server.host]:
            return self._reply(404, 'Not found.')
        self._reply(200)

    def do_POST(self):
        assert isinstance(self.server, _PanelServer)
        if self.path=='/node':return _node_relay(self)
        if self.path != '/api':
            return self._reply(404, 'Not found.')
        try:
            length, = self.headers.get_all('Content-Length', [])
            if ('Transfer-Encoding' in self.headers or not 0 < int(length) <= 1048576 or
                    self.headers.get_content_type() != 'application/json'):
                raise ValueError
            raw = self.rfile.read(int(length))
            if len(raw) != int(length):
                raise ValueError
            data = json.loads(raw.decode())
            if not isinstance(data, dict) or not isinstance(data.get('action'), str):
                raise ValueError
        except (ValueError, RecursionError):
            return self._reply(400, 'Invalid JSON request.')
        if (self.headers.get_all('Host') != [self.server.host] or
                self.headers.get_all('Origin') != ['https://' + self.server.host] or
                self.headers.get_all('X-TunTunnel') != ['1']):
            return self._reply(403, 'Forbidden.')
        try:
            result = self._api(data.pop('action'), data)
        except UnicodeError:
            return self._reply(400, 'Invalid encoding.')
        except ValueError as exc:
            return self._reply(400, str(exc))
        except Exception:
            return self._reply(500, 'Operation failed.')
        self._reply(*result)

    def _api(self, action, data):
        srv = self.server
        assert isinstance(srv, _PanelServer)
        token = next((v.split('=', 1)[1] for v in map(str.strip, self.headers.get('Cookie', '').split(';'))
                      if v.startswith(_PANEL_COOKIE + '=')), '')
        # ponytail: one admin. Serialize config changes with CLI password resets.
        with _panel_lock():
            cfg = _panel_auth()
            now = time.time()
            sessions = ROOT / 'panel' / 'sessions.json'
            saved = json.loads(sessions.read_text()) if sessions.exists() else {}
            srv.sessions = {k:v for k,v in saved.items() if v[0] > now and v[1] == cfg['salt']}
            sid = hashlib.sha256(token.encode()).hexdigest()
            if action != 'login' and sid not in srv.sessions:
                return 401, 'Sign in required.'
            if action == 'logout':
                del srv.sessions[sid]
                write(sessions, json.dumps(srv.sessions))
                return 200, {}, ''
            if action in ('password', 'login'):
                srv.failures = [t for t in srv.failures if now - t < 60]
                if len(srv.failures) >= 5:
                    return 429, 'Too many attempts. Try again in one minute.'
                password = data.get('password' if action == 'login' else 'current')
                if (not isinstance(password, str) or len(password) > 256 or
                        not secrets.compare_digest(_panel_hash(password, cfg['salt']), cfg['digest']) or
                        (action == 'login' and data.get('username') != cfg['username'])):
                    srv.failures.append(now)
                    return 401, 'Invalid credentials.'
                srv.failures.clear()
                if action == 'password':
                    _panel_save(cfg['username'], data.get('password'), cfg['port'], cfg['bind'])
                    srv.sessions.clear()
                    write(sessions, '{}')
                    return 200, {}, ''
                if len(srv.sessions) >= 32:
                    del srv.sessions[next(iter(srv.sessions))]
                token = secrets.token_urlsafe(32)
                self.remember = data.get('remember',True) is True
                srv.sessions[hashlib.sha256(token.encode()).hexdigest()] = (now + (_PANEL_TTL if self.remember else 43200), cfg['salt'])
                write(sessions, json.dumps(srv.sessions))
                return 200, {'username': cfg['username']}, token
            if action == 'traffic':
                counters = _panel_traffic(srv.tunnel_names)
                return 200, dict(at=time.monotonic(), counters=counters)
            if action in ('mesh','meshnet','meshdelete','meshtunnel'):
                try:return 200,_mesh_manage(action,data)
                except OSError:raise ValueError('ارتباط با نود قطع شد؛ وضعیت را تازه کنید.')
            if action=='nodes':return 200,_panel_nodes()
            result = panel_dispatch(action, data)
            if action == 'state':
                result['privateKinds'] = PRIVATE_KINDS
                result['v6Inside'] = V6_INSIDE
                result['nodes'] = _panel_nodes()
                srv.tunnel_names = [r['name'] for r in result.get('tunnels', [])]
                result['username'] = cfg['username']
            return 200, result


class _PanelServer(_panel_http.ThreadingHTTPServer):
    def __init__(self, port, tls, bind):
        super().__init__((bind, port), _PanelHandler)
        self.host = bind + ':' + str(self.server_port)
        self.tls = tls
        self.slots = _panel_threading.BoundedSemaphore(16)
        self.tunnel_names = []
        self.sessions = {}
        self.failures = []

    def process_request(self, request, address):
        if self.slots.acquire(blocking=False):
            super().process_request(request, address)
        else:
            request.close()

    def process_request_thread(self, request, address):
        try:
            request.settimeout(10)
            with self.tls.wrap_socket(request, server_side=True) as stream:
                self.finish_request(stream, address)
        except OSError:
            pass
        finally:
            request.close()
            self.slots.release()

    def handle_error(self, *args):
        pass


def _panel_server():
    folder = ROOT / 'panel'
    tls = _panel_ssl.SSLContext(_panel_ssl.PROTOCOL_TLS_SERVER)
    tls.minimum_version = _panel_ssl.TLSVersion.TLSv1_2
    tls.load_cert_chain(str(folder / 'cert.pem'), str(folder / 'key.pem'))
    cfg = _panel_auth()
    return _PanelServer(cfg['port'], tls, cfg['bind'])


def _panel_display():
    cfg = _panel_auth()
    port, bind = cfg['port'], cfg['bind']
    cert = _panel_ssl.PEM_cert_to_DER_cert((ROOT / 'panel' / 'cert.pem').read_text())
    print(f'TunTunnel panel: https://{bind}:{port}/')
    if bind == '127.0.0.1':
        print(f'Remote access: ssh -N -L 127.0.0.1:{port}:127.0.0.1:{port} user@SERVER')
    print('Verify self-signed certificate SHA-256:', hashlib.sha256(cert).hexdigest().upper())


def _panel_setup(unit):
    folder = ROOT / 'panel'
    if folder.exists() or unit.exists() or unit.is_symlink():
        raise RuntimeError('Panel already exists. Use tuntunnel panel password or remove.')
    username, password = _panel_credentials()
    bind = '127.0.0.1'
    if sys.stdin.isatty() and sys.stdout.isatty():
        print('Local SSH access is safest. Other IPs expose admin access; restrict the firewall first.')
        value = input('Panel IPv4 address [127.0.0.1]: ').strip()
        if value:
            bind = str(ipaddress.IPv4Address(value))
            if bind != '127.0.0.1' and (bind not in local_ips() or ipaddress.ip_address(bind).is_unspecified):
                raise ValueError('Choose an assigned interface IP.')
    with socket.socket() as probe:
        try:
            probe.bind((bind, 8443))
        except OSError:
            probe.bind((bind, 0))
        port = probe.getsockname()[1]
    folder.mkdir(mode=0o700, parents=True)
    try:
        prerequisites()
        _panel_save(username, password, port, bind)
        run(['openssl', 'req', '-x509', '-newkey', 'rsa:3072', '-nodes', '-sha256', '-days', '825',
             '-subj', f'/CN={bind}', '-addext', f'subjectAltName=IP:{bind}',
             '-addext', 'basicConstraints=critical,CA:FALSE',
             '-keyout', folder / 'key.pem', '-out', folder / 'cert.pem'])
        (folder / 'key.pem').chmod(0o600)
        if os.environ.get('TE_SOURCE') and _self_path() != SELF:
            install_manager()
        if not os.access(SELF, os.X_OK):
            raise RuntimeError('Install TunTunnel first.')
        write(unit, f"""[Unit]
Description=TunTunnel HTTPS panel
After=network-online.target
Wants=network-online.target

[Service]
Type=notify
NotifyAccess=all
ExecStart={SELF} panel serve
Restart=always
RestartSec=5
UMask=0077
LimitCORE=0
StandardOutput=null
StandardError=null

[Install]
WantedBy=multi-user.target
""", 0o644)
        run(['systemctl', 'daemon-reload'])
        run(['systemctl', 'enable', '--now', unit.name])
    except BaseException:
        installed = unit.exists()
        if installed:
            try:
                run(['systemctl', 'disable', '--now', unit.name])
            except Exception as exc:
                raise RuntimeError('Panel rollback incomplete. Run tuntunnel panel remove.') from exc
            unit.unlink()
        shutil.rmtree(folder)
        if installed:
            run(['systemctl', 'daemon-reload'])
        raise


def panel_main(command):
    root_required()
    unit = UNITS / _PANEL_UNIT
    folder = ROOT / 'panel'
    if command == 'serve':
        with _panel_server() as server:
            notify = os.environ.pop('NOTIFY_SOCKET', None)
            if notify:
                with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as sock:
                    address = '\0' + notify[1:] if notify.startswith('@') else notify
                    sock.sendto(b'READY=1', address)
            server.serve_forever()
        return
    if command == 'setup':
        _panel_setup(unit)
    elif command == 'password':
        _panel_auth()
        password = _panel_password()
        with _panel_lock():
            cfg = _panel_auth()
            _panel_save(cfg['username'], password, cfg['port'], cfg['bind'])
        print('Panel password changed. Sign in again.')
    elif command == 'remove':
        if unit.exists():
            run(['systemctl', 'disable', '--now', unit.name])
            unit.unlink()
            run(['systemctl', 'daemon-reload'])
        if folder.exists():
            shutil.rmtree(folder)
        write(ROOT / '.panel-skipped', '')
        print('Panel removed.')
        return
    elif command == 'status':
        _panel_auth()
        active = run(['systemctl', 'is-active', '--quiet', unit.name], check=False).returncode == 0
        print('Panel service:', 'active' if active else 'inactive')
    else:
        raise ValueError('Use panel setup, serve, password, status or remove.')
    _panel_display()


def panel_startup():
    if os.geteuid() != 0:
        return
    skipped = ROOT / '.panel-skipped'
    try:
        if (ROOT / 'panel').exists():
            panel_main('status')
        elif sys.stdin.isatty() and sys.stdout.isatty() and not skipped.exists():
            if input('Set up HTTPS admin panel now? [Y/n] ').strip().lower() in ('', 'y', 'yes'):
                panel_main('setup')
            else:
                write(skipped, '')
                print('Set up later: tuntunnel panel setup')
    except (EOFError, OSError, subprocess.TimeoutExpired):
        print('Panel unavailable. Check tuntunnel panel status.')
    except (RuntimeError, ValueError) as exc:
        print('Panel:', exc)