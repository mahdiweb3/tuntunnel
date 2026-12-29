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
    host=f"{_panel_public_host(cfg)}:{cfg['port']}"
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


def _panel_public_host(cfg):
    return cfg.get('public_host') or cfg['bind']


def _primary_ipv4():
    try:
        ips = sorted(local_ips())
    except Exception:
        return '127.0.0.1'
    pub = [ip for ip in ips if ':' not in ip and not ipaddress.ip_address(ip).is_loopback and not ipaddress.ip_address(ip).is_private and not ipaddress.ip_address(ip).is_link_local]
    priv = [ip for ip in ips if ':' not in ip and not ipaddress.ip_address(ip).is_loopback and not ipaddress.ip_address(ip).is_link_local]
    return (pub or priv or ['127.0.0.1'])[0]


def _panel_save(username, password, port, bind='127.0.0.1', public_host=None):
    if not isinstance(password, str) or not 12 <= len(password) <= 256 or not password.strip():
        raise ValueError('Use a password of 12 to 256 characters.')
    salt = secrets.token_hex(16)
    doc = dict(username=username, bind=bind, salt=salt, digest=_panel_hash(password, salt), port=port)
    if public_host and public_host != bind:
        doc['public_host'] = public_host
    write(ROOT / 'panel' / 'auth.json', json.dumps(doc))


def _panel_password(suggest=False):
    suggested = secrets.token_urlsafe(12) if suggest else ''
    with _panel_warnings.catch_warnings():
        _panel_warnings.simplefilter('error', _panel_getpass.GetPassWarning)
        try:
            if suggested:
                print(f'Suggested password: {suggested}')
                password = _panel_getpass.getpass('New panel password [Enter to use suggested]: ')
                if not password:
                    return suggested
            else:
                password = _panel_getpass.getpass('New panel password (12–256 characters): ')
            if password != _panel_getpass.getpass('Confirm password: '):
                raise ValueError('Passwords do not match.')
            return password
        except _panel_getpass.GetPassWarning:
            raise RuntimeError('A terminal with hidden input is required.') from None


def _panel_credentials():
    if not sys.stdin.isatty():
        raise RuntimeError('Run tuntunnel panel setup in a terminal.')
    username = input('Panel username [admin]: ').strip() or 'admin'
    if not re.fullmatch(r'[a-zA-Z0-9_.-]{1,64}', username):
        raise ValueError('Use 1–64 letters, digits, dots, dashes or underscores.')
    return username, _panel_password(suggest=True)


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


def _panel_audit(action, detail=''):
    path = ROOT / 'panel' / 'audit.jsonl'
    entry = json.dumps(dict(ts=time.strftime('%Y-%m-%d %H:%M:%S'), action=action, detail=str(detail)[:160]), ensure_ascii=False)
    lines = (path.read_text().splitlines()[-199:] if path.is_file() else []) + [entry]
    write(path, '\n'.join(lines) + '\n')


def _panel_audit_list():
    path = ROOT / 'panel' / 'audit.jsonl'
    if not path.is_file():
        return []
    out = []
    for line in reversed(path.read_text().splitlines()[-80:]):
        try:
            out.append(json.loads(line))
        except ValueError:
            continue
    return out


def _panel_alerts_load():
    path = ROOT / 'panel' / 'alerts.json'
    if not path.is_file():
        return dict(telegram_token='', telegram_chat='', webhook='', telegram_proxy='', bot_enabled=True)
    try:
        d = json.loads(path.read_text())
        return dict(
            telegram_token=d.get('telegram_token', ''),
            telegram_chat=d.get('telegram_chat', ''),
            webhook=d.get('webhook', ''),
            telegram_proxy=d.get('telegram_proxy', ''),
            bot_enabled=bool(d.get('bot_enabled', True)),
        )
    except (OSError, ValueError):
        return dict(telegram_token='', telegram_chat='', webhook='', telegram_proxy='', bot_enabled=True)


def _panel_alerts_save(data):
    prev = _panel_alerts_load()
    tok = str(data.get('telegram_token') or '').strip()
    if not tok and prev['telegram_token']:
        tok = prev['telegram_token']  # ponytail: keep saved token when field left blank
    chat = str(data.get('telegram_chat') or '').strip()
    hook = str(data.get('webhook') or '').strip()
    pxy = str(data.get('telegram_proxy') or '').strip()
    bot_en = data.get('bot_enabled', prev.get('bot_enabled', True))
    bot_en = str(bot_en).lower() not in ('0', 'false', 'off', 'no') if not isinstance(bot_en, bool) else bot_en
    if hook and not re.fullmatch(r'https?://\S{3,500}', hook):
        raise ValueError('آدرس وب‌هوک نامعتبر است.')
    if tok and not re.fullmatch(r'[0-9]{5,16}:[A-Za-z0-9_-]{20,80}', tok):
        raise ValueError('توکن تلگرام نامعتبر است.')
    if chat and not re.fullmatch(r'-?[0-9]{4,20}', chat):
        raise ValueError('چت‌آیدی تلگرام نامعتبر است.')
    if pxy and not re.fullmatch(r'(?:https?|socks5h?)://\S{3,200}', pxy):
        raise ValueError('آدرس پروکسی تلگرام نامعتبر است (http:// یا socks5://).')
    write(ROOT / 'panel' / 'alerts.json', json.dumps(dict(telegram_token=tok, telegram_chat=chat, webhook=hook, telegram_proxy=pxy, bot_enabled=bot_en)))
    return dict(saved=True, telegram_set=bool(tok and chat), webhook_set=bool(hook), proxy_set=bool(pxy), bot_enabled=bot_en)


def _panel_tg_request(url, payload=None, proxy='', timeout=8):
    import urllib.request
    data = json.dumps(payload).encode() if payload is not None else None
    if proxy and proxy.startswith(('http://', 'https://')):
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({'http': proxy, 'https': proxy}))
        req = urllib.request.Request(url, data=data, headers={'Content-Type': 'application/json'} if data else {})
        with opener.open(req, timeout=timeout) as r:
            return json.loads(r.read().decode())
    if proxy and proxy.startswith(('socks5://', 'socks5h://')) and shutil.which('curl'):
        cmd = ['curl', '-fsS', '--max-time', str(int(timeout)), '--proxy', proxy]
        if data is not None:
            cmd += ['-X', 'POST', '-H', 'Content-Type: application/json', '--data-binary', data.decode()]
        cmd.append(url)
        res = run(cmd, check=False)
        if res.returncode != 0:
            raise RuntimeError((res.stderr or 'curl proxy error').strip()[:160])
        return json.loads(res.stdout or '{}')
    req = urllib.request.Request(url, data=data, headers={'Content-Type': 'application/json'} if data else {})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read().decode())


def _panel_alert_send(text):
    import urllib.request
    cfg = _panel_alerts_load()
    sent, errors = [], []
    if cfg['telegram_token'] and cfg['telegram_chat']:
        url = f"https://api.telegram.org/bot{cfg['telegram_token']}/sendMessage"
        try:
            _panel_tg_request(url, dict(chat_id=cfg['telegram_chat'], text=text), cfg.get('telegram_proxy', ''))
            sent.append('telegram')
        except Exception as exc:
            errors.append(f'telegram: {exc}')
    if cfg['webhook']:
        payload = json.dumps(dict(text=text, content=text)).encode()
        try:
            req = urllib.request.Request(cfg['webhook'], data=payload, headers={'Content-Type': 'application/json', 'User-Agent': 'TunTunnel/3.7'})
            with urllib.request.urlopen(req, timeout=8):
                sent.append('webhook')
        except Exception as exc:
            errors.append(f'webhook: {exc}')
    return dict(sent=sent, errors=errors)


def _panel_doctor():
    checks = []
    # Disk
    try:
        st = shutil.disk_usage('/')
        free_gb = st.free / (1024 ** 3)
        pct = round(100 * st.used / max(1, st.total))
        checks.append(dict(name='فضای دیسک (/)', status='ok' if pct < 85 else 'warn' if pct < 95 else 'bad', detail=f'{free_gb:.1f} GB آزاد ({pct}٪ پر)'))
    except OSError as exc:
        checks.append(dict(name='فضای دیسک (/)', status='bad', detail=str(exc)))
    # RAM
    try:
        mem = {}
        for line in Path('/proc/meminfo').read_text().splitlines():
            parts = line.split()
            if len(parts) >= 2:
                mem[parts[0].rstrip(':')] = int(parts[1])
        tot = mem.get('MemTotal', 1)
        avail = mem.get('MemAvailable', 0)
        pct = round(100 * (tot - avail) / max(1, tot))
        checks.append(dict(name='حافظه رم', status='ok' if pct < 85 else 'warn' if pct < 95 else 'bad', detail=f'{avail // 1024} MB آزاد از {tot // 1024} MB ({pct}٪)'))
    except OSError:
        pass
    # TLS cert
    cert_path = ROOT / 'panel' / 'cert.pem'
    if cert_path.is_file():
        res = run(['openssl', 'x509', '-in', str(cert_path), '-noout', '-checkend', str(7 * 86400)], check=False)
        end = run(['openssl', 'x509', '-in', str(cert_path), '-noout', '-enddate'], check=False).stdout.strip().replace('notAfter=', '')
        checks.append(dict(name='گواهی TLS پنل', status='ok' if res.returncode == 0 else 'warn', detail=end or 'نامشخص'))
    # Core tools
    for tool in ('ip', 'iperf3', 'openssl', 'tuntunnel-core', 'gost', 'sing-box', 'xray'):
        found = shutil.which(tool) or (BIN / tool).exists() or (BIN / f'{tool}-linux-amd64').exists()
        checks.append(dict(name=f'ابزار {tool}', status='ok' if found else 'warn', detail='موجود' if found else 'یافت نشد'))
    # Nodes
    nodes = _panel_nodes()
    if nodes:
        ready = sum(1 for n in nodes if n.get('ready') is not False)
        checks.append(dict(name='نودهای متصل', status='ok' if ready == len(nodes) else 'warn', detail=f'{ready} از {len(nodes)} آماده'))
    return dict(checks=checks, at=time.strftime('%Y-%m-%d %H:%M:%S'))


def _panel_backup():
    cfg = _panel_auth()
    tunnels = []
    tdir = ROOT / 'tunnels'
    if tdir.is_dir():
        for pj in sorted(tdir.glob('*/pair.json')):
            try:
                d = json.loads(pj.read_text())
                tunnels.append({k: d.get(k) for k in ('name', 'profile', 'role', 'direction', 'iran_ip', 'abroad_ip', 'tunnel_port', 'maps', 'carrier', 'tune', 'pool') if k in d})
            except (OSError, ValueError):
                continue
    return dict(
        version=VERSION,
        exported_at=time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()),
        panel=dict(username=cfg['username'], bind=cfg['bind'], public_host=cfg.get('public_host'), port=cfg['port']),
        quotas=_panel_usage_load().get('quotas', {}),
        tunnels=tunnels,
    )


def _panel_usage_load():
    path = ROOT / 'panel' / 'usage.json'
    if not path.is_file():
        return dict(month=time.strftime('%Y-%m'), totals={}, last={}, quotas={}, warned={}, daily={})
    try:
        d = json.loads(path.read_text())
        if d.get('month') != time.strftime('%Y-%m'):
            return dict(month=time.strftime('%Y-%m'), totals={}, last={}, quotas=d.get('quotas', {}), warned={}, daily=d.get('daily', {}))
        return dict(month=d['month'], totals=d.get('totals', {}), last=d.get('last', {}), quotas=d.get('quotas', {}), warned=d.get('warned', {}), daily=d.get('daily', {}))
    except (OSError, ValueError):
        return dict(month=time.strftime('%Y-%m'), totals={}, last={}, quotas={}, warned={}, daily={})


def _panel_usage_update(counters):
    # ponytail: monthly delta tracker in usage.json; resets totals on month rollover; warns once at >=80% quota; keeps 14 daily buckets
    u = _panel_usage_load()
    changed = False
    warned = u.setdefault('warned', {})
    daily = u.setdefault('daily', {})
    today = time.strftime('%Y-%m-%d')
    day_rx = day_tx = 0
    for name, val in (counters or {}).items():
        if not isinstance(val, (list, tuple)) or len(val) != 2:
            continue
        rx, tx = int(val[0] or 0), int(val[1] or 0)
        prev = u['last'].get(name, [rx, tx])
        drx = rx - prev[0] if rx >= prev[0] else rx
        dtx = tx - prev[1] if tx >= prev[1] else tx
        if drx or dtx or name not in u['last']:
            tot = u['totals'].get(name, [0, 0])
            u['totals'][name] = [tot[0] + max(0, drx), tot[1] + max(0, dtx)]
            u['last'][name] = [rx, tx]
            day_rx += max(0, drx)
            day_tx += max(0, dtx)
            changed = True
    # check per-tunnel & _global quota >=80%
    if changed:
        if day_rx or day_tx:
            dcur = daily.get(today, [0, 0])
            daily[today] = [dcur[0] + day_rx, dcur[1] + day_tx]
            for old_k in sorted(daily)[:-14]:
                daily.pop(old_k, None)
        tot_all = sum((v[0] + v[1]) for v in u['totals'].values())
        checks = {k: (u['totals'].get(k, [0, 0])[0] + u['totals'].get(k, [0, 0])[1]) for k in u['quotas'] if k != '_global'}
        if '_global' in u['quotas']:
            checks['_global'] = tot_all
        for k, used in checks.items():
            q = u['quotas'].get(k, 0)
            if q > 0 and (used / 1e9) >= 0.8 * q and not warned.get(k):
                warned[k] = True
                _panel_alert_send(f"هشدار سهمیه ترافیک TunTunnel ({k}): {used/1e9:.2f} GB از {q} GB مصرف شده است.")
        write(ROOT / 'panel' / 'usage.json', json.dumps(u))
    return u


def _panel_quota_save(data):
    name = str(data.get('name') or '').strip()
    if name != '_global' and not re.fullmatch(r'[a-z0-9][a-z0-9_-]{0,19}', name):
        raise ValueError('نام تانل نامعتبر است.')
    gb = data.get('quota_gb', 0)
    try:
        gb = float(gb)
    except (TypeError, ValueError):
        raise ValueError('سقف مصرف باید عدد باشد.')
    if gb < 0 or gb > 1_000_000:
        raise ValueError('سقف مصرف نامعتبر است.')
    u = _panel_usage_load()
    if gb == 0:
        u['quotas'].pop(name, None)
    else:
        u['quotas'][name] = round(gb, 2)
    write(ROOT / 'panel' / 'usage.json', json.dumps(u))
    return dict(saved=True, quotas=u['quotas'])


def _panel_backup_restore(data):
    # ponytail: restores safe metadata (quotas) only; never touches auth.json/keys/live pair.json
    bk = data.get('backup')
    if not isinstance(bk, dict) or not bk.get('version'):
        raise ValueError('فایل بکاپ نامعتبر است.')
    quotas = bk.get('quotas')
    restored = 0
    if isinstance(quotas, dict):
        u = _panel_usage_load()
        for k, v in quotas.items():
            if (k == '_global' or re.fullmatch(r'[a-z0-9][a-z0-9_-]{0,19}', str(k))) and isinstance(v, (int, float)) and 0 < v <= 1_000_000:
                u['quotas'][str(k)] = round(float(v), 2)
                restored += 1
        write(ROOT / 'panel' / 'usage.json', json.dumps(u))
    return dict(restored_quotas=restored, tunnels_in_backup=len(bk.get('tunnels') or []))


def _panel_cause_hint(name):
    if not re.fullmatch(r'[a-z0-9][a-z0-9_-]{0,19}', str(name or '')):
        raise ValueError('نام تانل نامعتبر است.')
    res = run(['journalctl', '--no-pager', '-u', unit_name(name), '-n', '40', '-o', 'cat'], check=False)
    txt = (res.stdout or '').lower()
    rules = [
        ('address already in use', 'پورت در حال استفاده است (address already in use). نشست قبلی هنوز آزاد نشده یا سرویس دیگری روی این پورت گوش می‌دهد.'),
        ('connection refused', 'سرویس مقصد پاسخ نمی‌دهد (connection refused). پورت مقصد یا فعال بودن سرویس پشت تانل را بررسی کنید.'),
        ('i/o timeout', 'تایم‌اوت شبکه (i/o timeout). فایروال یا اختلال مسیر بین ایران و خارج را بررسی کنید.'),
        ('context deadline exceeded', 'تایم‌اوت هندشیک/وب‌سوکت (deadline exceeded). دسترسی به دامین/CDN یا پورت تانل را بررسی کنید.'),
        ('tls handshake error', 'خطای هندشیک TLS. تطابق گواهی، ساعت سرور یا اسکنر خارجی را بررسی کنید.'),
        ('permission denied', 'خطای دسترسی فایل یا پورت (permission denied).'),
    ]
    found = [msg for key, msg in rules if key in txt]
    return dict(name=name, hints=found or ['خطای شناخته‌شده‌ای در ۴۰ خط اخیر یافت نشد.'])


def _panel_cert_issue(data):
    domain = str(data.get('domain') or '').strip().lower()
    email = str(data.get('email') or '').strip()
    if not re.fullmatch(r'(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}', domain):
        raise ValueError('نام دامنه نامعتبر است.')
    if email and not re.fullmatch(r'[^@\s]+@[^@\s]+\.[^@\s]+', email):
        raise ValueError('ایمیل نامعتبر است.')
    if not shutil.which('certbot'):
        raise ValueError('ابزار certbot روی سرور نصب نیست.')
    args = ['certbot', 'certonly', '--standalone', '-d', domain, '--non-interactive', '--agree-tos']
    args += (['-m', email] if email else ['--register-unsafely-without-email'])
    res = run(args, check=False)
    live = Path('/etc/letsencrypt/live') / domain
    if res.returncode != 0 or not (live / 'fullchain.pem').is_file() or not (live / 'privkey.pem').is_file():
        raise ValueError((res.stderr or res.stdout or 'صدور گواهی Let\'s Encrypt ناموفق بود.').strip().splitlines()[-1][:240])
    folder = ROOT / 'panel'
    shutil.copyfile(live / 'fullchain.pem', folder / 'cert.pem')
    shutil.copyfile(live / 'privkey.pem', folder / 'key.pem')
    (folder / 'key.pem').chmod(0o600)
    return dict(issued=True, domain=domain, note='برای اعمال گواهی جدید سرویس پنل را ری‌استارت کنید.')


def _panel_doctor_repair():
    # ponytail: safe auto-repair only (enable IP forwarding + reload sysctl + ensure cron/log cap or restart failed unit)
    fixed = []
    res = run(['sysctl', '-w', 'net.ipv4.ip_forward=1'], check=False)
    if res.returncode == 0:
        fixed.append('net.ipv4.ip_forward=1')
    tdir = ROOT / 'tunnels'
    if tdir.is_dir():
        for pj in sorted(tdir.glob('*/pair.json')):
            u = unit_name(pj.parent.name)
            st = run(['systemctl', 'is-active', u], check=False)
            if st.returncode != 0 and (st.stdout or '').strip() in ('failed', 'activating'):
                run(['systemctl', 'restart', u], check=False)
                fixed.append(f'restarted:{u}')
    return dict(repaired=fixed)


def _panel_status_report():
    tdir = ROOT / 'tunnels'
    lines = [f'TunTunnel Status · v{VERSION}']
    up = down = 0
    if tdir.is_dir():
        for pj in sorted(tdir.glob('*/pair.json')):
            name = pj.parent.name
            st = run(['systemctl', 'is-active', unit_name(name)], check=False)
            active = st.returncode == 0 and (st.stdout or '').strip() == 'active'
            up += int(active)
            down += int(not active)
            lines.append(f"{'🟢' if active else '🔴'} {name}")
    u = _panel_usage_load()
    tot_gb = sum(v[0] + v[1] for v in u['totals'].values()) / 1e9
    lines.append(f'Active: {up} | Down: {down} | Month: {tot_gb:.2f} GB')
    return '\n'.join(lines)


def _panel_base_path():
    path = ROOT / 'panel' / 'base_path.txt'
    if not path.is_file():
        return ''
    bp = path.read_text().strip()
    return bp if re.fullmatch(r'/[a-zA-Z0-9_-]{4,32}', bp) else ''


def _panel_base_path_save(data):
    bp = str(data.get('base_path') or '').strip()
    if bp and not bp.startswith('/'):
        bp = '/' + bp
    bp = bp.rstrip('/')
    if bp and not re.fullmatch(r'/[a-zA-Z0-9_-]{4,32}', bp):
        raise ValueError('مسیر مخفی نامعتبر است (۴ تا ۳۲ کاراکتر حروف/عدد/خط‌تیره).')
    p = ROOT / 'panel' / 'base_path.txt'
    if bp:
        write(p, bp)
    elif p.is_file():
        p.unlink()
    return dict(saved=True, base_path=bp)


_TG_BOT_STATE = {'started': False, 'offset': 0, 'bench_lock': False, 'bench_draft': {}}


def _panel_tg_call(method, payload=None, cfg=None, timeout=12):
    cfg = cfg or _panel_alerts_load()
    if not cfg.get('telegram_token'):
        return None
    url = f"https://api.telegram.org/bot{cfg['telegram_token']}/{method}"
    return _panel_tg_request(url, payload, str(cfg.get('telegram_proxy') or ''), timeout=timeout)


def _panel_tg_menu_kb():
    return dict(inline_keyboard=[
        [dict(text='📊 وضعیت', callback_data='status'), dict(text='🚇 تانل‌ها', callback_data='tunnels')],
        [dict(text='🖥 سرورها', callback_data='nodes'), dict(text='📈 مصرف', callback_data='usage')],
        [dict(text='⚡ بنچمارک زنده', callback_data='bench'), dict(text='🩺 دکتر', callback_data='doctor')],
        [dict(text='🛠 تعمیر خودکار', callback_data='repair'), dict(text='📜 لاگ امنیتی', callback_data='audit')],
        [dict(text='💾 بکاپ JSON', callback_data='backup')],
    ])


def _panel_tg_send_or_edit(chat_id, text, reply_markup=None, msg_id=None, cfg=None):
    txt = (text or '—')[:3900]
    payload = dict(chat_id=chat_id, text=txt)
    if reply_markup is not None:
        payload['reply_markup'] = reply_markup
    if msg_id:
        payload['message_id'] = msg_id
        try:
            return _panel_tg_call('editMessageText', payload, cfg)
        except Exception:
            return None
    res = _panel_tg_call('sendMessage', payload, cfg)
    return res.get('result', {}).get('message_id') if isinstance(res, dict) else None


def _panel_tg_live_bench(chat_id, iran_id, abroad_id, scope='quick', cfg=None):
    # ponytail: single background thread editing one Telegram message every 2.5s until job finishes
    if _TG_BOT_STATE['bench_lock']:
        _panel_tg_send_or_edit(chat_id, 'بنچمارک دیگری در حال اجراست. برای لغو: /stop', cfg=cfg)
        return
    _TG_BOT_STATE['bench_lock'] = True
    stop_kb = dict(inline_keyboard=[[dict(text='⛔ توقف بنچمارک', callback_data='stop')]])
    msg_id = _panel_tg_send_or_edit(chat_id, f'⚡ شروع بنچمارک ({scope})\nایران: {iran_id}\nخارج: {abroad_id}\n...', reply_markup=stop_kb, cfg=cfg)
    try:
        panel_dispatch('benchmark', dict(iran_node=iran_id, abroad_node=abroad_id, scope=scope))
    except Exception as exc:
        _TG_BOT_STATE['bench_lock'] = False
        _panel_tg_send_or_edit(chat_id, f'❌ خطا در شروع بنچمارک:\n{exc}', reply_markup=_panel_tg_menu_kb(), msg_id=msg_id, cfg=cfg)
        return

    def _watch():
        last_txt = ''
        try:
            for _ in range(240):
                time.sleep(2.5)
                prog = panel_dispatch('progress', {})
                running = bool(prog.get('running'))
                tail = (prog.get('tail') or prog.get('text') or '').strip()[-2800:]
                hdr = f"⚡ بنچمارک زنده ({'در حال اجرا...' if running else 'پایان یافت'})\nایران: {iran_id} ⇄ خارج: {abroad_id} ({scope})\n"
                body = hdr + (f'\n{tail}' if tail else '\nدر حال آماده‌سازی...')
                if body != last_txt:
                    _panel_tg_send_or_edit(chat_id, body, reply_markup=(stop_kb if running else _panel_tg_menu_kb()), msg_id=msg_id, cfg=cfg)
                    last_txt = body
                if not running:
                    break
        finally:
            _TG_BOT_STATE['bench_lock'] = False

    _panel_threading.Thread(target=_watch, daemon=True).start()


def _panel_tg_bot_reply(cmd, chat_id, cfg):
    parts = cmd.strip().split()
    if not parts:
        return None
    head = parts[0].lstrip('/').lower().split('@')[0]
    arg1 = parts[1] if len(parts) > 1 else ''
    arg2 = parts[2] if len(parts) > 2 else ''

    if head in ('start', 'menu', 'help'):
        return ('مدیریت کامل پنل TunTunnel از تلگرام.\nدستورات:\n/status · /tunnels · /nodes · /usage\n/doctor · /repair · /audit · /backup\n/bench · /stop\n/cause <name> · /logs <name>\n/quota <name|_global> <gb>\n/restart <name> · /readdress <id> <ip>', _panel_tg_menu_kb())
    if head == 'status':
        return (_panel_status_report(), _panel_tg_menu_kb())
    if head == 'tunnels':
        tdir = ROOT / 'tunnels'
        rows = []
        kb = []
        if tdir.is_dir():
            for pj in sorted(tdir.glob('*/pair.json')):
                n = pj.parent.name
                st = run(['systemctl', 'is-active', unit_name(n)], check=False)
                up = st.returncode == 0 and (st.stdout or '').strip() == 'active'
                rows.append(f"{'🟢' if up else '🔴'} {n}")
                kb.append([dict(text=f'🔄 {n}', callback_data=f'restart:{n}'), dict(text=f'🔎 {n}', callback_data=f'cause:{n}')])
        kb.append([dict(text='⬅️ منو', callback_data='menu')])
        return ('تانل‌ها:\n' + ('\n'.join(rows) or 'تانلی ثبت نشده.'), dict(inline_keyboard=kb))
    if head == 'nodes':
        rows = _node_rows()
        if not rows:
            return ('سروری ثبت نشده است.', _panel_tg_menu_kb())
        lines = [f"{'🇮🇷' if r.get('side')=='iran' else '🌍'} {r.get('alias') or r.get('id')} · {r.get('host')} ({r.get('id')})" for r in rows]
        return ('سرورها:\n' + '\n'.join(lines), _panel_tg_menu_kb())
    if head == 'usage':
        u = _panel_usage_load()
        lines = [f"📊 مصرف ماه {u['month']}:"]
        for k in sorted(set(list(u['totals']) + list(u['quotas']))):
            rx, tx = u['totals'].get(k, [0, 0])
            gb = (rx + tx) / 1e9
            q = u['quotas'].get(k)
            lines.append(f"• {k}: {gb:.2f} GB" + (f" / {q} GB" if q else ''))
        return ('\n'.join(lines) if len(lines) > 1 else 'هنوز مصرفی ثبت نشده.', _panel_tg_menu_kb())
    if head == 'doctor':
        d = _panel_doctor()
        lines = [f"{'✅' if c['status']=='ok' else '⚠️'} {c['name']}: {c['detail']}" for c in d.get('checks', [])]
        return ('🩺 دکتر سیستم:\n' + '\n'.join(lines), _panel_tg_menu_kb())
    if head == 'repair':
        r = _panel_doctor_repair()
        return ('🛠 تعمیر انجام شد:\n' + ('\n'.join(r['repaired']) or 'موردی برای تعمیر نبود.'), _panel_tg_menu_kb())
    if head == 'audit':
        items = _panel_audit_list()[:10]
        lines = [f"{it.get('at','')[-8:]} {it.get('action')} {it.get('detail','')}" for it in items]
        return ('📜 ۱۰ رویداد آخر:\n' + ('\n'.join(lines) or 'خالی.'), _panel_tg_menu_kb())
    if head == 'backup':
        bk = _panel_backup()
        return (f"💾 بکاپ v{bk['version']}\nتانل‌ها: {len(bk['tunnels'])}\nسهمیه‌ها: {len(bk.get('quotas',{}))}\nزمان: {bk['exported_at']}", _panel_tg_menu_kb())
    if head == 'cause' and arg1:
        r = _panel_cause_hint(arg1)
        return (f"🔎 تشخیص علت {arg1}:\n" + '\n'.join(r['hints']), _panel_tg_menu_kb())
    if head == 'logs' and arg1:
        res = run(['journalctl', '--no-pager', '-u', unit_name(arg1), '-n', '25', '-o', 'cat'], check=False)
        return (f"📄 لاگ {arg1}:\n{(res.stdout or res.stderr or 'خالی.')[-3000:]}", _panel_tg_menu_kb())
    if head == 'restart' and arg1:
        if not re.fullmatch(r'[a-z0-9][a-z0-9_-]{0,19}', arg1):
            return ('نام تانل نامعتبر است.', _panel_tg_menu_kb())
        run(['systemctl', 'restart', unit_name(arg1)], check=False)
        _panel_audit('bot_restart', arg1)
        return (f'🔄 تانل {arg1} ری‌استارت شد.', _panel_tg_menu_kb())
    if head == 'quota' and arg1 and arg2:
        res = _panel_quota_save(dict(name=arg1, quota_gb=arg2))
        _panel_audit('bot_quota', f'{arg1}={arg2}GB')
        return (f"✅ سهمیه {arg1} ذخیره شد ({arg2} GB).", _panel_tg_menu_kb())
    if head == 'readdress' and arg1 and arg2:
        res = _panel_node_readdress(dict(id=arg1, host=arg2))
        _panel_audit('bot_readdress', f"{res['old_host']}->{res['host']}")
        return (f"✅ IP سرور {arg1} تغییر کرد: {res['old_host']} ← {res['host']}", _panel_tg_menu_kb())
    if head == 'stop':
        panel_dispatch('cancel', {})
        _TG_BOT_STATE['bench_lock'] = False
        return ('⛔ دستور توقف بنچمارک ارسال شد.', _panel_tg_menu_kb())
    if head == 'bench':
        if arg1 and arg2:
            sc = parts[3] if len(parts) > 3 else 'quick'
            _panel_tg_live_bench(chat_id, arg1, arg2, sc, cfg)
            return None
        rows = _node_rows()
        ir = [r for r in rows if r.get('side') == 'iran']
        ab = [r for r in rows if r.get('side') != 'iran']
        if not ir or not ab:
            return ('برای بنچمارک حداقل یک سرور ایران و یک سرور خارج لازم است.\nیا مستقیم: /bench <iran_id> <abroad_id> [quick|full]', _panel_tg_menu_kb())
        kb = [[dict(text=f"🇮🇷 {r.get('alias') or r['id']}", callback_data=f"bir:{r['id']}")] for r in ir[:8]]
        kb.append([dict(text='⬅️ منو', callback_data='menu')])
        return ('سرور ایران را برای بنچمارک زنده انتخاب کنید:', dict(inline_keyboard=kb))
    return ('دستور ناشناخته. /menu را بفرستید.', _panel_tg_menu_kb())


def _panel_tg_bot_handle_update(upd, cfg):
    allowed = str(cfg.get('telegram_chat') or '').strip()
    if not allowed:
        return None
    msg = upd.get('message')
    cb = upd.get('callback_query')
    if msg:
        cid = str((msg.get('chat') or {}).get('id', ''))
        if cid != allowed:
            return None
        text = str(msg.get('text') or '').strip()
        if not text:
            return None
        out = _panel_tg_bot_reply(text, cid, cfg)
        if out:
            return _panel_tg_send_or_edit(cid, out[0], out[1], cfg=cfg)
        return None
    if cb:
        cid = str(((cb.get('message') or {}).get('chat') or {}).get('id', ''))
        mid = (cb.get('message') or {}).get('message_id')
        data = str(cb.get('data') or '')
        if cid != allowed:
            return None
        try:
            _panel_tg_call('answerCallbackQuery', dict(callback_query_id=cb['id']), cfg)
        except Exception:
            pass
        if data.startswith('bir:'):
            ir_id = data.split(':', 1)[1]
            _TG_BOT_STATE['bench_draft'][cid] = ir_id
            ab = [r for r in _node_rows() if r.get('side') != 'iran']
            kb = [[dict(text=f"🌍 {r.get('alias') or r['id']}", callback_data=f"bab:{r['id']}")] for r in ab[:8]]
            kb.append([dict(text='⬅️ منو', callback_data='menu')])
            return _panel_tg_send_or_edit(cid, f'سرور خارج را انتخاب کنید (ایران: {ir_id}):', dict(inline_keyboard=kb), msg_id=mid, cfg=cfg)
        if data.startswith('bab:'):
            ab_id = data.split(':', 1)[1]
            ir_id = _TG_BOT_STATE['bench_draft'].get(cid)
            if not ir_id:
                return _panel_tg_send_or_edit(cid, 'ابتدا سرور ایران را انتخاب کنید.', _panel_tg_menu_kb(), msg_id=mid, cfg=cfg)
            _panel_tg_live_bench(cid, ir_id, ab_id, 'quick', cfg)
            return None
        if data.startswith('restart:'):
            out = _panel_tg_bot_reply('/restart ' + data.split(':', 1)[1], cid, cfg)
        elif data.startswith('cause:'):
            out = _panel_tg_bot_reply('/cause ' + data.split(':', 1)[1], cid, cfg)
        else:
            out = _panel_tg_bot_reply('/' + data, cid, cfg)
        if out:
            return _panel_tg_send_or_edit(cid, out[0], out[1], msg_id=mid, cfg=cfg)
    return None


def _panel_tg_bot_start():
    if _TG_BOT_STATE['started']:
        return
    _TG_BOT_STATE['started'] = True

    def _loop():
        while True:
            cfg = _panel_alerts_load()
            if not cfg.get('bot_enabled') or not cfg.get('telegram_token') or not cfg.get('telegram_chat'):
                time.sleep(5)
                continue
            try:
                res = _panel_tg_call('getUpdates', dict(offset=_TG_BOT_STATE['offset'], timeout=20, allowed_updates=['message', 'callback_query']), cfg, timeout=28)
                for upd in (res or {}).get('result') or []:
                    _TG_BOT_STATE['offset'] = max(_TG_BOT_STATE['offset'], int(upd.get('update_id', 0)) + 1)
                    try:
                        _panel_tg_bot_handle_update(upd, cfg)
                    except Exception:
                        pass
            except Exception:
                time.sleep(5)

    _panel_threading.Thread(target=_loop, daemon=True).start()


def _panel_node_readdress(data):
    nid = str(data.get('id') or '').strip()
    raw_host = str(data.get('host') or '').strip()
    if not nid or not raw_host:
        raise ValueError('شناسه نود و آدرس IP جدید الزامی است.')
    try:
        ip = ipaddress.ip_address(raw_host)
        if ip.is_multicast or ip.is_loopback or ip.is_link_local or ip.is_unspecified or '%' in str(ip):
            raise ValueError
    except ValueError:
        raise ValueError('آدرس IP معتبر نیست.')
    folder = ROOT / 'panel'
    rows = _node_rows()
    target = next((r for r in rows if r['id'] == nid), None)
    if not target:
        raise ValueError('سرور پیدا نشد.')
    if any(r['host'] == str(ip) and r['id'] != nid for r in rows):
        raise ValueError('این IP قبلاً برای سرور دیگری ثبت شده است.')
    old_host = target['host']
    target['host'] = str(ip)
    write(folder / 'nodes.json', json.dumps(rows))
    return dict(id=nid, old_host=old_host, host=str(ip))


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
        bp = _panel_base_path()
        valid_paths = (bp, bp + '/') if bp else ('/',)
        if self.path not in valid_paths or self.headers.get_all('Host') != [self.server.host]:
            return self._reply(404, 'Not found.')
        self._reply(200)

    def do_POST(self):
        assert isinstance(self.server, _PanelServer)
        if self.path=='/node':return _node_relay(self)
        bp = _panel_base_path()
        valid_api = (bp + '/api',) if bp else ('/api',)
        if self.path not in valid_api:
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
                _panel_audit('logout', cfg['username'])
                return 200, {}, ''
            if action in ('password', 'login'):
                srv.failures = [t for t in srv.failures if now - t < 900]
                if len(srv.failures) >= 5:
                    return 429, 'Too many attempts. Try again in 15 minutes.'
                password = data.get('password' if action == 'login' else 'current')
                if (not isinstance(password, str) or len(password) > 256 or
                        not secrets.compare_digest(_panel_hash(password, cfg['salt']), cfg['digest']) or
                        (action == 'login' and data.get('username') != cfg['username'])):
                    srv.failures.append(now)
                    _panel_audit('login_failed', data.get('username', ''))
                    return 401, 'Invalid credentials.'
                srv.failures.clear()
                if action == 'password':
                    _panel_save(cfg['username'], data.get('password'), cfg['port'], cfg['bind'], cfg.get('public_host'))
                    srv.sessions.clear()
                    write(sessions, '{}')
                    _panel_audit('password_changed', cfg['username'])
                    _panel_alert_send(f'TunTunnel panel password changed on {_panel_public_host(cfg)}')
                    return 200, {}, ''
                if len(srv.sessions) >= 32:
                    del srv.sessions[next(iter(srv.sessions))]
                token = secrets.token_urlsafe(32)
                self.remember = data.get('remember',True) is True
                srv.sessions[hashlib.sha256(token.encode()).hexdigest()] = (now + (_PANEL_TTL if self.remember else 43200), cfg['salt'])
                write(sessions, json.dumps(srv.sessions))
                _panel_audit('login', cfg['username'])
                return 200, {'username': cfg['username']}, token
            if action == 'doctor':
                _panel_audit('doctor')
                return 200, _panel_doctor()
            if action == 'audit':
                return 200, dict(items=_panel_audit_list())
            if action == 'alerts':
                acfg = _panel_alerts_load()
                return 200, dict(telegram_set=bool(acfg['telegram_token'] and acfg['telegram_chat']), telegram_chat=acfg['telegram_chat'], webhook=acfg['webhook'], telegram_proxy=acfg.get('telegram_proxy', ''), bot_enabled=bool(acfg.get('bot_enabled', True)))
            if action == 'alertsave':
                res = _panel_alerts_save(data)
                _panel_audit('alertsave', f"tg={res['telegram_set']} hook={res['webhook_set']} pxy={res['proxy_set']}")
                return 200, res
            if action == 'tgstatus':
                msg = _panel_status_report()
                res = _panel_alert_send(msg)
                _panel_audit('tgstatus', ','.join(res['sent']) or 'err')
                return 200, dict(text=msg, **res)
            if action == 'basepath':
                return 200, dict(base_path=_panel_base_path())
            if action == 'basepathsave':
                res = _panel_base_path_save(data)
                _panel_audit('basepathsave', res['base_path'] or '/')
                return 200, res
            if action == 'alerttest':
                res = _panel_alert_send(f'TunTunnel test alert from {_panel_public_host(cfg)} ({time.strftime("%H:%M:%S")})')
                _panel_audit('alerttest', ','.join(res['sent']) or 'none')
                return 200, res
            if action == 'backup':
                _panel_audit('backup')
                return 200, _panel_backup()
            if action == 'restore':
                res = _panel_backup_restore(data)
                _panel_audit('restore', f"quotas={res['restored_quotas']}")
                return 200, res
            if action == 'usage':
                return 200, _panel_usage_load()
            if action == 'quotasave':
                res = _panel_quota_save(data)
                _panel_audit('quotasave', f"{data.get('name')}={data.get('quota_gb')}GB")
                return 200, res
            if action == 'cause':
                return 200, _panel_cause_hint(data.get('name'))
            if action == 'readdress':
                res = _panel_node_readdress(data)
                _panel_audit('readdress', f"{res['old_host']}->{res['host']}")
                return 200, res
            if action == 'sessions':
                return 200, dict(count=len(srv.sessions), current=True)
            if action == 'revokesessions':
                keep = {sid: srv.sessions[sid]} if sid in srv.sessions else {}
                revoked = len(srv.sessions) - len(keep)
                srv.sessions = keep
                write(sessions, json.dumps(srv.sessions))
                _panel_audit('revokesessions', f'revoked={revoked}')
                return 200, dict(revoked=revoked, count=len(srv.sessions))
            if action == 'certissue':
                res = _panel_cert_issue(data)
                _panel_audit('certissue', res['domain'])
                return 200, res
            if action == 'doctorrepair':
                res = _panel_doctor_repair()
                _panel_audit('doctorrepair', ','.join(res['repaired']) or 'none')
                return 200, res
            if action == 'traffic':
                counters = _panel_traffic(srv.tunnel_names)
                _panel_usage_update(counters)
                return 200, dict(at=time.monotonic(), counters=counters)
            if action in ('mesh','meshnet','meshdelete','meshtunnel'):
                try:
                    res = _mesh_manage(action,data)
                    _panel_audit(action, data.get('name', data.get('id', '')))
                    return 200, res
                except OSError:raise ValueError('ارتباط با نود قطع شد؛ وضعیت را تازه کنید.')
            if action=='nodes':return 200,_panel_nodes()
            result = panel_dispatch(action, data)
            if action not in ('state', 'progress', 'logs', 'report', 'latest'):
                _panel_audit(action, data.get('name', ''))
            if action == 'state':
                result['privateKinds'] = PRIVATE_KINDS
                result['v6Inside'] = V6_INSIDE
                result['nodes'] = _panel_nodes()
                srv.tunnel_names = [r['name'] for r in result.get('tunnels', [])]
                result['username'] = cfg['username']
            return 200, result


class _PanelServer(_panel_http.ThreadingHTTPServer):
    def __init__(self, port, tls, bind, public_host=None):
        super().__init__((bind, port), _PanelHandler)
        self.host = (public_host or bind) + ':' + str(self.server_port)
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
    return _PanelServer(cfg['port'], tls, cfg['bind'], cfg.get('public_host'))


def _panel_display():
    cfg = _panel_auth()
    port, bind, pub = cfg['port'], cfg['bind'], _panel_public_host(cfg)
    cert = _panel_ssl.PEM_cert_to_DER_cert((ROOT / 'panel' / 'cert.pem').read_text())
    print(f'TunTunnel panel: https://{pub}:{port}/')
    if bind == '127.0.0.1':
        print(f'Remote access: ssh -N -L 127.0.0.1:{port}:127.0.0.1:{port} user@SERVER')
    print('Verify self-signed certificate SHA-256:', hashlib.sha256(cert).hexdigest().upper())


def _issue_panel_cert(folder, public_host, is_domain):
    if is_domain and shutil.which('certbot'):
        res = run(['certbot', 'certonly', '--standalone', '-d', public_host,
                   '--non-interactive', '--agree-tos', '--register-unsafely-without-email'], check=False)
        live = Path('/etc/letsencrypt/live') / public_host
        if res.returncode == 0 and (live / 'fullchain.pem').is_file() and (live / 'privkey.pem').is_file():
            shutil.copyfile(live / 'fullchain.pem', folder / 'cert.pem')
            shutil.copyfile(live / 'privkey.pem', folder / 'key.pem')
            (folder / 'key.pem').chmod(0o600)
            return
        print(f'certbot failed for {public_host}; using self-signed TLS certificate.')
    san = f'DNS:{public_host}' if is_domain else f'IP:{public_host}'
    run(['openssl', 'req', '-x509', '-newkey', 'rsa:3072', '-nodes', '-sha256', '-days', '825',
         '-subj', f'/CN={public_host}', '-addext', f'subjectAltName={san}',
         '-addext', 'basicConstraints=critical,CA:FALSE',
         '-keyout', folder / 'key.pem', '-out', folder / 'cert.pem'])
    (folder / 'key.pem').chmod(0o600)


def _panel_setup(unit):
    folder = ROOT / 'panel'
    if folder.exists() or unit.exists() or unit.is_symlink():
        raise RuntimeError('Panel already exists. Use tuntunnel panel password or remove.')
    username, password = _panel_credentials()
    bind = '127.0.0.1'
    public_host = '127.0.0.1'
    is_domain = False
    if sys.stdin.isatty() and sys.stdout.isatty():
        detected = _primary_ipv4()
        print('Local SSH access is safest. Public IP/domain exposes admin access; restrict the firewall first.')
        value = input(f'Panel IPv4 address or domain [{detected}]: ').strip() or detected
        try:
            bind = str(ipaddress.IPv4Address(value))
            if bind != '127.0.0.1' and (bind not in local_ips() or ipaddress.ip_address(bind).is_unspecified):
                raise ValueError('Choose an assigned interface IP.')
            public_host = bind
        except ipaddress.AddressValueError:
            if not re.fullmatch(r'(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63})+', value) or not any(c.isalpha() for c in value):
                raise ValueError('Enter a valid IPv4 address or domain name.')
            bind = '0.0.0.0'
            public_host = value.lower()
            is_domain = True
    with socket.socket() as probe:
        try:
            probe.bind((bind, 8443))
        except OSError:
            probe.bind((bind, 0))
        port = probe.getsockname()[1]
    folder.mkdir(mode=0o700, parents=True)
    try:
        prerequisites()
        _panel_save(username, password, port, bind, public_host)
        _issue_panel_cert(folder, public_host, is_domain)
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
        _panel_tg_bot_start()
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
            _panel_save(cfg['username'], password, cfg['port'], cfg['bind'], cfg.get('public_host'))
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
            return  # URL is shown under Host in the main header; don't re-print on every run.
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