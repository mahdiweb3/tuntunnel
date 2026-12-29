"""Executed with the CLI globals in a fresh panel worker."""


class _PanelError(ValueError):
    pass


def _po_check(ok, message='Invalid or unsupported configuration. Use the CLI for advanced settings.'):
    if not ok:
        raise _PanelError(message)


def _po_name(name):
    _po_check(name_ok(name) == name and name not in ('panel', 'refresh') and
              not name.startswith(('net-', 'adapter-', 'link-')), 'Invalid or reserved name.')
    return name


def _po_ip(value):
    _po_check(isinstance(value, str) and '%' not in value)
    ip = ipaddress.ip_address(value)
    _po_check(not (ip.is_multicast or ip.is_unspecified or ip.is_link_local))
    return str(ip)


def _po_subnet(value):
    net = ipaddress.IPv4Network(value)
    _po_check(net.prefixlen == 30 and any(net.subnet_of(ipaddress.IPv4Network(block))
              for block in ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16')), 'Use a private IPv4 /30.')
    return str(net)


def _po_supported(p):
    return p['engine'] not in ('spoof', 'native') and p.get('transport') != 'tun'


def _po_pair(t, *, local=False):
    # Check before CLI validate/decode: spoof_ips may otherwise be interpreted as a filename.
    _po_name(t['name'])
    engine = PROFILES[t['profile']]['engine']
    _po_check(_po_supported(PROFILES[t['profile']]) and t['carrier'] == 'none')
    allowed = set('version name profile role direction iran_ip abroad_ip target entry_bind port adapter_port maps secret carrier subnet link_id vxlan_port pool server_name certificate key proxy_protocol framed_udp tune restart_hours local_bbr3'.split())
    if 'cdn' in t:
        cdn_url(t['cdn'])
        allowed.add('cdn')
    if local:
        for k in ('link_id', 'vxlan_port'):
            if isinstance(t.get(k), str) and re.fullmatch('[0-9]{1,8}', t[k]):
                t[k] = int(t[k])
    if engine == 'split-xhttp':
        allowed.update(('xhttp_path', 'download_address', 'download_port', 'download_tls_name', 'split_uplink'))
        _po_check(t['download_address'] == t['abroad_ip'] and t['download_tls_name'] == '' and
                  type(t['download_port']) is int and '..' not in t['xhttp_path'])
    _po_check(t.get('direction') in ('direct', 'reverse') and t['iran_ip'] != t['abroad_ip'])
    _po_check(t.keys() <= allowed and t['server_name'] == 'tunnel-extra.local' and
              (local or (t['entry_bind'] == '0.0.0.0' and t['target'] == '127.0.0.1')) and
              type(t.get('local_bbr3', False)) is bool and t['version'] == 1)
    for field in ('version', 'port', 'adapter_port', 'link_id', 'vxlan_port', 'pool'):
        _po_check(type(t[field]) is int)
    valid_link_id(t['link_id'])
    _po_subnet(t['subnet'])
    for field in ('iran_ip', 'abroad_ip'):
        _po_check(_po_ip(t[field]) == t[field])
    for m in t['maps']:
        _po_check(m.keys() == {'entry', 'target', 'network'} and type(m['entry']) is type(m['target']) is int)
    _po_check(len({m['network'] for m in t['maps']}) == 1)
    _po_check(re.fullmatch('[A-Za-z0-9_-]{16,128}', t['secret']))
    for field, label in (('certificate', 'CERTIFICATE'), ('key', 'PRIVATE KEY')):
        match = re.fullmatch(r'-----BEGIN ' + label + r'-----\n([A-Za-z0-9+/=\n]{32,8192})-----END ' + label + r'-----\n?', t[field])
        _po_check(match and base64.b64decode(match[1].replace('\n', ''), validate=True))
    if 'role' in t:
        side_for(t, t['role'])
    validate(t)
    return t


def _po_safe(path):
    _po_check(not path.is_symlink())
    return path


def _po_read(path):
    _po_check(_po_safe(path).is_file() and path.stat().st_size <= 524288 and path.stat().st_nlink == 1)
    return path.read_text(encoding='utf-8')


def _po_tunnel(name, new=False):
    folder = _po_safe(_po_safe(_po_safe(ROOT) / 'tunnels') / _po_name(name))
    units = (unit_name(name), unit_name(name, adapter=True), unit_name(name, link=True), watch_unit(name))
    _po_check(not any((folder.parent / (prefix + name)).exists() for prefix in ('adapter-', 'link-')))
    for unit in units:
        path = _po_safe(UNITS / unit)
        _po_check(not new or not path.exists(), 'Unit already exists.')
    if new:
        _po_check(not folder.exists(), 'Tunnel already exists.')
        return
    _po_check(folder.is_dir() and not any(x.is_symlink() for x in folder.iterdir()), 'Missing or unsafe tunnel.')
    t = _po_pair(json.loads(_po_read(folder / 'pair.json')), local=True)
    _po_check(_po_ip(t['target']) == t['target'] and '%' not in t['entry_bind'])
    _po_check(name == t['name'] and 'role' in t)
    return t


def _po_network(path):
    rec = json.loads(_po_read(path))
    _po_check(rec.keys() == {'name', 'carrier', 'side', 'iran_ip', 'abroad_ip', 'subnet', 'link_id', 'vxlan_port'} and
              _po_name(rec['name']) == path.stem and rec['carrier'] in CARRIERS and rec['side'] in ('iran', 'abroad'))
    for field in ('iran_ip', 'abroad_ip'):
        _po_check(_po_ip(rec[field]) == rec[field])
    _po_subnet(rec['subnet'])
    _po_check(type(rec['link_id']) is type(rec['vxlan_port']) is int)
    valid_link_id(rec['link_id'])
    network_data(rec)
    return rec


def _po_up(rec):
    return run(['ip', 'link', 'show', 'dev', device(rec)], check=False).returncode == 0


def _po_change_network(action, d, private=None):
    name = d['name']
    folder = _po_safe(_po_safe(ROOT) / 'networks')
    path = _po_safe(folder / (name + '.json'))
    unit = _po_safe(network_unit(name))
    _po_check(not (ROOT / 'tunnels' / ('net-' + name)).exists())
    devices = set()
    for other in folder.glob('*.json'):
        if other != path:
            rec = json.loads(_po_read(other))
            _po_check(rec['name'] == _po_name(other.stem) and rec['carrier'] in (*CARRIERS, *PRIVATE_KINDS))
            devices.add(device(rec))
    if action == 'network':
        _po_check(not path.exists() and not unit.exists() and (private or d['kind'] in CARRIERS))
        if private:
            rec=private
            net=ipaddress.ip_network(rec['subnet'])
            _po_check(not any(net.overlaps(ipaddress.ip_network(n['subnet'])) for n in saved_networks()))
        else:
            local, remote = (ipaddress.IPv4Address(_po_ip(d[k])) for k in ('local', 'remote'))
            _po_check(local != remote and not local.is_loopback and not remote.is_loopback)
            _po_check(str(local) in local_ips(), 'Choose a local interface address.')
            # Both peers derive the same endpoint order and VNI from reversed input.
            rec = dict(name=name, carrier=d['kind'], subnet=_po_subnet(d['subnet']),
                       iran_ip=str(min(local, remote)), abroad_ip=str(max(local, remote)),
                       side='iran' if local < remote else 'abroad', vxlan_port=d.get('vxlan_port',4789), link_id=d.get('link_id',100))
            data = network_data(rec)
        _po_check(not _po_up(rec) and device(rec) not in devices, 'Interface already exists.')
        for dest in (path, unit):
            _po_check(not _po_safe(dest.with_suffix(dest.suffix + '.tmp')).exists())
        install_manager()
        managed=SELF==Path('/etc/tuntunnel-node/manager')
        if managed:mesh_guard(rec,True)
        if not private and not managed:
            role = 'server' if side_for(data, 'server') == rec['side'] else 'client'
            link_action(data, role, up=True)
        try:
            write(path, json.dumps(rec))
            write(unit, f'[Unit]\nAfter=network-online.target\nWants=network-online.target\n'
                  f'[Service]\nType=oneshot\nRemainAfterExit=yes\nExecStart={SELF} net-up {name}\n'
                  f'ExecStop={SELF} net-down {name}\n[Install]\nWantedBy=multi-user.target\n', 0o644)
            run(['systemctl', 'daemon-reload'])
            run(['systemctl', 'enable', *(['--now'] if private or managed else []), unit.name])
        except Exception:
            if private or managed:
                run(['systemctl','disable','--now',unit.name],check=False)
                if path.exists():net_link(name,False)
                else:mesh_guard(rec,False)
            unit.unlink(missing_ok=True)
            path.unlink(missing_ok=True)
            if not private and not managed:link_action(data, role, up=False)
            raise
        if private:return True
        return 'Network created: ' + addresses(data)[local > remote]
    rec = private or _po_network(path)
    _po_check(device(rec) not in devices, 'Shared interface name.')
    _po_safe(ROOT / 'tunnels')
    _po_check(not any(t.get('carrier') != 'none' and device(t) == device(rec) for t in all_tunnels()), 'Network in use.')
    if unit.exists():
        run(['systemctl', 'disable', '--now', unit.name])
    if private or _po_up(rec):
        net_link(name, False)
    unit.unlink(missing_ok=True)
    path.unlink()
    run(['systemctl', 'daemon-reload'])
    return 'Network removed locally.'


def _po_reports():
    folder = _po_safe(Path(os.environ.get('TT_REPORT_DIR') or Path.home() / 'tuntunnel').expanduser())
    return {p.name: p for p in sorted(folder.glob('benchmark-*.txt'), reverse=True)
            if re.fullmatch(r'benchmark-[A-Za-z0-9._-]{1,140}\.txt', p.name) and not p.is_symlink() and p.is_file()}


def _po_cpu():
    values = list(map(int, Path('/proc/stat').read_text().splitlines()[0].split()[1:9]))
    return sum(values), sum(values[3:5])


def _po_paths():
    import subprocess
    def ip(*args):
        return json.loads(subprocess.check_output(['ip','-j',*args], timeout=2, stderr=subprocess.DEVNULL))
    paths = []
    try:
        devices = ip('-d','addr','show','up')
    except (OSError, ValueError, subprocess.SubprocessError):
        return []
    for dev in devices:
        info = dev.get('linkinfo', {})
        kind = info.get('info_kind')
        data = info.get('info_data', {})
        if kind not in ('gre','ipip','gretap','vxlan') or 'LOWER_UP' not in dev['flags']:
            continue
        for a in dev.get('addr_info', []):
            if a['family'] != 'inet' or a['prefixlen'] not in (30,31):
                continue
            try:
                outer, remote = (ipaddress.IPv4Address(data.get(k)) for k in ('local','remote'))
                if any(x.is_unspecified or x.is_loopback or x.is_multicast for x in (outer,remote)) or outer == remote:
                    continue
                local = ipaddress.IPv4Address(a['local'])
                net = ipaddress.IPv4Network((local,a['prefixlen']), strict=False)
                if not any(net.subnet_of(ipaddress.IPv4Network(block)) for block in ('10.0.0.0/8','172.16.0.0/12','192.168.0.0/16')) or local not in net.hosts():
                    continue
                peer = next(x for x in net.hosts() if x != local)
                if not any(r.get('dev') == dev['ifname'] for r in ip('route','get',str(peer),'from',str(local))):
                    continue
                paths.append(dict(name=dev['ifname'], kind=kind.upper(), local=str(local), peer=str(peer), subnet=str(net), outer=str(outer), remote=str(remote)))
            except (ValueError, OSError, subprocess.SubprocessError):
                continue
    return paths


def _po_state():
    total, idle = _po_cpu()
    tunnels, networks = [], []
    omitted = 0
    try:
        assigned = local_ips()
    except (OSError, ValueError, subprocess.SubprocessError):
        assigned = set()
    for folder in sorted(_po_safe(_po_safe(ROOT) / 'tunnels').glob('*')):
        if '.bak-' in folder.name or folder.name.startswith('.') or not folder.is_dir():
            continue
        try:
            t = _po_tunnel(folder.name)
        except (ValueError, KeyError, TypeError, AttributeError, OSError):
            omitted += 1
            continue
        props = unit_props(unit_name(t['name']))
        rx, tx = traffic_sample(t, props, None, time.time()).get('bytes', (None, None))
        side = side_for(t, t['role'])
        eng = PROFILES[t['profile']]['engine']
        t_cfg = tune(t) or {}
        side_info = ''
        if eng == 'backpack':
            side_info = f"role={t['role']}, pool≤32, mux={t_cfg.get('mux', 8)}, keepalive=60s, heartbeat=20s" if side == 'abroad' else f"role={t['role']}, pool≤32, mux={t_cfg.get('mux', 8)}, keepalive=60s, entry={t['entry_bind']}"
            if PROFILES[t['profile']].get('transport') in ('kcp', 'pck', 'xdi'):
                side_info += f", kcp_wnd={t_cfg.get('window', 2048)}, fec={t_cfg.get('fec', 3)}, tick={t_cfg.get('tick', 20)}ms"
        else:
            side_info = policy_label(t) or f"role={t['role']}"
        tunnels.append(dict(localMismatch=bool(assigned) and t[side + '_ip'] not in assigned,
                            name=t['name'], profile=t['profile'], engine=eng, role=t['role'], side_info=side_info, direction=direction_for(t),
                            side=side, iran_ip=t['iran_ip'], abroad_ip=t['abroad_ip'],
                            port=t['port'], maps=','.join(f"{m['entry']}={m['target']}" for m in t['maps']),
                            network=t['maps'][0]['network'], active=props.get('ActiveState') == 'active',
                            cdn=t.get('cdn',''), pool=t['pool'], tune=t.get('tune') or 'default', proxy_protocol=t.get('proxy_protocol','off'),
                            target=t['target'], entry_bind=t['entry_bind'], rx=rx, tx=tx, watch=watch_status(t['name'])[1][:200], restart_hours=t.get('restart_hours', 0)))
    for path in sorted(_po_safe(ROOT / 'networks').glob('*.json')):
        try:
            rec = _po_network(path)
        except (ValueError, KeyError, TypeError, AttributeError, OSError):
            omitted += 1
            continue
        networks.append(dict(name=rec['name'], kind=rec['carrier'], subnet=rec['subnet'], active=_po_up(rec)))
    paths = _po_paths()
    ips = [p['local'] for p in paths]
    mem = {k: int(v) for k, v in re.findall(r'^(MemTotal|MemAvailable):\s+(\d+)', Path('/proc/meminfo').read_text(), re.M)}
    disk = shutil.disk_usage('/')
    time.sleep(.1)
    end, rest = _po_cpu()
    cpu = round(100 * (1 - (rest - idle) / (end - total)), 1) if end > total else None
    return dict(omitted=omitted, version=VERSION, host=socket.gethostname(), uptime=int(float(Path('/proc/uptime').read_text().split()[0])),
                cpu=cpu, memory=round(100 * (1 - mem['MemAvailable'] / mem['MemTotal']), 1),
                disk=round(100 * disk.used / disk.total, 1), addresses=ips, paths=paths, tunnels=tunnels, networks=networks,
                tunes=list(TUNES), kinds=list(CARRIERS), reports=[dict(id=k, title=k[10:-4]) for k in _po_reports()],
                profiles=[dict(id=k, engine=p['engine'], direction=profile_direction(k), cdn=p['engine']=='tuntunnel-core' and p.get('transport') in CORE_WS)
                          for k, p in PROFILES.items() if _po_supported(p)])


@contextlib.contextmanager
def _po_rename(old, new):
    _po_tunnel(new, new=True)
    def units(n):
        return [watch_unit(n), unit_name(n, adapter=True), unit_name(n), unit_name(n, link=True)]
    for unit in units(old) + units(new):
        _po_check(not _po_safe(UNITS / (unit + '.d')).exists(), 'Custom unit overrides require manual migration.')
    files = [UNITS / u for u in units(old) if (UNITS / u).is_file()]
    active = [p.name for p in files if run(['systemctl','is-active','--quiet',p.name], check=False).returncode == 0]
    enabled = [p.name for p in files if run(['systemctl','is-enabled','--quiet',p.name], check=False).returncode == 0]
    folder = ROOT / 'tunnels' / old
    backups = _po_safe(ROOT / 'backups')
    backups.mkdir(mode=0o700, exist_ok=True)
    saved = Path(tempfile.mkdtemp(prefix='rename-'+old+'-', dir=backups))
    installed = False
    try:
        for u in active:
            run(['systemctl','stop',u])
        yield
        installed = True
        for u in enabled:
            run(['systemctl','disable',u])
        for p in files:
            shutil.copy2(p, saved / p.name)
            p.unlink()
        folder.rename(saved / 'tunnel')
        run(['systemctl','daemon-reload'])
    except BaseException:
        if (saved / 'tunnel').exists():
            (saved / 'tunnel').rename(folder)
        for p in files:
            if not p.exists() and (saved / p.name).exists():
                shutil.copy2(saved / p.name, p)
        if installed:
            remove_tunnel(new)
        run(['systemctl','daemon-reload'])
        for u in enabled:
            run(['systemctl','enable',u])
        for u in reversed(active):
            run(['systemctl','start',u])
        raise


def _po_change(action, d):
    if action == 'latest':
        return latest_release_version(15)
    if action == 'update':
        for path in _po_safe(_po_safe(ROOT) / 'tunnels').glob('*/pair.json'):
            _po_tunnel(path.parent.name)
        return 'Updated. Restart the panel from the CLI.' if update() else 'Already up to date.'
    if action == 'report':
        path = _po_reports().get(d['id'])
        _po_check(path, 'Report not found.')
        report = _po_read(path).partition('ONE-COMMAND SETUP')[0]
        _po_check('TUNTUNNEL BENCHMARK RESULT' in report[:512] and not re.search(
            r'(?i)secret|token|password|private key|://|TE1:|[A-Za-z0-9_+/=-]{64}', report))
        return report.rstrip()
    if action == 'join':
        match = re.fullmatch(r'(?:tuntunnel://|TE1:)([A-Za-z0-9_-]{1,65536})', d['link'])
        _po_check(match, 'Invalid setup link.')
        body = match[1]
        t = _po_pair(json.loads(base64.urlsafe_b64decode(body + '=' * (-len(body) % 4)).decode()))
        _po_tunnel(t['name'], new=True)
        join(parser().parse_args(['join', '--code', setup_link(t), '--yes']))
        return 'Joined ' + t['name']
    name = _po_name(d['name'])
    if action in ('network', 'delnetwork'):
        return _po_change_network(action, d)
    t = _po_tunnel(name, new=action == 'create')
    if action in ('create', 'edit'):
        for k in ('port', 'restart_hours'):
            _po_check(re.fullmatch('[0-9]{1,5}', str(d[k])))
        tp, hours = port(d['port']), restart_interval(d['restart_hours'])
        maps = d['maps']
        net = d.get('network') if 'network' in d else t['maps'][0]['network']
        _po_check(net in ('tcp','udp','both'))
        _po_check(len(maps) <= 1024 and re.fullmatch(r'[0-9]{1,5}(?:[:=][0-9]{1,5})?(?:, *[0-9]{1,5}(?:[:=][0-9]{1,5})?){0,63}', maps))
        parse_maps(maps, net)
        if d.get('cdn'):
            profile = PROFILES[d['profile']]
            _po_check(profile['engine']=='tuntunnel-core' and profile.get('transport') in CORE_WS)
            _po_check(len(d['cdn']) <= 2048 and cdn_url(d['cdn']).geturl()==d['cdn'])
        if action == 'edit':
            args = argparse.Namespace(tunnel_port=tp, maps=maps, restart_hours=hours, network=net)
            if 'new_name' in d:
                args.new_name = _po_name(d['new_name'])
                args.iran_ip, args.abroad_ip = _po_ip(d['iran_ip']), _po_ip(d['abroad_ip'])
                _po_check(args.iran_ip != args.abroad_ip and _po_supported(PROFILES[d['profile']]))
                if d['profile'] != t['profile']:
                    args.profile = d['profile']
                _po_check(PROFILES[d['profile']]['engine'] != 'split-xhttp' or (net == 'tcp' and t['profile'] == d['profile'] and args.abroad_ip == t['abroad_ip']))
                args.pool = valid_pool(d['pool'])
                _po_check(d['proxy_protocol'] in ('off','v1','v2'))
                args.proxy_protocol = 'off' if net == 'udp' else d['proxy_protocol']
                args.target = _po_ip(d['target'])
                args.entry_bind = d['entry_bind'] if d['entry_bind'] in ('0.0.0.0','::') else _po_ip(d['entry_bind'])
                if d['tune'] != (t.get('tune') or 'default'):
                    _po_check(d['tune'] in TUNES)
                    args.tune = d['tune']
                if 'cdn' in d and d['cdn'] != t.get('cdn',''):
                    args.cdn = d['cdn']
                if (not hasattr(args,'cdn') and args.new_name == name and not hasattr(args,'profile') and not hasattr(args,'tune') and
                    (tp, hours, parse_maps(maps,net)) == (t['port'], t.get('restart_hours',0), t['maps']) and
                    all(getattr(args,k) == t.get(k) for k in ('iran_ip','abroad_ip','target','entry_bind','proxy_protocol','pool'))):
                    return 'تغییری ثبت نشده است.'
                if args.new_name != name:
                    args.rename_guard = lambda: _po_rename(name, args.new_name)
            edit_tunnel(name, args)
            return 'تغییرات روی این سرور ذخیره شد. تنظیمات مشترک را روی سرور مقابل هم اعمال کنید.'
        profile = d['profile']
        _po_check(_po_supported(PROFILES[profile]) and _po_ip(d['iran_ip']) != _po_ip(d['abroad_ip']))
        _po_check(PROFILES[profile]['engine'] != 'split-xhttp' or net == 'tcp', 'Choose TCP for split-xhttp.')
        args = parser().parse_args(['create', '--yes', '--name', name, '--profile', profile,
                                    '--iran-ip', _po_ip(d['iran_ip']), '--abroad-ip', _po_ip(d['abroad_ip']),
                                    '--tunnel-port', str(tp), '--network', net, '--maps', maps, '--restart-hours', str(hours)])
        args.cdn = d.get('cdn') or None
        args.paired = True
        create(args)
        return 'Created ' + name + '. Use Link to pair the peer.'
    if action == 'link':
        _po_check(side_for(t, t['role']) == 'iran', 'Request the setup link on Iran.')
        return setup_link(t)
    if action == 'logs':
        # Never pass free-form daemon messages (credentials and setup links) to the browser.
        rows = run(['journalctl', '--no-pager', '-u', unit_name(name), '-n', '100', '-o', 'json',
                    '--output-fields=PRIORITY,_PID']).stdout.splitlines()
        lines = []
        for row in rows:
            event = json.loads(row)
            stamp = datetime.datetime.fromtimestamp(int(event['__REALTIME_TIMESTAMP']) / 1e6, datetime.timezone.utc)
            lines.append(f"{stamp:%F %T} UTC  pid={int(event.get('_PID', 0))}  priority={int(event.get('PRIORITY', 6))}")
        return 'Journal metadata only. Use CLI for messages.\n' + '\n'.join(lines)
    manage('remove' if action == 'delete' else action, name)
    return f'{name}: {action} OK'


def panel_op(action, d):
    fields = {'state': '', 'latest': '', 'update': '', 'join': 'link', 'report': 'id',
              'network': 'name kind local remote subnet', 'edit': 'name port maps restart_hours',
              'create': 'name profile iran_ip abroad_ip port maps network restart_hours',
              **dict.fromkeys(('start', 'stop', 'restart', 'delete', 'logs', 'link', 'delnetwork'), 'name')}
    try:
        if action == 'edit' and isinstance(d, dict) and 'new_name' in d:
            fields[action] += ' new_name profile iran_ip abroad_ip network pool tune target entry_bind proxy_protocol'
        if isinstance(d, dict) and 'cdn' in d and (action == 'create' or (action == 'edit' and 'new_name' in d)):
            fields[action] += ' cdn'
        _po_check(isinstance(d, dict) and d.keys() == set(fields[action].split()), 'Invalid fields.')
        for k, v in d.items():
            _po_check(isinstance(v, str) or (k in ('port', 'restart_hours', 'pool') and type(v) is int))
        if action == 'state':
            return _po_state()
        return {'text': _po_change(action, d)}
    except _PanelError:
        raise
    except (Exception, SystemExit):
        raise ValueError('Operation failed. Check inputs and service status in the CLI.') from None

def _mesh_inventory():
    nets=[]
    owned=set()
    for path in (ROOT/'networks').glob('*.json'):
        try:
            rec=json.loads(_po_read(path))
            first=rec['side']=='iran'
            if rec['carrier'] in PRIVATE_KINDS:
                _po_check(_po_name(rec['name'])==path.stem)
                _,_,_,a,b=private_args(rec)
                if not first:a,b=b,a
            else:
                rec=_po_network(path)
                a,b=addresses(rec)
            owned.add(device(rec))
            nets.append(dict(name=rec['name'],kind=rec['carrier'],subnet=rec['subnet'],
                local=rec['iran_ip' if first else 'abroad_ip'],remote=rec['abroad_ip' if first else 'iran_ip'],
                ip=a if first else b,peer=b if first else a,active=_po_up(rec),
                link_id=rec['link_id'],vxlan_port=rec.get('vxlan_port',rec.get('port',0)),mtu=rec.get('mtu',0),managed=True))
        except (KeyError,ValueError,TypeError,OSError):continue
    for path in _po_paths():
        if path['name'] not in owned:
            nets.append(dict(name=path['name'],kind=path['kind'].lower(),subnet=path['subnet'],
                local=path['outer'],remote=path['remote'],ip=path['local'],peer=path['peer'],active=True,managed=False))
    tunnels=[]
    for path in (ROOT/'tunnels').glob('*/pair.json'):
        try:
            r=_po_tunnel(path.parent.name)
            tunnels.append({k:r[k] for k in ('name','profile','iran_ip','abroad_ip','port','direction')})
        except (KeyError,ValueError,TypeError,OSError):continue
    return dict(nets=nets,tunnels=tunnels,ips=sorted(local_ips()))


def _mesh_operation(action,d):
    if action=='inventory':return _mesh_inventory()
    if action=='wgpublic':
        name=_po_name(d['name'])
        key=ROOT/'networks'/'.keys'/(name+'.wg')
        if not key.exists():write(key,run(['wg','genkey']).stdout)
        return subprocess.run(['wg','pubkey'],stdin=private_secret(key).open(),capture_output=True,text=True,check=True,timeout=5).stdout.strip()
    if action in ('checknet','putnet','dropnet'):
        name=_po_name(d['name']);kind=d['kind'];rec=None
        ips=local_ips()
        _po_check(d['local'] in ips and d['remote'] not in ips)
        _po_check(type(d['link_id']) is type(d['vxlan_port']) is int)
        if kind in PRIVATE_KINDS:
            local,remote=map(ipaddress.ip_address,(d['local'],d['remote']))
            _po_check(type(d['mtu']) is int)
            rec=dict(name=name,carrier=kind,subnet=d['subnet'],link_id=d['link_id'],mtu=d['mtu'],port=d['vxlan_port'],
                     iran_ip=str(min(local,remote)),abroad_ip=str(max(local,remote)),side='iran' if local<remote else 'abroad')
            private_args(rec)
            if kind=='wireguard':
                rec.update(private_file=str(ROOT/'networks'/'.keys'/(name+'.wg')),peer_key=d.pop('peer_key'))
                if action!='dropnet':check_private_keys(rec)
            if kind=='easytier':
                secret=d.pop('secret')
                _po_check(re.fullmatch('[a-f0-9]{64}',secret))
                path=ROOT/'networks'/'.keys'/(name+'-'+hashlib.sha256(secret.encode()).hexdigest()+'.et')
                rec['secret_file']=str(path)
                if action=='putnet':write(path,secret)
        else:
            _po_check(kind in CARRIERS and _po_ip(d['local']) and _po_ip(d['remote']))
            _po_subnet(d['subnet']);valid_link_id(d['link_id']);port(d['vxlan_port'])
        _po_check(set(d)==set('name kind local remote subnet link_id vxlan_port'.split())|({'mtu'} if rec else set()))
        if action=='dropnet':
            inv=_mesh_inventory()
            old=next((n for n in inv['nets'] if n['name']==name and n['managed']),None)
            _po_check(old and all(old[k]==v for k,v in d.items()))
            _po_check(not any(t[k] in (old['ip'],old['peer']) for t in inv['tunnels'] for k in ('iran_ip','abroad_ip')))
            if rec:_po_check(json.loads(_po_read(ROOT/'networks'/(name+'.json')))==rec)
            return _po_change_network('delnetwork',d,rec)
        if action=='checknet':return True
        net=ipaddress.ip_network(d['subnet'])
        _po_check(not any(ipaddress.ip_address(ip) in net for ip in ips))
        return _po_change_network('network',d,rec)
    if action=='checktunnel':
        _po_tunnel(_po_name(d['name']),new=True)
        _po_check(_po_ip(d['ip']) in local_ips())
        return True
    if action=='create':
        _po_check(_po_ip(d['iran_ip']) in local_ips())
        panel_op('create',d)
        return panel_op('link',{'name':d['name']})['text']
    if action=='join':
        _po_check(re.fullmatch(r'tuntunnel://[A-Za-z0-9_-]{1,65536}',d['link']))
        body=d['link'].split('://')[1]
        _po_check(_po_pair(json.loads(base64.urlsafe_b64decode(body+'='*(-len(body)%4))))['abroad_ip'] in local_ips())
        return panel_op('join',d)['text']
    if action=='undo':
        name=_po_name(d['name'])
        _po_check(panel_op('link',{'name':name})['text']==d['link'])
        return panel_op('delete',{'name':name})['text']
    raise ValueError()


def _mesh_worker():
    import io
    try:
        action,data=json.loads(sys.stdin.buffer.readline(131073))
        with open('/run/tuntunnel-mesh.lock','a') as lock,contextlib.redirect_stdout(io.StringIO()):
            fcntl.flock(lock,fcntl.LOCK_EX)
            result=_mesh_operation(action,data)
        print(json.dumps(dict(ok=True,result=result)))
    except (Exception,SystemExit):
        print(json.dumps(dict(ok=False)))
