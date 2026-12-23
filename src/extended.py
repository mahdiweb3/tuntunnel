"""Shared catalog and fixed-endpoint carriers for CLI and two-host benchmarks."""
import base64
import hashlib
import ssl
import subprocess


def extended_profiles():
    gost = 'wt h3 h3-masque ssh phts h2c mtcp mtls mws mwss ohttp ohttps otls utls'.split()
    for tr in gost + ['anytls', 'snell', 'naive-h2', 'naive-h3', 'ssh-ws', 'masque-udp', 'masque-ip']:
        engine = ('gost' if tr in gost else 'tuntunnel-core' if tr.startswith(('ssh-', 'masque-')) else 'sing-box')
        for direction in ('direct', 'reverse'):
            rev = direction == 'reverse'
            name = ('gost-reverse-' if rev else 'gost-relay-') + tr if tr in gost else tr + ('-reverse' if rev else '')
            yield dict(id=name, engine=engine, transport=tr, direction=direction, extended=True,
                       udp=tr in ('wt', 'h3', 'h3-masque', 'naive-h3', 'masque-ip', 'masque-udp'))


def ssh_public(pem):
    pub = subprocess.check_output(['openssl','x509','-pubkey','-noout'], input=pem.encode())
    return subprocess.check_output(['ssh-keygen','-i','-m','PKCS8','-f','/dev/stdin'], input=pub).decode().strip()


def extended_bundle(p, server, bind, remote, port, adapter, dest, maps, secret, cert, key, pem, hostname, goal, pp='off'):
    def addr(host, number):
        return f'[{host}]:{number}' if ':' in host else f'{host}:{number}'
    tr, engine = p['transport'], p['engine']
    interval = {'gaming':10, 'balance':30, 'balance-speed':20, 'ultra-speed':15}.get(goal, 30)
    loop = '127.0.0.1'
    pin = hashlib.sha256(ssl.PEM_cert_to_DER_cert(pem)).hexdigest()
    core = dict(mode=p['direction'], connect=not server, maps=maps, keepalive=interval,
                token=base64.b64encode(hashlib.sha256(('bridge:' + secret).encode()).digest()).decode(),
                proxy_protocol=pp)
    cfg: dict
    node: dict = {}
    items = []
    if engine == 'tuntunnel-core':
        core['transport'] = tr
        if server:
            core.update(listen=addr(bind, port), cert=cert, key=key)
        else:
            core.update(peer=addr(remote, port), pin=pin, cert=cert)
    else:
        local = addr(loop, adapter)
        target = addr(loop, dest)
        # Only the core knows the final targets.
        if server:
            core.update(listen=target)
        else:
            core.update(peer=local)
        if engine == 'gost':
            # Fixed forwarding, never expose a general-purpose relay on the public listener.
            secure = tr in ('wt','h3','h3-masque','phts','mtls','mwss','ohttps','utls')
            if (not secure and tr != 'ssh') or tr in ('wt','ohttps'):
                core.update(transport='wss')
                core.update(dict(cert=cert,key=key) if server else dict(pin=pin))
            listener = dict(type='tls' if tr=='utls' else tr)
            dialer = dict(type=tr)
            if secure:
                listener['tls'] = dict(certFile=cert,keyFile=key)
                dialer['tls'] = dict(caFile=cert,serverName=hostname,secure=True)
            if tr=='wt':
                for side in (listener,dialer): side['tls']['options']=dict(alpn=['h3'])
            if tr == 'ssh':
                listener.update(metadata=dict(privateKeyFile=key),auth=dict(username='tunnel',password=secret))
                dialer.update(metadata=dict(hostKey=ssh_public(pem),keepalive=True,ttl=f'{interval}s'),auth=dict(username='tunnel',password=secret))
            service = dict(name='bridge', addr=addr(bind,port) if server else local,
                           listener=listener if server else dict(type='tcp'), handler=dict(type='tcp'),
                           forwarder=dict(nodes=[dict(name='core',addr=target)]))
            cfg = dict(log=dict(level='warn'),services=[service])
            if not server:
                service['handler']['chain']='tunnel'
                node = dict(name='peer',addr=addr(remote,port),connector=dict(type='forward'),dialer=dialer)
                cfg['chains']=[dict(name='tunnel',hops=[dict(name='remote',nodes=[node])])]
            if tr == 'h3-masque':
                auth = dict(username='bridge',password=secret)
                if server:
                    listener.update(type='http3')
                    service.pop('forwarder')
                    service.update(handler=dict(type='masque',auth=auth),bypass='only-core')
                    cfg['bypasses']=[dict(name='only-core',whitelist=True,matchers=[target])]
                else:
                    node.update(connector=dict(type='masque',auth=auth))
        else:
            kind = 'naive' if tr.startswith('naive-') else tr
            if kind=='naive':
                core.update(transport='tcpmux',pool=2)
            incoming = dict(type=kind,listen=bind,listen_port=port)
            outgoing = dict(type=kind,server=remote,server_port=port,tag='peer',tcp_keep_alive=f'{interval}s')
            if kind == 'snell':
                for block in (incoming,outgoing):
                    block.update(version=6,psk=secret)
            else:
                incoming.update(tls=dict(enabled=True,certificate_path=cert,key_path=key))
                outgoing.update(tls=dict(enabled=True,server_name=hostname,certificate=pem.splitlines()),password=secret)
                if kind == 'anytls':
                    incoming.update(users=[dict(name='bridge',password=secret)])
                else:
                    incoming.update(users=[dict(username='bridge',password=secret)],network='udp' if tr=='naive-h3' else 'tcp')
                    outgoing['tls']['server_name']=remote
                    outgoing.update(username='bridge',quic=tr=='naive-h3')
            if server:
                cfg=dict(inbounds=[incoming],outbounds=[dict(type='direct',tag='core')],
                         route=dict(rules=[dict(ip_cidr=['127.0.0.1/32'],port=[dest],network='tcp',action='route',outbound='core'),dict(action='reject')]))
            else:
                cfg=dict(inbounds=[dict(type='direct',listen=loop,listen_port=adapter,network='tcp',override_address=loop,override_port=dest)],outbounds=[outgoing])

        items.append(dict(name='bridge.json',engine=engine,config=cfg))
    return items + [dict(name='core.json',engine='tuntunnel-core',config=core)]
