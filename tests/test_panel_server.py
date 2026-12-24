import http.client
import json
import socket
import ssl
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'src'))
import cli


class PanelTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        base = Path(tmp.name)
        self.ns = dict(vars(cli), ROOT=base / 'config', UNITS=base / 'units', SELF=base / 'manager',
                       root_required=lambda: None, install_manager=lambda: None, PANEL_HTML='test',
                       panel_dispatch=lambda action, data: {'action': action})
        exec((Path(cli.__file__).parent / 'panel_server.py').read_text(), self.ns)
        self.ns['SELF'].touch(mode=0o700)
        self.ns['UNITS'].mkdir()
        self.calls = []
        self.ns.update(panel_dispatch=lambda action, data: {'action': action}, prerequisites=lambda: None, run=self.run_local, _panel_credentials=lambda: ('admin', 'old password!'))
        self.panel = self.ns['panel_main']
        self.folder = base / 'config' / 'panel'

    def run_local(self, argv, **kw):
        if argv[0] == 'openssl':
            return cli.run(argv, **kw)
        self.assertEqual(argv[0], 'systemctl')
        self.calls.append(argv[1:])
        if argv[1] == 'enable' and self.fail_start:
            raise RuntimeError('start failed')

    def test_startup(self):
        with patch('os.geteuid', return_value=0), patch('builtins.input', return_value='n') as ask, \
                patch.object(sys.stdout, 'isatty', return_value=True), \
                patch.object(sys.stdin, 'isatty', return_value=False) as tty:
            self.ns['panel_startup']()
            ask.assert_not_called()
            tty.return_value = True
            self.ns['panel_startup']()
            self.ns['panel_startup']()
            ask.assert_called_once()
        self.assertFalse(self.calls)

    def test_rollback(self):
        self.fail_start = True
        with self.assertRaisesRegex(RuntimeError, 'start failed'):
            self.panel('setup')
        self.assertFalse(self.folder.exists())
        self.assertFalse(list(self.ns['UNITS'].iterdir()))
        self.assertIn('disable', [x[0] for x in self.calls])

    def test_https(self):
        self.fail_start = False
        self.panel('setup')
        unit, = self.ns['UNITS'].glob('tunnel-extra-*.service')
        self.assertIn(f"ExecStart={self.ns['SELF']} panel serve", unit.read_text())
        config = self.folder / 'auth.json'
        self.assertNotIn('old password!', config.read_text())
        self.assertEqual(config.stat().st_mode & 0o777, 0o600)
        with self.ns['_panel_server']() as server:
            host, port = server.server_address
            self.assertEqual(host, '127.0.0.1')
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                ctx = ssl.create_default_context(cafile=str(self.folder / 'cert.pem'))
                headers = {'X-TunTunnel': '1', 'Origin': f'https://{host}:{port}', 'Content-Type': 'application/json'}

                def call(action=None, expected=200, **fields):
                    conn = http.client.HTTPSConnection(host, port, context=ctx, timeout=4)
                    if action:
                        conn.request('POST', '/api', json.dumps(dict(action=action, **fields)), headers)
                    else:
                        conn.request('GET', '/')
                    res = conn.getresponse()
                    data = res.read()
                    conn.close()
                    self.assertEqual(res.status, expected, data)
                    if action:
                        self.assertEqual(json.loads(data)['ok'], expected == 200)
                    return res, data

                with socket.create_connection((host, port)):
                    res, body = call()
                    self.assertEqual(body, b'test')
                    self.assertIn("script-src-attr 'none'", res.getheader('Content-Security-Policy') or '')
                call('state', 401)
                origin = headers['Origin']
                headers['Origin'] = 'https://evil.invalid'
                call('login', 403)
                headers['Origin'] = origin
                del headers['X-TunTunnel']
                call('login', 403)
                headers['X-TunTunnel'] = '1'
                call('login', 401, username='admin', password='incorrect')
                res, _ = call('login', username='admin', password='old password!')
                cookie = (res.getheader('Set-Cookie') or '')
                for flag in ('HttpOnly', 'Secure', 'SameSite=Strict'):
                    self.assertIn(flag, cookie)
                headers['Cookie'] = cookie.split(';')[0]
                self.assertIn('Max-Age=2592000',cookie)
                self.assertNotIn(headers['Cookie'].split('=',1)[1],(self.folder/'sessions.json').read_text())
                server.sessions.clear()
                self.assertEqual(json.loads(call('state')[1])['data']['username'], 'admin')
                call('password', current='old password!', password='new password!')
                call('state', 401)
                call('login', 401, username='admin', password='old password!')
                res, _ = call('login', username='admin', password='new password!')
                headers['Cookie'] = (res.getheader('Set-Cookie') or '').split(';')[0]
                call('logout')
                call('state', 401)
                res, _ = call('login', username='admin', password='new password!')
                headers['Cookie'] = (res.getheader('Set-Cookie') or '').split(';')[0]
                self.ns['_panel_password'] = lambda: 'reset password!'
                self.panel('password')
                call('state', 401)
                for _ in range(5):
                    call('login', 401, username='admin', password='wrong')
                call('login', 429, username='admin', password='wrong')
            finally:
                server.shutdown()
                thread.join()
        self.panel('remove')
        self.assertFalse(unit.exists())
        self.assertFalse(self.folder.exists())


if __name__ == '__main__':
    unittest.main()
