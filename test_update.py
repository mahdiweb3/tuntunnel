"""Run: python3 test_update.py. All writes are sandboxed; no services touched."""
import contextlib
import hashlib
import io
import json
from pathlib import Path
import tempfile
import zipfile
from unittest.mock import patch

source = Path(__file__).with_name('tunnel-extra.sh').read_text()
body = source.split("<<'__TUNNEL_EXTRA_PY__'\n", 1)[1].rsplit('\n__TUNNEL_EXTRA_PY__', 1)[0]
ns = {'__name__': 'test'}
exec(compile(body, 'tunnel-extra.sh', 'exec'), ns)
assert ns['parser']().parse_args(['update']).command == 'update'
for case in ('success', 'manual', 'unchanged', 'checksum', 'missing-checksum', 'syntax', 'python', 'wrong-version', 'network', 'backup', 'replace'):
    with tempfile.TemporaryDirectory() as temp, contextlib.redirect_stdout(io.StringIO()):
        root = Path(temp)
        target = root / 'lib/tunnel-extra.sh'
        target.parent.mkdir()
        old = b'previous installed version'
        target.write_bytes(old)
        config = root / 'config.json'
        config.write_text('preserve')
        binary = root / 'bin/tuntunnel'
        binary.parent.mkdir()
        binary.write_bytes(b'old compiled launcher')
        tag = 'v2.6.0' if case in ('unchanged', 'manual') else ('v99.0.0.1' if case == 'success' else 'v99.0.0')
        payload = source.replace(f"VERSION = {ns['VERSION']!r}", f"VERSION = {tag[1:]!r}", 1) if case != 'wrong-version' else source
        if case == 'syntax':
            payload += '\nif\n'
        if case == 'python':
            payload = payload.replace('import argparse', 'def invalid syntax')
        package = io.BytesIO()
        with zipfile.ZipFile(package, 'w') as archive:
            archive.writestr('tuntunnel-99.0.0.1/tunnel-extra.sh' if case == 'success' else 'tunnel-extra.sh', payload)
        data = package.getvalue()
        digest = hashlib.sha256(data).hexdigest()
        if case == 'checksum':
            digest = '0' * 64
        expected_success = case in ('success', 'manual')
        def local_path(value):
            path = Path(value)
            if str(path).startswith('/usr/local/bin/'):
                return root / 'bin' / path.name
            return path
        ns.update(SELF=target, ROOT=root / 'config', Path=local_path, root_required=lambda: None)
        def download(url, **kwargs):
            if case == 'network':
                raise OSError('offline')
            if url.endswith('/latest'):
                assert case != 'manual'
                return io.BytesIO(json.dumps({'tag_name': tag}).encode())
            if url.endswith('/SHA256SUMS'):
                text = '' if case == 'missing-checksum' else f'{digest}  tuntunnel-{tag}.zip\n'
                return io.BytesIO(text.encode())
            return io.BytesIO(data)
        copy2, replace = ns['shutil'].copy2, ns['os'].replace
        def copy(src, dst, *args, **kwargs):
            if case == 'backup':
                raise OSError('backup failed')
            return copy2(src, dst, *args, **kwargs)
        def swap(src, dst):
            if case == 'replace':
                raise OSError('replace failed')
            return replace(src, dst)
        with patch.object(ns['urllib'].request, 'urlopen', download), patch.object(ns['shutil'], 'copy2', copy), patch.object(ns['os'], 'replace', swap):
            try:
                result = ns['update'](tag if case == 'manual' else None)
                assert expected_success or case == 'unchanged', f'{case} was accepted'
                assert result == expected_success
            except (RuntimeError, ValueError, OSError):
                assert not expected_success and case != 'unchanged', case
        if expected_success:
            assert target.read_text() == payload
            backups = list((root / 'config/backups').glob('*/tunnel-extra.sh'))
            assert len(backups) == 1 and backups[0].read_bytes() == old
            assert binary.is_symlink() and binary.resolve() == target
            assert target.stat().st_mode & 0o111
        else:
            assert target.read_bytes() == old
            assert binary.read_bytes() == b'old compiled launcher'
        assert config.read_text() == 'preserve'
with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
    with patch('builtins.input', side_effect=['2', '../../bad', '2.8.1']), \
            patch.dict(ns, {'update': lambda tag: tag == 'v2.8.1'}), \
            patch.object(ns['os'], 'execlp') as reload:
        ns['update_menu']()
        reload.assert_called_once_with('bash', 'bash', str(ns['SELF']))
    with patch('builtins.input', side_effect=['2', '0', '0']), \
            patch.dict(ns, {'update': lambda tag: (_ for _ in ()).throw(AssertionError('unexpected update'))}):
        ns['update_menu']()
    with patch('builtins.input', side_effect=['1']), \
            patch.dict(ns, {'update': lambda tag: False if tag is None else None}), \
            patch.object(ns['os'], 'execlp') as reload:
        ns['update_menu']()
        reload.assert_not_called()
print('PASS: latest, manual downgrade, menu validation/back/reload, checksums, backups, aliases and config preservation')
