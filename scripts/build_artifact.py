#!/usr/bin/env python3
"""Build embedded tuntunnel script without modifying installed copy."""
import ast
import base64
import hashlib
from pathlib import Path
import subprocess
import zlib

root = Path(__file__).resolve().parent.parent
cli = (root / 'src' / 'cli.py').read_text()
tree = ast.parse(cli)
version = next(ast.literal_eval(n.value) for n in tree.body if isinstance(n, ast.Assign)
               and any(isinstance(t, ast.Name) and t.id == 'VERSION' for t in n.targets))
bench = (root / 'src' / 'bench.py').read_bytes().replace(b'@TT_VERSION@', version.encode())
shared = (root / 'src' / 'extended.py').read_text()
marker = 'from extended import extended_profiles, extended_bundle'
bench = bench.replace(marker.encode(),shared.encode())
compile(bench, 'embedded-bench', 'exec')
node = next(n for n in tree.body if isinstance(n, ast.Assign) and
            any(isinstance(t, ast.Name) and t.id == 'BENCH_ZLIB_B64' for t in n.targets))
br_node = next(n for n in tree.body if isinstance(n, ast.Assign) and
               any(isinstance(t, ast.Name) and t.id == 'BUNDLE_RUNNER_SOURCE' for t in n.targets))
lines = cli.splitlines(keepends=True)
repls = [
    (node, ['BENCH_ZLIB_B64 = ' + repr(base64.b64encode(zlib.compress(bench, 9)).decode()) + '\n']),
    (br_node, ['BUNDLE_RUNNER_SOURCE = ' + repr((root / 'src' / 'bundle_runner.py').read_text()) + '\n']),
]
for target_node, new_lines in sorted(repls, key=lambda x: x[0].lineno, reverse=True):
    lines[target_node.lineno - 1:target_node.end_lineno] = new_lines
# Pin only locally built cores, never hashes supplied by a peer.
cores = [root / '.tools' / 'tuntunnel-core', *root.glob('tuntunnel-core-linux-*')]
pins = sorted({hashlib.sha256(p.read_bytes()).hexdigest() for p in cores if p.is_file()})
cli = ''.join(lines).replace(marker,shared).replace('QUICK_PINS = ()', f'QUICK_PINS = {tuple(pins)!r}')
panel = {name: (root / 'src' / name).read_text() for name in ('panel_server.py', 'panel_ops.py', 'panel.html')}
for name, text in panel.items():
    if name.endswith('.py'):
        compile(text, name, 'exec')
import json
payload = base64.b64encode(zlib.compress(json.dumps(panel, ensure_ascii=False).encode(), 9)).decode()
cli = cli.replace('PANEL_B64 = None', 'PANEL_B64 = ' + repr(payload))
compile(cli, 'embedded-cli', 'exec')
template = root / 'tunnel-extra.sh'
if not template.exists():
    template = root / 'tunnel-extra.sh.orig'
original = template.read_text()
marker = "<<'__TUNNEL_EXTRA_PY__'\n"
head = original[:original.index(marker) + len(marker)]
artifact = root / 'tunnel-extra.sh'
artifact.write_text(head + cli.rstrip() + '\n__TUNNEL_EXTRA_PY__\n')
artifact.chmod(0o755)
subprocess.run(['bash', '-n', str(artifact)], check=True)
subprocess.run([str(artifact), '--help'], check=True, stdout=subprocess.DEVNULL)
print('PASS: embedded Python compile, shell syntax, launcher --help; ' + str(artifact))
