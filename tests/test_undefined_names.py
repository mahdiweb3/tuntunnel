from pathlib import Path
ROOT = Path(__file__).resolve().parent.parent
import ast,builtins,sys
for f in sys.argv[1:] or [str(ROOT / 'src' / x) for x in ('cli.py','bench.py','bundle_runner.py')]:
    t=ast.parse(open(f).read())
    d=set(dir(builtins))|{'__file__'}
    for n in ast.walk(t):
        if isinstance(n,ast.Import): d|={x.asname or x.name.split('.')[0] for x in n.names}
        elif isinstance(n,ast.ImportFrom): d|={x.asname or x.name for x in n.names}
        elif isinstance(n,(ast.FunctionDef,ast.ClassDef,ast.AsyncFunctionDef)): d.add(n.name)
        elif isinstance(n,ast.Name) and isinstance(n.ctx,ast.Store): d.add(n.id)
        elif isinstance(n,ast.arg): d.add(n.arg)
        elif isinstance(n,ast.ExceptHandler) and n.name: d.add(n.name)
    print(f,sorted({n.id for n in ast.walk(t) if isinstance(n,ast.Name) and isinstance(n.ctx,ast.Load) and n.id not in d}))

# regression: v2.8.0 shipped an AGENT string without `import hashlib`; the string is only compiled on remote hosts.
s = open(ROOT / 'src' / 'bench.py').read()
a = s.index("AGENT = r'''") + 12
board = next(ast.literal_eval(n.value) for n in ast.parse(s).body
             if isinstance(n, ast.Assign) and getattr(n.targets[0], 'id', None) == 'BOARD_UI')
t = ast.parse(s[a:s.index("'''", a)].replace('# @BOARD_UI@', board).replace('@TT_VERSION@', '0'))
d = set(dir(builtins))
for n in ast.walk(t):
    if isinstance(n, ast.Import): d |= {x.asname or x.name.split('.')[0] for x in n.names}
    elif isinstance(n, ast.ImportFrom): d |= {x.asname or x.name for x in n.names}
    elif isinstance(n, (ast.FunctionDef, ast.ClassDef)): d.add(n.name)
    elif isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store): d.add(n.id)
    elif isinstance(n, ast.arg): d.add(n.arg)
    elif isinstance(n, ast.ExceptHandler) and n.name: d.add(n.name)
bad = sorted({n.id for n in ast.walk(t) if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load) and n.id not in d})
assert not bad, f'AGENT undefined names: {bad}'
print('PASS: no undefined names in cli.py, bench.py, bundle_runner.py, embedded AGENT')
