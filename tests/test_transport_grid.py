import io, os, re, sys
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'src'))
import cli


def check(app):
    for direction in ('direct', 'reverse', None):
        keys = [k for k in app.CREATE_PROFILES if not direction or app.profile_direction(k) == direction]
        for w, h in [(80, 24), (120, 32), (180, 40)]:
            buf = io.StringIO()
            cells = []
            def next_page(*args):
                lines = re.sub(r'\x1b\[[0-9;]*[a-zA-Z]', '', buf.getvalue()).splitlines()
                assert len(lines) < h and max(map(len, lines)) < w, (w,h,len(lines))
                cells.extend(re.findall(r'(\d+) (\S+)', '\n'.join(lines[1:])))
                buf.seek(0); buf.truncate()
                if len(cells)<len(keys):
                    assert 'n/p' in lines[0]
                    return 'n'
                return str(len(keys))
            with patch('shutil.get_terminal_size', return_value=os.terminal_size((w, h))), patch('builtins.input', side_effect=next_page), redirect_stdout(buf):
                assert app.choose('Select Transport Method', [(k,k) for k in keys]) == keys[-1]
            assert sorted(int(i) for i,_ in cells) == list(range(1,len(keys)+1)), cells[:2]
            assert len(set(name for _,name in cells)) == len(keys)
            if w == 180:
                assert all(keys[int(i)-1] == name for i,name in cells)
    with redirect_stdout(io.StringIO()) as out, patch('builtins.input', side_effect=[keys[0], '', '2', '0']):
        assert app.transport_grid(keys, keys[0], False) == keys[1]
        try:
            app.transport_grid(keys, None, False)
        except app.Back:
            pass
        else:
            raise AssertionError('missing Back')
        assert '[0] Back' in out.getvalue()
    print('PASS transport grid', len(keys))

if __name__ == '__main__':
    check(cli)
