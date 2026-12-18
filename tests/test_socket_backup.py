import socket, sys, tempfile
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'src'))
import cli
with tempfile.TemporaryDirectory() as tmp, socket.socket(socket.AF_UNIX) as sock:
    root=Path(tmp); src=root/'tunnel'; src.mkdir(); dst=root/'backup'
    (src/'pair.json').write_text('{}'); sock.bind(str(src/'client.sock'))
    getattr(cli,'copy_tunnel',cli.shutil.copytree)(src,dst)
    assert (dst/'pair.json').read_text()=='{}' and not (dst/'client.sock').exists()
    print('PASS live socket excluded')
