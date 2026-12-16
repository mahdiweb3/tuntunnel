import io, sys
from pathlib import Path
from unittest.mock import patch
from contextlib import redirect_stdout
sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'src'))
import cli


def check():
    paths = ['00','2 1 1 00','2 2 00','3 00','4 7 1 00','5 6 00','6 3 00','7 00','2 1 0 00']
    with patch.object(cli,'latest_release_version',return_value=cli.VERSION), patch.object(cli,'all_tunnels',return_value=[]), patch.object(cli,'show_system_header',return_value=0), patch.object(cli,'root_required'), patch.object(cli,'install_manager',side_effect=AssertionError):
        for path in paths:
            out=io.StringIO()
            with patch('builtins.input',side_effect=path.split()+['0']), redirect_stdout(out):
                cli.wizard()
            assert out.getvalue().count('◆ Main Menu')==2 and out.getvalue().count('Exiting TunTunnel')==1,path
    with patch('builtins.input',return_value='0'):
        assert cli.prompt('Hours',zero_is_value=True,validator=int)==0
    with patch('builtins.input',return_value='00'), redirect_stdout(io.StringIO()):
        for fn in (lambda:cli.prompt('Hours',zero_is_value=True), lambda:cli.choose('Test',[('00','item')]),lambda:cli.transport_grid(['tcp'],None,False),lambda:cli.confirm_install(False)):
            try: fn()
            except cli.MainMenu: continue
            raise AssertionError('00 did not unwind')
    print('PASS menu navigation and zero-as-value')

if __name__=='__main__': check()
