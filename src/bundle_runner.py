"""Run one tunnel bundle; child failure stops the whole bundle for systemd restart."""
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import time


def main(path):
    manifest = Path(path)
    commands = json.loads(manifest.read_text())
    if not isinstance(commands, list) or not commands:
        raise ValueError('Empty tunnel bundle')
    for argv in commands:
        if not isinstance(argv, list) or not argv or not all(isinstance(a, str) and a for a in argv):
            raise ValueError('Invalid bundle command')
    if len(commands) == 1:
        os.chdir(manifest.parent)
        os.execvp(commands[0][0], commands[0])
    children = []
    stopping = False

    def stop(signum, frame):
        nonlocal stopping
        stopping = True

    for signum in (signal.SIGTERM, signal.SIGINT):
        signal.signal(signum, stop)
    try:
        for argv in commands:
            if stopping:
                return 0
            children.append(subprocess.Popen(argv, cwd=manifest.parent, start_new_session=True))
        while not stopping:
            for child in children:
                status = child.poll()
                if status is not None:
                    print(f'Tunnel component exited: status={status}', file=sys.stderr)
                    return status if 0 < status < 126 else 1
            time.sleep(.1)
        return 0
    finally:
        for child in children:
            if child.poll() is None:
                try:
                    os.killpg(child.pid, signal.SIGTERM)
                except ProcessLookupError:
                    pass
        deadline = time.monotonic() + 5
        for child in children:
            try:
                child.wait(timeout=max(.01, deadline - time.monotonic()))
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(child.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                child.wait()


if __name__ == '__main__':
    sys.exit(main(sys.argv[1]))
