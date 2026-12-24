"""Control an existing, dedicated Windows quick-test installation (Python 3.11+)."""

import argparse
import datetime as dt
import http.client
import json
import msvcrt
import os
from pathlib import Path
import shutil
import subprocess as sp
import sys
import time
import tomllib
from urllib.parse import urlsplit
import webbrowser


# Check the executable path as well as the saved PID. Keep a handle open while
# stopping the process, so PID recycling cannot target another application.
PROCESS = r"""
$ErrorActionPreference = 'Stop'
$exe = $env:LOCAL_EXE
$matchesHere = @(Get-Process -Name ([IO.Path]::GetFileNameWithoutExtension($exe)) -ErrorAction SilentlyContinue |
    Where-Object { $_.Path -eq $exe })
if ($matchesHere.Count -eq 0) { '0'; exit 0 }
if ($matchesHere.Count -ne 1) { exit 1 }
$p = $matchesHere[0]
$null = $p.Handle
if ($p.Path -ne $exe -or $p.Id -ne [int]$env:LOCAL_PID) { exit 1 }
if ($env:LOCAL_STOP -eq 'yes') {
    $p.Kill()
    if (!$p.WaitForExit(10000)) { exit 1 }
}
$p.Id
"""


def process(kind, stop=False):
    pidfile = root / f'{kind}.pid'
    saved = pidfile.read_text().strip() if pidfile.exists() else '0'
    result = sp.run(['powershell.exe', '-NoProfile', '-NonInteractive', '-Command', PROCESS],
                    env=dict(env, LOCAL_EXE=str(exe(kind)), LOCAL_PID=saved,
                             LOCAL_STOP='yes' if stop else 'no'), capture_output=True, timeout=20)
    if result.returncode or not result.stdout.strip().isdigit():
        raise RuntimeError(f'Cannot verify {kind} ownership. Check its executable and PID file.')
    if stop:
        pidfile.unlink(missing_ok=True)
    return int(result.stdout)


def exe(kind):
    return root / 'bin' / f'ainguard-{kind}.exe'


def launch(kind, args, **extra):
    with (logs / f'{kind}.log').open('ab') as log:
        child = sp.Popen([exe(kind), *args], cwd=root, env=dict(env, **extra),
                         stdin=sp.DEVNULL, stdout=log, stderr=sp.STDOUT,
                         creationflags=sp.DETACHED_PROCESS | sp.CREATE_NEW_PROCESS_GROUP)
    (root / f'{kind}.pid').write_text(str(child.pid))
    print(f'Started {kind} (PID {child.pid}).', flush=True)
    return child


def postgres(action, *args):
    result = sp.run([root / 'pgsql/bin/pg_ctl.exe', '-D', root / 'pg-data', action, *args],
                    cwd=root, env=env, stdin=sp.DEVNULL, stdout=sp.DEVNULL, stderr=sp.DEVNULL,
                    creationflags=sp.DETACHED_PROCESS | sp.CREATE_NEW_PROCESS_GROUP, timeout=75)
    if action == 'status' and result.returncode == 3:
        return False
    if result.returncode:
        raise RuntimeError(f'PostgreSQL {action} failed. Check logs/postgres.log.')
    return True


def wait_for(label, check, child=None, seconds=30):
    deadline = time.monotonic() + seconds
    while True:
        if child and child.poll() is not None:
            raise RuntimeError(f'{label} exited. Check the logs.')
        if check():
            return
        if time.monotonic() >= deadline:
            raise RuntimeError(f'Timed out waiting for {label}. Check the logs.')
        time.sleep(0.5)


def owns_listener(port, pid):
    rows = sp.check_output(['netstat.exe', '-ano', '-p', 'TCP'], timeout=10).splitlines()
    target = f'127.0.0.1:{port}'.encode()
    return any(len(cols) == 5 and cols[1] == target and cols[2] == b'0.0.0.0:0'
               and cols[4] == str(pid).encode() for cols in map(bytes.split, rows))


def request(port, path, token=None):
    # Direct loopback only: no redirects, environment proxies or token in URLs.
    conn = http.client.HTTPConnection('127.0.0.1', port, timeout=3)
    try:
        conn.request('GET', path, headers={'Authorization': 'Bearer ' + token} if token else {})
        response = conn.getresponse()
        if response.status != 200:
            raise RuntimeError(f'Console returned HTTP {response.status} for {path}.')
        return json.load(response)
    except (OSError, http.client.HTTPException):
        return None
    finally:
        conn.close()


def install():
    """Keep shortcuts independent of subsequent changes to the Git checkout."""
    for name in ('node.toml', 'console-token.txt', 'agent-data/config.toml', 'pgsql/bin/pg_ctl.exe',
                 'bin/ainguard-node.exe', 'bin/ainguard-agent.exe'):
        if not (root / name).is_file():
            raise RuntimeError(f'Missing {name}. Configure the quick-test installation first.')
    controller = root / 'windows-local.py'
    if Path(__file__).resolve() != controller:
        shutil.copyfile(__file__, controller)
    links = r"""
$ErrorActionPreference = 'Stop'
$desktop = [Environment]::GetFolderPath('DesktopDirectory')
$shell = New-Object -ComObject WScript.Shell
foreach ($action in 'Start', 'Status', 'Stop') {
    $path = Join-Path $desktop "AInguard - $action.lnk"
    $link = $shell.CreateShortcut($path)
    $arguments = '-I "{0}" {1} --root "{2}" --interactive' -f $env:LOCAL_SCRIPT, $action.ToLowerInvariant(), $env:LOCAL_ROOT
    if ($action -eq 'Start') { $arguments += ' --open' }
    if ((Test-Path -LiteralPath $path) -and $link.Arguments -ne $arguments) {
        throw "An unrelated shortcut already exists: $path"
    }
    $link.TargetPath = $env:LOCAL_PYTHON
    $link.Arguments = $arguments
    $link.WorkingDirectory = $env:LOCAL_ROOT
    $link.Description = "$action the local AInguard test environment"
    $link.IconLocation = Join-Path $env:SystemRoot ('System32\shell32.dll,' + @{Start=137; Status=23; Stop=27}[$action])
    $link.Save()
    Write-Host "Installed $path"
}
"""
    sp.run(['powershell.exe', '-NoProfile', '-NonInteractive', '-Command', links], check=True,
           env=dict(env, LOCAL_SCRIPT=str(controller), LOCAL_ROOT=str(root), LOCAL_PYTHON=sys.executable))


def run(action):
    if action == 'install':
        return install()
    pg = postgres('status')
    node, agent = process('node'), process('agent')
    if action == 'stop':
        if pg:
            info = (root / 'pg-data/postmaster.pid').read_text().splitlines()
            if Path(info[1]).resolve() != (root / 'pg-data').resolve() or not owns_listener(int(info[3]), int(info[0])):
                raise RuntimeError('Could not verify the dedicated PostgreSQL cluster.')
        for kind in ('agent', 'node'):
            process(kind, stop=True)
        if pg:
            postgres('stop', '-m', 'fast', '-w')
        print('Agent, node and dedicated PostgreSQL cluster stopped.')
        return

    print('PostgreSQL:', 'running' if pg else 'stopped', '| Node PID:', node or 'stopped',
          '| Agent PID:', agent or 'stopped', flush=True)
    if action == 'status' and not node:
        return
    config = tomllib.loads((root / 'node.toml').read_text(encoding='utf-8-sig'))
    enrolled = tomllib.loads((root / 'agent-data/config.toml').read_text(encoding='utf-8-sig'))
    db = urlsplit(config['database_url'])
    web = urlsplit('http://' + config['listen_web'])
    if (db.hostname != '127.0.0.1' or not db.port or not web.port
            or any(not config[k].startswith('127.0.0.1:') for k in
                   ('listen_agent', 'listen_enroll', 'listen_web'))
            or enrolled['node_url'].rstrip('/') != 'https://' + config['listen_agent']):
        raise RuntimeError('Expected a dedicated loopback setup with matching node and agent ports.')
    token = (root / 'console-token.txt').read_text(encoding='utf-8-sig').strip()
    if not token or not token.isascii() or not token.isprintable():
        raise RuntimeError('Check console-token.txt.')
    if not pg:
        if action == 'status':
            raise RuntimeError('The dedicated database is offline.')
        postgres('start', '-l', logs / 'postgres.log', '-o', f'-h 127.0.0.1 -p {db.port}', '-w')
    pg_pid = int((root / 'pg-data/postmaster.pid').read_text().splitlines()[0])
    if not owns_listener(db.port, pg_pid):
        raise RuntimeError('PostgreSQL is not listening on the configured loopback port.')
    child = None
    if not node:
        child = launch('node', ['--config', root / 'node.toml', 'serve'], AINGUARD_WEB_TOKEN=token)
        node = child.pid
    wait_for('node', lambda: owns_listener(web.port, node) and
             (request(web.port, '/healthz') or {}).get('status') == 'ok', child)
    url = f'http://127.0.0.1:{web.port}'
    print('Healthy console:', url, flush=True)
    baseline = dt.datetime.now(dt.timezone.utc) if not agent else None
    child = None
    if not agent:
        if action == 'status':
            return
        child = launch('agent', ['run', '--dir', root / 'agent-data'])

    def connected():
        if not owns_listener(web.port, node):
            raise RuntimeError('Console listener changed.')
        for row in request(web.port, '/api/agents', token) or []:
            if row['id'] == enrolled['agent_id'] and row['connected'] and row['last_seen_at']:
                if baseline is None or dt.datetime.fromisoformat(row['last_seen_at']) >= baseline:
                    print('Agent connected. Mode:', row['mode'], '| Last seen:', row['last_seen_at'])
                    return True
        return False

    wait_for('agent check-in', connected, child, 3 if action == 'status' else 40)
    if action == 'start' and args.open:
        webbrowser.open(url)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=['install', 'start', 'stop', 'status'])
    parser.add_argument('--root', type=Path, default=Path(os.environ['LOCALAPPDATA']) / 'AInguard/quick-test')
    parser.add_argument('--open', action='store_true', help='Open the console after startup')
    parser.add_argument('--interactive', action='store_true', help='Pause for status or errors')
    args = parser.parse_args()
    root = args.root.resolve()
    logs = root / 'logs'
    env = {k: v for k, v in os.environ.items() if not k.startswith(('AINGUARD_', 'PG'))}
    env['RUST_LOG'] = 'info'
    code = 0
    try:
        if not (root / 'pg-data/PG_VERSION').is_file():
            raise RuntimeError('No initialized quick-test installation at ' + str(root))
        logs.mkdir(exist_ok=True)
        with (root / 'lifecycle.lock').open('a+b') as lock:
            try:
                msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
            except OSError:
                raise RuntimeError('Another local control operation is running.') from None
            run(args.action)
    except RuntimeError as error:
        print('Error:', error)
        code = 1
    except (OSError, ValueError, KeyError, sp.SubprocessError) as error:
        print('Check the local configuration and logs:', type(error).__name__, logs)
        code = 1
    if args.interactive and (code or args.action == 'status'):
        input('Press Enter to close...')
    sys.exit(code)
