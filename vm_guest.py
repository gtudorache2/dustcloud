"""Runs inside a dedicated Linux VM, never on the database host.
This trusted supervisor is not an isolation boundary inside the VM: discard or
reset the VM between mutually untrusted jobs. The hypervisor is the boundary.
"""
import base64
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import tempfile

MAX_BUNDLE = 4 * 1024 * 1024

def bounded(command, timeout, cwd, env=None):
    process = subprocess.Popen(command, cwd=cwd, env=env, start_new_session=True,
                               stdin=subprocess.DEVNULL)
    try:
        return process.wait(timeout=timeout)
    finally:
        # Kill descendants too, including children left behind by a successful script.
        try: os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError: pass
        process.wait()

def main():
    if sys.platform != 'linux':
        raise RuntimeError('Workers currently require a dedicated Linux VM')
    detector = shutil.which('systemd-detect-virt')
    if not detector:
        raise RuntimeError('Cannot verify guest configuration: systemd-detect-virt is missing')
    check = subprocess.run([detector, '--vm'], capture_output=True, text=True, timeout=5)
    if check.returncode or check.stdout.strip() in ('none', 'wsl'):
        raise RuntimeError('Refusing to execute outside a detected virtual machine')
    if os.geteuid() == 0:
        raise RuntimeError('Use an unprivileged VM worker account, not root')
    data = sys.stdin.buffer.read(MAX_BUNDLE + 1)
    if len(data) > MAX_BUNDLE: raise ValueError('Job bundle exceeds 4 MiB')
    bundle = json.loads(data)
    timeout = int(bundle['timeout_seconds'])
    if not 1 <= timeout <= 3600: raise ValueError('Timeout must be between 1 and 3600 seconds')
    parent = Path.home()/'.hole-punch-jobs'
    parent.mkdir(mode=0o700, exist_ok=True); parent.chmod(0o700)
    with tempfile.TemporaryDirectory(prefix='job-', dir=parent) as directory:
        work = Path(directory)
        sdk = work/'sdk'; sdk.mkdir()
        owner = work/'owner'; owner.mkdir(mode=0o700)
        files = {'script.py': bundle['script'], 'bootstrap.py': bundle['bootstrap'],
                 'sdk/hole_db.py': bundle['sdk'], 'owner/identity.json': bundle['identity'],
                 'owner/ca.pem': bundle['ca'], 'owner/owner.pem': bundle['certificate'],
                 'owner/owner.key': bundle['private_key']}
        for filename, encoded in files.items():
            target = work/filename
            target.write_bytes(base64.b64decode(encoded, validate=True)); target.chmod(0o600)
        envdir = work/'.venv'
        if bounded([sys.executable,'-I','-m','venv',str(envdir)], 120, work) != 0:
            raise RuntimeError('Unable to create guest virtual environment')
        python = envdir/'bin/python'
        packages = bundle.get('packages', [])
        if not isinstance(packages, list) or any(not isinstance(p, str) or p.startswith('-') or
                                                '\n' in p for p in packages):
            raise ValueError('Packages must be requirement strings, not pip command options')
        if packages:
            if bounded([str(python),'-I','-m','pip','install','--disable-pip-version-check',
                        '--no-input',*packages], 180, work) != 0:
                raise RuntimeError('Guest dependency installation failed')
        # No SSH_AUTH_SOCK, server signing key, host environment, or host path is passed to user code.
        env = {key: os.environ[key] for key in ('PATH','LANG','TZ') if key in os.environ}
        env['HOME'] = str(work)
        variables = bundle.get('variables', {})
        if not isinstance(variables, dict) or any(not isinstance(k,str) or not isinstance(v,str)
                                                 for k,v in variables.items()):
            raise ValueError('Environment variables must be string pairs')
        reserved = ('HOLE_', 'PYTHON', 'LD_', 'DYLD_', 'SSH_')
        for key, value in variables.items():
            if key in ('PATH','HOME') or key.startswith(reserved):
                raise ValueError('Reserved environment variable: ' + key)
            env[key] = value
        args = bundle.get('args', [])
        if not isinstance(args, list) or any(not isinstance(v,str) for v in args):
            raise ValueError('Script args must be strings')
        return bounded([str(python),'-I',str(work/'bootstrap.py'),str(sdk),
                        str(owner/'identity.json'),str(work/'script.py'),*args], timeout, work, env)

if __name__ == '__main__':
    try: sys.exit(main())
    except subprocess.TimeoutExpired:
        sys.exit('VM job timed out; VM must be reset before running untrusted code again')
    except Exception as error:
        sys.exit(str(error))
