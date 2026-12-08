"""Trusted supervisor installed inside an expendable Linux VM; never a host runner."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from vm_guest import bounded

def verify_vm():
    if sys.platform!='linux': raise RuntimeError('A dedicated Linux VM is required')
    detector=shutil.which('systemd-detect-virt')
    if not detector: raise RuntimeError('VM detector missing')
    result=subprocess.run([detector,'--vm'],capture_output=True,text=True,timeout=5)
    if result.returncode or result.stdout.strip() in ('none','wsl',''): raise RuntimeError('VM verification failed')
    if os.geteuid()==0: raise RuntimeError('Worker must be unprivileged')

def main():
    verify_vm()
    job=json.loads(Path(sys.argv[1]).read_text())
    timeout=int(job.get('timeout',60))
    if not 1<=timeout<=300: raise ValueError('Timeout must be 1..300 seconds')
    database_config=Path(job['config']['database_config']).resolve()
    # This path is local administrator configuration; never taken from the signed job payload.
    packages=job.get('packages',[])
    if not isinstance(packages,list) or any(not isinstance(p,str) or p.startswith('-') or '\n' in p or '\r' in p for p in packages): raise ValueError('Invalid pip requirements')
    with tempfile.TemporaryDirectory(prefix='environment-') as directory:
        work=Path(directory)
        if bounded([sys.executable,'-I','-m','venv',str(work/'venv')],90,work): raise RuntimeError('venv failed')
        python=work/'venv/bin/python'
        # The packet database SDK needs cryptography inside the environment.
        if bounded([str(python),'-I','-m','pip','install','--no-input','--disable-pip-version-check','cryptography>=44',*packages],180,work): raise RuntimeError('pip failed')
        launcher=work/'launch.py'
        script=Path(job['script']);project=script.parent
        if job.get('files') is not None:
            from project_runner import validate_project
            validate_project(job['files'],job.get('entry'));project=work/'project';project.mkdir()
            for name,content in job['files'].items():
                target=project/name;target.parent.mkdir(parents=True,exist_ok=True);target.write_text(content,encoding='utf-8')
            script=project/job['entry']
        launcher.write_text("import sys,json\nsys.path.insert(0, "+repr(str(HERE))+")\nfrom peer_api import load\nfrom peer_packets import Database\nfrom project_runner import execute\n_, packets=load("+repr(str(database_config))+")\nresult=execute("+repr(str(script))+",Database(packets),"+repr(job.get('run_context',{}))+","+repr(job.get('debug'))+",project_root="+repr(str(project))+")\nopen("+repr(job['output'])+",'w').write(json.dumps(result,allow_nan=False))\nsys.exit(result['exit_code'])\n")
        env={'PATH':os.defpath,'HOME':str(work),'LANG':'C.UTF-8'}
        if job.get('thread_broker'):
            env.update(PEER_THREADS_SOCKET=job['thread_broker']['socket'],PEER_THREADS_TOKEN=job['thread_broker']['token'])
        return bounded([str(python),'-I',str(launcher)],timeout,work,env)
if __name__=='__main__':
    try: sys.exit(main())
    except Exception as error: sys.exit(str(error))
