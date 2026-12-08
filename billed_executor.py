"""Billable VM execution with no credentials, host network, or result keys in the guest process."""
import base64
import contextlib
import hashlib
import json
import os
from pathlib import Path
import re
import selectors
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time

BOOTSTRAP = r'''
import json,sys
sys.path.insert(0,'/')
from guest_policy import install
import os
install(lock_affinity=os.environ.get('PEER_LOCK_AFFINITY')=='1')
# Disable automatic site startup until the process filter is active, including
# package .pth hooks. Restore the venv prefix and load its packages afterward.
sys.prefix=sys.exec_prefix='/venv'
import site
site.addsitedir('/venv/lib/python'+str(sys.version_info.major)+'.'+str(sys.version_info.minor)+'/site-packages')
state=json.load(open('/input.json')); operations=[]
class DB:
 @property
 def name(self): return settings.get('network','database')
 def tables(self): return list(state)
 def items(self,table): return list(state.get(table,{}).items())
 def get(self,table,key,default=None): return state.get(table,{}).get(key,default)
 def create_table(self,table): state.setdefault(table,{}); operations.append({'op':'create_table','table':table}); return True
 def put(self,table,key,value): state.setdefault(table,{})[key]=value; operations.append({'op':'put','table':table,'key':key,'value':value}); return True
 def delete(self,table,key): found=key in state.get(table,{}); state.get(table,{}).pop(key,None); operations.append({'op':'delete','table':table,'key':key}); return found
from project_runner import execute
settings=json.load(open('/execution.json'))
context=json.load(open('/run-context.json'));database=DB()
from native_files import NativeFiles
fuse_mode=settings.get('filesystem_backend')=='fuse'
capture=None if fuse_mode else NativeFiles(database,settings.get('source_root') or '/runs/'+str(context.get('request','output')))
if capture:capture.seed()
result=execute('/project/'+settings['entry'],database,context,settings.get('debug'),project_root='/project',source_root=settings.get('source_root'))
if capture:
 try:result['native_files']=capture.collect()
 except Exception as error:
  result.update(exit_code=1,error='Native output collection failed: '+str(error))
result['operations']=operations
sys.__stdout__.write(json.dumps(result,allow_nan=False))
'''

_wheel_cache_lock=threading.Lock()


def cached_wheels(packages,destination):
    """Reuse binary wheels without sharing a mutable environment across jobs."""
    key=hashlib.sha256(json.dumps([sys.version_info[:2],sorted(packages)],default=list).encode()).hexdigest()
    root=Path(tempfile.gettempdir())/('peer-wheel-cache-'+str(os.getuid()))
    with _wheel_cache_lock:
        root.mkdir(mode=0o700,exist_ok=True)
        if root.is_symlink() or root.stat().st_uid!=os.getuid() or root.stat().st_mode&0o077:
            raise PermissionError('Unsafe dependency cache directory')
        cached=root/key
        if not cached.is_dir():
            with tempfile.TemporaryDirectory(prefix='download-',dir=root) as staging:
                status,output=run_bounded([sys.executable,'-I','-m','pip','--isolated','download','--only-binary=:all:','--disable-pip-version-check','--retries','0','--timeout','15','--dest',staging,*packages],120,memory_limit_mb=2048,file_limit_mb=1024)
                if status:raise dependency_failure('Binary dependency download failed',status,output)
                os.rename(staging,cached)
        for wheel in cached.iterdir():
            if not wheel.is_file() or wheel.is_symlink() or wheel.suffix!='.whl':raise ValueError('Invalid wheel cache contents')
            shutil.copy2(wheel,destination/wheel.name)


_LIMITED_LAUNCH = '''
import json,os,resource,sys
args=json.loads(sys.argv[1]);command=args['command']
cores=args['cores']
if cores:
 available=sorted(os.sched_getaffinity(0))
 os.sched_setaffinity(0,available[:cores])
for limit,value in ((resource.RLIMIT_AS,args['memory']*1048576),
                    (resource.RLIMIT_FSIZE,args['files']*1048576),
                    (resource.RLIMIT_NOFILE,128),
                    (resource.RLIMIT_CPU,args['timeout']+2)):
 resource.setrlimit(limit,(value,value))
os.execvpe(command[0],command,os.environ)
'''


def run_bounded(command,timeout,fds=(),maximum=1024*1024,memory_limit_mb=768,file_limit_mb=32,cpu_cores=0,separate_stderr=False):
    # Never use preexec_fn: fork-time Python callbacks can deadlock when the
    # peer has network/replication/worker threads. An isolated launcher sets
    # resource limits and execs the requested command instead.
    launch=[sys.executable,'-I','-S','-c',_LIMITED_LAUNCH,json.dumps(dict(command=list(command),cores=cpu_cores,memory=memory_limit_mb,files=file_limit_mb,timeout=timeout))]
    process=subprocess.Popen(launch,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE if separate_stderr else subprocess.STDOUT,
                             start_new_session=True,pass_fds=fds,
                             env={'PATH':os.defpath,'HOME':'/tmp','LANG':'C.UTF-8','PYTHONNOUSERSITE':'1'})
    selector=selectors.DefaultSelector();selector.register(process.stdout,selectors.EVENT_READ)
    errors=bytearray()
    if separate_stderr:selector.register(process.stderr,selectors.EVENT_READ)
    data=bytearray();deadline=time.monotonic()+timeout
    try:
        while selector.get_map():
            if time.monotonic()>deadline:raise TimeoutError('Isolated job timed out')
            for key,_ in selector.select(.1):
                block=os.read(key.fileobj.fileno(),8192)
                if not block:selector.unregister(key.fileobj);continue
                (errors if key.fileobj is process.stderr else data).extend(block)
                if len(data)+len(errors)>maximum:raise ValueError('Isolated output limit exceeded')
        process.wait(timeout=max(.1,deadline-time.monotonic()))
        if separate_stderr:return process.returncode,bytes(data),bytes(errors)
        return process.returncode,bytes(data)
    finally:
        selector.close()
        try:os.killpg(process.pid,signal.SIGKILL)
        except ProcessLookupError:pass
        process.wait();process.stdout.close()
        if process.stderr:process.stderr.close()


def dependency_failure(stage,status,output):
    # Return bounded diagnostics from pip, never command environments or credentials.
    text=output.decode('utf-8',errors='replace')
    text=re.sub(r'https?://\S+','[package URL]',text)
    lines=[line.strip() for line in text.splitlines() if line.strip()]
    return RuntimeError(stage+' (exit '+str(status)+'): '+'\n'.join(lines[-8:])[-2000:])


def hash_runtime_mounts():
    """Prepare HPHash outside the guest; expose only its read-only runtime."""
    from protocol_hash import digest
    # AVX2 may need a native build. Do this before the guest's process policy
    # forbids compiler execution and before its sources become read-only.
    digest(b'')
    root=Path(__file__).resolve().parent
    return ['--ro-bind',str(root/'protocol_hash.py'),'/protocol_hash.py',
            '--dir','/vendor',
            '--ro-bind',str(root/'vendor'/'hphash512_crossmix'),'/vendor/hphash512_crossmix',
            '--setenv','HPHASH_BACKEND',os.environ.get('HPHASH_BACKEND','avx2')]


def run(code,snapshot,packages,timeout=60,protected_paths=(),thread_broker=None,run_context=None,files=None,entry=None,debug=None,compiled=None,source_root=None,allow_failure=False,network=None,memory_limit_mb=768,resource_config=None):
    from worker_resources import settings
    resources=settings(resource_config or {})
    filesystem_backend=(resource_config or {}).get('filesystem_backend','legacy')
    if filesystem_backend not in ('legacy','fuse'):
        raise ValueError('filesystem_backend must be legacy or fuse')
    if filesystem_backend=='fuse':
        from fuse_worker import FUSESession
        if not FUSESession.available():
            raise RuntimeError('Required DBFS FUSE filesystem is unavailable; no fallback to legacy interception')
    if resource_config is not None:memory_limit_mb=resources['memory_limit_mb']
    from peer_vm import verify_vm
    verify_vm()
    from guest_policy import require_support
    require_support()
    if type(memory_limit_mb) is not int or not 256<=memory_limit_mb<=16384:raise ValueError('Worker memory limit must be 256–16384 MiB')
    bwrap=shutil.which('bwrap')
    if not bwrap or not hasattr(os,'memfd_create'):raise RuntimeError('Billable jobs require bubblewrap and Linux memfd support; no insecure fallback')
    if not Path(sys.base_prefix).resolve().is_relative_to('/usr'):raise RuntimeError('Billable runner requires system Python under /usr')
    for protected in protected_paths:
        if any(Path(protected).resolve().is_relative_to(root) for root in ('/usr','/bin','/lib','/lib64')):
            raise RuntimeError('Credential files must be outside the sandbox system-library mounts')
    if type(timeout) is not int or not 1<=timeout<=300:raise ValueError('Timeout must be 1–300 seconds')
    if not isinstance(packages,list) or len(packages)>16 or any(not isinstance(p,str) or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]*(\[[A-Za-z0-9_,.-]+\])?([<>=!~]{1,2}[A-Za-z0-9.*+!_-]+(,[<>=!~]{1,2}[A-Za-z0-9.*+!_-]+)*)?',p) for p in packages):raise ValueError('Billable jobs allow up to sixteen binary-wheel package requirements; no URLs, paths, options, or source builds')
    source=json.dumps(snapshot,allow_nan=False).encode()
    from project_runner import validate_project
    if compiled is not None:
        import importlib.util,base64
        from project_compile import validate_compiled
        entry=entry or 'main.pyc';validate_compiled(compiled,entry,importlib.util.MAGIC_NUMBER.hex())
        project_data={name:base64.b64decode(data,validate=True) for name,data in compiled.items()}
    else:
        files=files if files is not None else {'main.py':code.decode('utf-8')};entry=entry or 'main.py'
        validate_project(files,entry);project_data={name:data.encode() for name,data in files.items()}
    if len(source)>4*1024*1024 or len(code)>1024*1024:raise ValueError('Billable input/script limit exceeded')
    with tempfile.TemporaryDirectory(prefix='billed-') as directory:
        work=Path(directory);venv=work/'venv';wheels=work/'wheels';wheels.mkdir()
        status,_=run_bounded([sys.executable,'-I','-m','venv',str(venv)],90)
        if status:raise RuntimeError('Unable to create isolated venv')
        if packages:
            cached_wheels(packages,wheels)
        base=[bwrap,'--unshare-all','--die-with-parent','--new-session','--clearenv','--setenv','PATH','/venv/bin:/usr/bin',
              '--setenv','HOME','/tmp','--setenv','LANG','C.UTF-8']
        for root in ('/usr','/bin','/lib','/lib64'):
            if Path(root).exists():base+=['--ro-bind',root,root]
        base+=['--proc','/proc','--dev','/dev','--size',str(resources['scratch_limit_mb']*1024*1024),'--tmpfs','/tmp','--size',str(resources['scratch_limit_mb']*1024*1024),'--tmpfs','/work','--chdir','/work']
        if packages:
            # Large wheels need more scratch space than the script's 16 MiB /tmp.
            # This private directory exists only during installation, is removed
            # with the job, and is never mounted into the script runtime.
            install_tmp=work/'install-tmp';install_tmp.mkdir()
            status,output=run_bounded(base+['--bind',str(install_tmp),'/tmp','--bind',str(venv),'/venv','--ro-bind',str(wheels),'/wheels',
                                      '/venv/bin/python','-I','-m','pip','--isolated','install','--no-compile','--no-index','--find-links','/wheels',*packages],300,memory_limit_mb=2048,file_limit_mb=resources['install_file_limit_mb'])
            if status:raise dependency_failure('Isolated binary dependency installation failed',status,output)
        descriptors=[]
        try:
            command=base+['--ro-bind',str(venv),'/venv']
            if resources['cpu_cores']:command+=['--setenv','PEER_LOCK_AFFINITY','1']
            gpu=resources['gpu_mode']
            if gpu!='disabled':
                if gpu.startswith('/dev/dri/'):command+=['--dir','/dev/dri']
                command+=['--dev-bind',gpu,gpu]
                if gpu=='/dev/dxg':command+=['--setenv','LD_LIBRARY_PATH','/usr/lib/wsl/lib']
            command+=['--ro-bind',str(Path(__file__).with_name('peer_threads.py')),'/peer_threads.py']
            for module in ('project_runner','dbfs','worker_stdlib','native_files','guest_policy'):command+=['--ro-bind',str(Path(__file__).with_name(module+'.py')),'/'+module+'.py']
            command+=hash_runtime_mounts()
            command+=['--ro-bind',str(Path(__file__).with_name('http_tunnel.py')),'/http_tunnel.py']
            command+=['--ro-bind',str(Path(__file__).with_name('socks_tunnel.py')),'/socks_tunnel.py']
            command+=['--dir','/project']
            for name in project_data:
                parent=Path(name).parent
                if str(parent)!='.':command+=['--dir','/project/'+parent.as_posix()]
            if thread_broker:
                command+=['--bind',thread_broker['socket'],'/thread-broker.sock','--setenv','PEER_THREADS_SOCKET','/thread-broker.sock',
                          '--setenv','PEER_THREADS_TOKEN',thread_broker['token']]
                if thread_broker.get('http'):
                    command+=['--setenv','PEER_HTTP_SOCKET','/thread-broker.sock','--setenv','PEER_HTTP_TOKEN',thread_broker['token']]
                if thread_broker.get('socks'):
                    command+=['--setenv','PEER_SOCKS_SOCKET','/thread-broker.sock','--setenv','PEER_SOCKS_TOKEN',thread_broker['token']]
            inputs=[('/input.json',source),('/launch.py',BOOTSTRAP.encode()),('/run-context.json',json.dumps(run_context or {}).encode()),('/execution.json',json.dumps(dict(entry=entry,debug=debug,source_root=source_root,network=network,filesystem_backend=filesystem_backend)).encode())]+[('/project/'+name,data) for name,data in project_data.items()]
            for name,data in inputs:
                fd=os.memfd_create('billed-input',0)
                with os.fdopen(os.dup(fd),'wb') as stream:stream.write(data)
                os.lseek(fd,0,os.SEEK_SET);descriptors.append(fd)
                command+=['--ro-bind-data',str(fd),name]
            # Installed wheels cannot replace the interpreter used to enter the
            # policy gate. Only the read-only system interpreter starts jobs.
            fuse_context=(FUSESession(work,snapshot,source_root or '/runs/'+str((run_context or {}).get('request','output')))
                          if filesystem_backend=='fuse' else contextlib.nullcontext(None))
            with fuse_context as mounted:
                if mounted:
                    command+=['--bind',str(mounted.mount),'/work','--setenv','PEER_REQUIRE_LANDLOCK','1']
                status,raw,native_stderr=run_bounded(command+[str(Path(sys.executable).resolve()),'-I','-B','-S','/launch.py'],timeout,tuple(descriptors),memory_limit_mb=memory_limit_mb,file_limit_mb=resources['file_limit_mb'],cpu_cores=resources['cpu_cores'],separate_stderr=True)
                if status:raise dependency_failure('Isolated execution failed',status,native_stderr)
                result=json.loads(raw)
                if native_stderr and isinstance(result,dict):result['stderr']=(result.get('stderr','')+native_stderr.decode('utf-8','replace'))[:262144]
                if not isinstance(result,dict) or result.get('exit_code')!=0 and not allow_failure:raise RuntimeError('Script failed; no invoice created')
                if not isinstance(result.get('operations'),list):raise ValueError('Invalid staged result')
                if mounted:
                    native_operations=mounted.operations()
                    guest_paths={(op.get('table'),op.get('key')) for op in result['operations'] if op.get('key') is not None}
                    native_paths={(op.get('table'),op.get('key')) for op in native_operations if op.get('key') is not None}
                    if guest_paths & native_paths:
                        raise ValueError('DBFS and native FUSE operations conflict on the same file')
                    result['operations'].extend(native_operations)
                    result['native_files']=dict(backend='fuse',operations=len(native_operations))
                return result
        finally:
            for fd in descriptors:os.close(fd)
