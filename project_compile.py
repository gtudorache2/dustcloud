"""Client-side, version-matched compilation. Never execute submitted source to compile it."""
import base64
import importlib.util
import json
import marshal
import os
from pathlib import Path,PurePosixPath
import re
import shutil
import struct
import subprocess
import sys
import functools
import threading
import copy

_compile_lock=threading.Lock()


def compile_here(files,entry,root):
    from project_runner import validate_project
    validate_project(files,entry)
    compiled={}
    for name,source in files.items():
        if not name.endswith('.py'):continue
        code=compile(source,root.rstrip('/')+'/'+name,'exec',dont_inherit=True,optimize=0)
        header=importlib.util.MAGIC_NUMBER+struct.pack('<III',0,0,len(source.encode()))
        compiled[name[:-3]+'.pyc']=base64.b64encode(header+marshal.dumps(code)).decode()
    return dict(compiled=compiled,entry=entry[:-3]+'.pyc',python_tag=sys.implementation.cache_tag,magic=importlib.util.MAGIC_NUMBER.hex(),source_root=root)


def compile_for(files,entry,root,python_tag,magic):
    encoded=json.dumps(files,sort_keys=True,ensure_ascii=False)
    with _compile_lock:
        return copy.deepcopy(_compile_cached(encoded,entry,root,python_tag,magic))


@functools.lru_cache(maxsize=16)
def _compile_cached(encoded,entry,root,python_tag,magic):
    files=json.loads(encoded)
    if python_tag==sys.implementation.cache_tag and magic==importlib.util.MAGIC_NUMBER.hex():return compile_here(files,entry,root)
    if not isinstance(python_tag,str) or not re.fullmatch(r'cpython-3\d{1,2}',python_tag):raise ValueError('Worker uses an unsupported Python interpreter')
    minor=python_tag[len('cpython-3'):]
    helper=Path(__file__).resolve()
    candidates=[]
    executable=shutil.which('python3.'+minor)
    if executable:candidates.append([executable,str(helper)])
    if sys.platform=='win32' and shutil.which('py'):
        candidates.append(['py','-3.'+minor,str(helper)])
    if sys.platform=='win32' and shutil.which('wsl.exe'):
        value=helper.as_posix()
        if len(value)>2 and value[1]==':':value='/mnt/'+value[0].lower()+value[2:]
        for interpreter in ('/usr/bin/python3.'+minor,'python3.'+minor,'/usr/bin/python3'):
            candidates.append(['wsl.exe','-e',interpreter,value])
    failures=[]
    for command in candidates:
        label=' '.join(command[:-1])
        try:
            process=subprocess.run(command,input=json.dumps(dict(files=files,entry=entry,root=root)),capture_output=True,text=True,timeout=30)
            if process.returncode:
                failures.append(label+': compiler could not start (exit '+str(process.returncode)+')');continue
            value=json.loads(process.stdout)
            if value.get('python_tag')==python_tag and value.get('magic')==magic:
                if value.get('compile_error'):raise SyntaxError(value['compile_error'])
                return value
            failures.append(label+': incompatible Python version or bytecode format')
        except (OSError,ValueError,subprocess.TimeoutExpired) as error:
            failures.append(label+': '+type(error).__name__)
    raise ValueError('No matching local compiler for '+python_tag+'. Install Python 3.'+minor+' on the client or in its default Ubuntu/WSL distribution. Bytecode requires matching Python versions. '+('; '.join(failures) if failures else 'No compiler executable was found.'))


def validate_compiled(value,entry,magic=None):
    if not isinstance(value,dict) or not 1<=len(value)<=64 or entry not in value:raise ValueError('Invalid compiled project')
    total=0
    for name,data in value.items():
        if not isinstance(name,str) or len(name)>180 or '\\' in name or ':' in name or PurePosixPath(name).is_absolute() or any(p in ('..','.') for p in name.split('/')) or not name.endswith('.pyc'):raise ValueError('Invalid bytecode path')
        raw=base64.b64decode(data,validate=True);total+=len(raw)
        if len(raw)<16 or len(raw)>512*1024 or magic is not None and raw[:4].hex()!=magic:raise ValueError('Incompatible or oversized Python bytecode')
    if total>2*1024*1024:raise ValueError('Compiled project exceeds 2 MiB')


if __name__=='__main__':
    data=json.loads(sys.stdin.read(2*1024*1024))
    try:value=compile_here(data['files'],data['entry'],data['root'])
    except SyntaxError as error:value=dict(compile_error=str(error),python_tag=sys.implementation.cache_tag,magic=importlib.util.MAGIC_NUMBER.hex())
    print(json.dumps(value))
