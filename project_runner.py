"""Shared guest runner: project imports, bounded output, and post-run trace debugging."""
import contextlib
import io
import json
from pathlib import Path,PurePosixPath
import runpy
import sys
import traceback

MAX_PROJECT=1024*1024


def validate_project(files,entry):
    if not isinstance(files,dict) or not 1<=len(files)<=64:raise ValueError('A project needs 1–64 text files')
    total=0
    for name,content in files.items():
        if not isinstance(name,str) or not name or len(name)>180 or '\\' in name or ':' in name or '\0' in name:raise ValueError('Invalid project file path')
        path=PurePosixPath(name)
        if path.is_absolute() or any(p in ('..','.') for p in name.split('/')) or len(path.parts)>8:raise ValueError('Project paths must stay inside the project')
        if not isinstance(content,str) or len(content.encode())>256*1024:raise ValueError('A project file exceeds 256 KiB')
        total+=len(content.encode())
    if total>MAX_PROJECT:raise ValueError('Project exceeds 1 MiB')
    if entry not in files or not entry.endswith('.py'):raise ValueError('Choose a Python entry file')
    return files


def execution_fields(payload):
    return {k:payload[k] for k in ('files','compiled','entry','source_root','python_tag','magic','debug','packages') if k in payload}


class Output(io.StringIO):
    def write(self,text):
        remaining=max(0,262144-self.tell())
        if remaining:super().write(text[:remaining])
        return len(text)


def safe_value(value,depth=0):
    if value is None or type(value) in (bool,int,float):return value if type(value)!=float or value==value and abs(value)!=float('inf') else str(value)
    if type(value) is str:return value[:200]
    if depth<2 and type(value) in (list,tuple):return [safe_value(v,depth+1) for v in value[:10]]
    if depth<2 and type(value) is dict:return {str(k)[:40]:safe_value(v,depth+1) for k,v in list(value.items())[:10] if type(k) in (str,int)}
    return '<'+type(value).__name__+'>'


def execute(entry,db,run=None,debug=None,project_root=None,source_root=None):
    import dbfs
    fs=dbfs.mount(db)
    entry=Path(entry).resolve();root=entry.parent
    # The launcher supplies the project root explicitly for nested entry points.
    root=Path(project_root or root).resolve()
    sys.path.insert(0,str(root))
    import builtins,linecache,types,pathlib
    real_open=builtins.open;real_import=builtins.__import__
    for file in root.rglob('*.py'):
        text=file.read_text(encoding='utf-8');linecache.cache[str(file)]=(len(text),None,text.splitlines(True),str(file))
    virtual_root=source_root or str(root)
    try:
        if dbfs.Path(virtual_root).is_dir():
            fs.cwd=virtual_root
            for file in dbfs.Path(virtual_root).rglob('*.py'):
                text=file.read_text();linecache.cache[str(file)]=(len(text),None,text.splitlines(True),str(file))
    except (OSError,ValueError):pass
    path_proxy=types.ModuleType('pathlib');path_proxy.__dict__.update(pathlib.__dict__);path_proxy.Path=dbfs.Path;path_proxy.PosixPath=dbfs.Path;path_proxy.WindowsPath=dbfs.Path
    from worker_stdlib import modules
    standard_modules=modules()
    import importlib.machinery,importlib.abc
    class DatabaseLoader(importlib.abc.Loader):
        def __init__(self,delegate,origin):self.delegate=delegate;self.origin=origin
        def create_module(self,spec):return self.delegate.create_module(spec) if hasattr(self.delegate,'create_module') else None
        def exec_module(self,module):
            relative=Path(self.origin).relative_to(root).as_posix()
            module.__file__=virtual_root.rstrip('/')+'/'+(relative[:-1] if relative.endswith('.pyc') else relative)
            self.delegate.exec_module(module)
        def get_source(self,fullname):return None
    class DatabaseImports(importlib.abc.MetaPathFinder):
        def find_spec(self,fullname,path=None,target=None):
            spec=importlib.machinery.PathFinder.find_spec(fullname,path)
            if spec and spec.origin and spec.loader and str(spec.origin).startswith(str(root)+'/'):
                spec.loader=DatabaseLoader(spec.loader,spec.origin);return spec
            return None
    finder=DatabaseImports()
    def user_frame(frame,globals=None):
        name=(globals or frame.f_globals).get('__file__',frame.f_code.co_filename)
        return isinstance(name,str) and (name.startswith(virtual_root.rstrip('/')+'/') or name.startswith(str(root)+'/') or name.startswith('<') and not name.startswith('<frozen'))
    def database_import(name,globals=None,locals=None,fromlist=(),level=0):
        if name=='pathlib' and user_frame(sys._getframe(1),globals):return path_proxy
        if not level and name in standard_modules and user_frame(sys._getframe(1),globals):
            return standard_modules[name] if fromlist else standard_modules[name.split('.')[0]]
        return real_import(name,globals,locals,fromlist,level)
    def database_open(file,*args,**kwargs):
        # Packages may read their own immutable runtime resources. User data paths
        # and calls from project code always go to the database filesystem.
        if not user_frame(sys._getframe(1)) and isinstance(file,(str,Path)) and str(file).startswith(('/usr/','/venv/','/tmp/','/work/')):return real_open(file,*args,**kwargs)
        return dbfs.open(file,*args,**kwargs)
    stdout=Output();stderr=Output();events=[];exit_code=0;details=None;trace_bytes=0
    breakpoints=(debug or {}).get('breakpoints',{})
    def trace(frame,event,arg):
        nonlocal trace_bytes
        if event!='line' or len(events)>=200 or trace_bytes>=128*1024:return trace
        try:name=Path(frame.f_code.co_filename).resolve().relative_to(Path(virtual_root)).as_posix()
        except ValueError:return trace
        if breakpoints and frame.f_lineno not in breakpoints.get(name,[]):return trace
        values={}
        for k,v in list(frame.f_locals.items())[:10]:
            if not k.startswith('_'):
                value=safe_value(v);values[k]=value if len(json.dumps(value))<512 else '<large value>'
        record=dict(file=name,line=frame.f_lineno,function=frame.f_code.co_name,locals=values)
        trace_bytes+=len(json.dumps(record));events.append(record)
        return trace
    previous=sys.gettrace()
    original_main=sys.modules.get('__main__');original_argv=sys.argv[:]
    try:
        with contextlib.redirect_stdout(stdout),contextlib.redirect_stderr(stderr):
            builtins.open=database_open;builtins.__import__=database_import
            if source_root:sys.meta_path.insert(0,finder)
            if debug and debug.get('enabled'):sys.settrace(trace)
            loader=importlib.machinery.SourcelessFileLoader('__main__',str(entry)) if entry.suffix=='.pyc' else importlib.machinery.SourceFileLoader('__main__',str(entry))
            code=loader.get_code('__main__')
            relative=entry.relative_to(root).as_posix()
            module=types.ModuleType('__main__');module.__dict__.update(db=db,run={k:v for k,v in (run or {}).items() if k!='_project_root'},__file__=virtual_root.rstrip('/')+'/'+(relative[:-1] if relative.endswith('.pyc') else relative),__loader__=loader,__package__=None)
            sys.modules['__main__']=module;sys.argv=[module.__file__]
            exec(code,module.__dict__)
    except SystemExit as error:
        exit_code=error.code if type(error.code) is int else 0 if error.code is None else 1
        if exit_code:stderr.write(str(error))
    except BaseException as error:
        exit_code=1;details=dict(type=type(error).__name__,message=str(error)[:2000])
        stderr.write(''.join(traceback.format_exception(type(error),error,error.__traceback__)))
    finally:
        sys.settrace(previous);builtins.open=real_open;builtins.__import__=real_import
        if finder in sys.meta_path:sys.meta_path.remove(finder)
        if original_main is not None:sys.modules['__main__']=original_main
        sys.argv=original_argv
    return dict(exit_code=exit_code,stdout=stdout.getvalue(),stderr=stderr.getvalue(),trace=events,error_detail=details)
