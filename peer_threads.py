"""Thread-like remote function calls. Arguments and return values cross a JSON boundary."""
import ast
import base64
import importlib.util
from concurrent.futures import ThreadPoolExecutor as LocalExecutor, TimeoutError
import inspect
import json
import marshal
import os
import socket
import struct
import sys
import textwrap
import threading
import time
import types

MAX_MESSAGE=512*1024


class RemoteError(RuntimeError):pass


def _rpc(value):
    path=os.environ.get('PEER_THREADS_SOCKET');token=os.environ.get('PEER_THREADS_TOKEN')
    if not path or not token:raise RuntimeError('peer_threads needs a worker-provided broker; nested remote calls are unavailable')
    raw=json.dumps(dict(value,token=token),allow_nan=False).encode()+b'\n'
    if len(raw)>MAX_MESSAGE:raise ValueError('Remote function message exceeds 512 KiB')
    with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as connection:
        connection.settimeout(10);connection.connect(path);connection.sendall(raw)
        with connection.makefile('rb') as stream:reply=stream.readline(MAX_MESSAGE+1)
    if len(reply)>MAX_MESSAGE or not reply.endswith(b'\n'):raise RemoteError('Invalid broker response')
    value=json.loads(reply)
    if 'error' in value:raise RemoteError(value['error'])
    return value


def workers():
    """Return explicitly pinned cooperative function-worker fingerprints."""
    if not os.environ.get('PEER_THREADS_SOCKET'):return []
    return _rpc(dict(action='workers'))['workers']


def _function(fn):
    if not inspect.isfunction(fn) or fn.__name__=='<lambda>':raise TypeError('Use a named Python function defined in a source file')
    source=textwrap.dedent(inspect.getsource(fn));tree=ast.parse(source)
    if len(tree.body)!=1 or not isinstance(tree.body[0],ast.FunctionDef):raise TypeError('Use a synchronous function definition')
    node=tree.body[0];node.decorator_list=[]
    # Defaults and annotations can contain objects from the parent process.
    # Ship bound arguments instead, and remove annotations from the remote definition.
    node.returns=None
    for arg in list(node.args.posonlyargs)+list(node.args.args)+list(node.args.kwonlyargs)+[node.args.vararg,node.args.kwarg]:
        if arg is not None:arg.annotation=None
    node.args.defaults=[];node.args.kw_defaults=[None for _ in node.args.kwonlyargs]
    captured=inspect.getclosurevars(fn);values={};imports={}
    for name,value in {**captured.globals,**captured.nonlocals}.items():
        if value is fn:continue
        if isinstance(value,types.ModuleType):imports[name]=value.__name__
        else:
            try:json.dumps(value,allow_nan=False)
            except (TypeError,ValueError):raise TypeError('Global/closure '+name+' is not JSON data; define helpers inside the remote function') from None
            values[name]=value
    definition=dict(name=fn.__name__,source=ast.unparse(tree),values=values,imports=imports)
    bytecode=importlib.util.MAGIC_NUMBER+struct.pack('<III',0,0,0)+marshal.dumps(compile(definition['source'],'<remote-function>','exec',dont_inherit=True))
    definition.update(bytecode=base64.b64encode(bytecode).decode(),python_tag=sys.implementation.cache_tag,magic=importlib.util.MAGIC_NUMBER.hex())
    if len(json.dumps(definition).encode())>65536:raise ValueError('Remote function definition exceeds 64 KiB')
    return definition


class ThreadPoolExecutor:
    """Futures API, scheduled round-robin across admitted remote workers."""
    def __init__(self,max_workers=None,workers=None,task_timeout=60):
        self.workers=list(workers) if workers is not None else globals()['workers']()
        self.local=not self.workers and workers is None
        if not self.workers and not self.local:raise ValueError('Select at least one function worker')
        if len(set(self.workers))!=len(self.workers):raise ValueError('Duplicate worker')
        maximum=max_workers if max_workers is not None else 4 if self.local else min(16,len(self.workers))
        if type(maximum) is not int or not 1<=maximum<=16:raise ValueError('Use 1–16 parallel calls')
        if type(task_timeout) is not int or not 1<=task_timeout<=300:raise ValueError('Task timeout must be 1–300 seconds')
        self.timeout=task_timeout;self.pool=LocalExecutor(max_workers=maximum);self.lock=threading.Lock();self.sequence=0

    def submit(self,fn,*args,**kwargs):
        if self.local:return self.pool.submit(fn,*args,**kwargs)
        definition=_function(fn)
        bound=inspect.signature(fn).bind(*args,**kwargs);bound.apply_defaults()
        args,kwargs=bound.args,bound.kwargs
        json.dumps([args,kwargs],allow_nan=False)
        with self.lock:
            if self.sequence>=128:raise ValueError('At most 128 remote calls per executor')
            worker=self.workers[self.sequence%len(self.workers)];self.sequence+=1
        return self.pool.submit(self._execute,worker,definition,args,kwargs)

    def _execute(self,worker,definition,args,kwargs):
        response=_rpc(dict(action='submit',worker=worker,function=definition,args=args,kwargs=kwargs,timeout=self.timeout))
        identifier=response['request'];deadline=time.monotonic()+self.timeout+15
        while True:
            value=_rpc(dict(action='result',request=identifier))
            if value.get('done'):
                if value.get('failure'):raise RemoteError(value['failure'])
                return value['value']
            if time.monotonic()>=deadline:raise TimeoutError('Remote task timed out; execution may still have occurred; it was not retried')
            time.sleep(.2)

    def map(self,fn,*iterables,timeout=None,chunksize=1):
        if chunksize!=1:raise ValueError('Only chunksize=1 is supported')
        futures=[]
        for args in zip(*iterables):futures.append(self.submit(fn,*args))
        deadline=None if timeout is None else time.monotonic()+timeout
        for future in futures:yield future.result(None if deadline is None else max(0,deadline-time.monotonic()))

    def shutdown(self,wait=True,cancel_futures=False):self.pool.shutdown(wait=wait,cancel_futures=cancel_futures)
    def __enter__(self):return self
    def __exit__(self,*exc):self.shutdown()


_default=None
_default_lock=threading.Lock()


class Thread:
    def __init__(self,target,args=(),kwargs=None,worker=None,name=None):
        self.target=target;self.args=args;self.kwargs=kwargs or {};self.worker=worker;self.name=name or target.__name__;self.future=None;self.executor=None
    def start(self):
        global _default
        if self.future is not None:raise RuntimeError('A thread can only be started once')
        if self.worker:
            self.executor=ThreadPoolExecutor(max_workers=1,workers=[self.worker]);pool=self.executor
        else:
            with _default_lock:
                if _default is None:_default=ThreadPoolExecutor(max_workers=16)
                pool=_default
        self.future=pool.submit(self.target,*self.args,**self.kwargs)
        if self.executor:self.future.add_done_callback(lambda _:self.executor.shutdown(wait=False))
    def join(self,timeout=None):
        if self.future is None:raise RuntimeError('Start the thread before joining')
        try:self.future.result(timeout)
        except TimeoutError:pass
        except Exception:pass  # Like threading.Thread, join does not raise the target's exception.
    def is_alive(self):return self.future is not None and not self.future.done()
    def result(self,timeout=None):
        if self.future is None:raise RuntimeError('Start the thread before reading its result')
        return self.future.result(timeout)
