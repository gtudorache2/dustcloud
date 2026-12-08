"""Project-only standard-library adapters; dependency imports remain native."""
import concurrent
import concurrent.futures
import os
import posixpath
import threading
import types
import urllib.request
import http.client
import socket
import ssl

import dbfs
import peer_threads
import http_tunnel
import socks_tunnel


def copy_module(module):
    proxy=types.ModuleType(module.__name__);proxy.__dict__.update(module.__dict__);return proxy


class Thread(threading.Thread):
    """Normal lifecycle; a named pure target can execute on an admitted peer."""
    def run(self):
        if not peer_threads.workers():return super().run()
        try:
            if self._target is not None:
                with peer_threads.ThreadPoolExecutor(max_workers=1) as pool:
                    pool.submit(self._target,*self._args,**self._kwargs).result()
        finally:del self._target,self._args,self._kwargs


class ThreadPoolExecutor(peer_threads.ThreadPoolExecutor,concurrent.futures.Executor):
    def __init__(self,max_workers=None,thread_name_prefix='',initializer=None,initargs=()):
        if not peer_threads.workers():
            self.local=True;self.workers=[]
            self.pool=concurrent.futures.ThreadPoolExecutor(max_workers=max_workers,thread_name_prefix=thread_name_prefix,initializer=initializer,initargs=initargs)
        else:
            if initializer is not None:raise NotImplementedError('Remote functions need self-contained initialization inside the function')
            super().__init__(max_workers=max_workers)

    def map(self,fn,*iterables,timeout=None,chunksize=1):
        if self.local:return self.pool.map(fn,*iterables,timeout=timeout,chunksize=chunksize)
        return super().map(fn,*iterables,timeout=timeout,chunksize=chunksize)


def modules():
    fs=dbfs.filesystem();path=lambda value:dbfs.Path(value,_fs=fs)
    os_proxy=copy_module(os);path_proxy=copy_module(posixpath)
    path_proxy.exists=lambda value:path(value).exists()
    path_proxy.isfile=lambda value:path(value).is_file()
    path_proxy.isdir=lambda value:path(value).is_dir()
    path_proxy.islink=lambda value:False
    path_proxy.lexists=path_proxy.exists
    path_proxy.getsize=lambda value:path(value).stat().st_size
    path_proxy.getmtime=lambda value:path(value).stat().st_mtime
    path_proxy.getatime=lambda value:path(value).stat().st_atime
    path_proxy.getctime=lambda value:path(value).stat().st_ctime
    path_proxy.abspath=fs.normalize
    path_proxy.realpath=lambda value,**kwargs:fs.normalize(value)
    path_proxy.relpath=lambda value,start='.':posixpath.relpath(fs.normalize(value),fs.normalize(start))
    path_proxy.expanduser=lambda value:'/'+value[2:] if value.startswith('~/') else '/' if value=='~' else value
    os_proxy.path=path_proxy
    os_proxy.getcwd=lambda:fs.cwd
    os_proxy.chdir=dbfs.chdir
    os_proxy.listdir=fs.listdir
    os_proxy.mkdir=lambda value,mode=0o777,**kwargs:path(value).mkdir(mode=mode)
    os_proxy.makedirs=lambda value,mode=0o777,exist_ok=False:path(value).mkdir(mode=mode,parents=True,exist_ok=exist_ok)
    os_proxy.remove=os_proxy.unlink=lambda value,**kwargs:path(value).unlink()
    os_proxy.rmdir=lambda value,**kwargs:path(value).rmdir()
    os_proxy.rename=os_proxy.replace=lambda source,target,**kwargs:path(source).rename(path(target))
    os_proxy.stat=os_proxy.lstat=lambda value,**kwargs:path(value).stat()
    class Entry:
        def __init__(self,value):self.path=str(value);self.name=value.name;self.value=value
        def __fspath__(self):return self.path
        def is_dir(self,**kwargs):return self.value.is_dir()
        def is_file(self,**kwargs):return self.value.is_file()
        def is_symlink(self):return False
        def stat(self,**kwargs):return self.value.stat()
        def inode(self):return 0
    class Scan:
        def __init__(self,value):self.iterator=iter(Entry(child) for child in path(value).iterdir())
        def __iter__(self):return self
        def __next__(self):return next(self.iterator)
        def close(self):self.iterator=iter(())
        def __enter__(self):return self
        def __exit__(self,*args):self.close()
    os_proxy.scandir=lambda value='.':Scan(value)
    def walk(top,topdown=True,onerror=None,followlinks=False):
        try:
            children=list(path(top).iterdir());dirs=[p.name for p in children if p.is_dir()];files=[p.name for p in children if p.is_file()]
        except OSError as error:
            if onerror:onerror(error)
            return
        if topdown:yield os.fspath(top),dirs,files
        for name in dirs:yield from walk(posixpath.join(os.fspath(top),name),topdown,onerror,followlinks)
        if not topdown:yield os.fspath(top),dirs,files
    os_proxy.walk=walk
    threading_proxy=copy_module(threading);threading_proxy.Thread=Thread
    futures_proxy=copy_module(concurrent.futures);futures_proxy.ThreadPoolExecutor=ThreadPoolExecutor
    concurrent_proxy=copy_module(concurrent);concurrent_proxy.futures=futures_proxy
    urllib_request_proxy=copy_module(urllib.request);urllib_request_proxy.urlopen=http_tunnel.urlopen
    urllib_proxy=copy_module(__import__('urllib'));urllib_proxy.request=urllib_request_proxy
    http_client_proxy=copy_module(http.client)
    http_client_proxy.HTTPConnection=http_tunnel.TunnelHTTPConnection
    http_client_proxy.HTTPSConnection=http_tunnel.TunnelHTTPSConnection
    http_proxy=copy_module(__import__('http'));http_proxy.client=http_client_proxy
    socket_proxy=copy_module(socket)
    socket_proxy.create_connection=lambda address,timeout=socket._GLOBAL_DEFAULT_TIMEOUT,source_address=None,*,all_errors=False: (
        socks_tunnel.connect(address,None if timeout is socket._GLOBAL_DEFAULT_TIMEOUT else timeout)
        if source_address is None else (_ for _ in ()).throw(ValueError('Source addresses are unavailable in the tunnel')))
    socket_proxy.socket=socks_tunnel.Socket
    ssl_proxy=copy_module(ssl)
    class SSLContextProxy:
        def __init__(self,context):self._context=context
        def wrap_socket(self,sock,*args,**kwargs):
            if isinstance(sock,socks_tunnel.Socket):sock=sock._socket
            return self._context.wrap_socket(sock,*args,**kwargs)
        def __getattr__(self,name):return getattr(self._context,name)
        def __setattr__(self,name,value):
            if name=='_context':object.__setattr__(self,name,value)
            else:setattr(self._context,name,value)
    ssl_proxy.create_default_context=lambda *a,**kw:SSLContextProxy(ssl.create_default_context(*a,**kw))
    ssl_proxy.SSLContext=lambda *a,**kw:SSLContextProxy(ssl.SSLContext(*a,**kw))
    return {'os':os_proxy,'os.path':path_proxy,'threading':threading_proxy,'concurrent':concurrent_proxy,'concurrent.futures':futures_proxy,
            'urllib':urllib_proxy,'urllib.request':urllib_request_proxy,'http':http_proxy,'http.client':http_client_proxy,
            'socket':socket_proxy,'ssl':ssl_proxy}
