"""Trusted packet broker and bounded function dispatcher; scripts receive no signing keys."""
import ast
import base64
import importlib.util
import json
import os
from pathlib import Path
import re
import secrets
import sys
import socketserver
import tempfile
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor

from peer_packets import canonical
from private_network import read_private
from settlement import write_record
from block_integrity import writer_lock

LIMIT=512*1024


def validate_call(value):
    if not isinstance(value,dict):raise ValueError('Invalid remote function call')
    definition=value['function'];tree=ast.parse(definition['source'])
    if len(tree.body)!=1 or not isinstance(tree.body[0],ast.FunctionDef) or tree.body[0].name!=definition['name']:raise ValueError('Expected one named synchronous function')
    if tree.body[0].decorator_list:raise ValueError('Remote decorators are unsupported')
    if not isinstance(definition.get('values'),dict) or not isinstance(definition.get('imports'),dict):raise ValueError('Invalid function globals')
    if definition.get('bytecode'):
        data=base64.b64decode(definition['bytecode'],validate=True)
        if len(data)<16 or len(data)>128*1024 or definition.get('python_tag')!=sys.implementation.cache_tag or data[:4]!=importlib.util.MAGIC_NUMBER:raise ValueError('Remote function bytecode needs a matching Python version')
    if any(not isinstance(k,str) or not k.isidentifier() or not isinstance(v,str) or not re.fullmatch(r'[A-Za-z_]\w*(\.[A-Za-z_]\w*)*',v) for k,v in definition['imports'].items()):raise ValueError('Invalid module imports')
    if not isinstance(value['args'],(list,tuple)) or not isinstance(value['kwargs'],dict):raise ValueError('Use JSON arguments')
    if type(value['timeout']) is not int or not 1<=value['timeout']<=300:raise ValueError('Invalid remote timeout')
    if len(canonical(value))>LIMIT:raise ValueError('Remote call exceeds 512 KiB')


class Broker:
    def __init__(self,packets,parent,timeout):
        self.packets=packets;self.parent=parent;self.deadline=time.monotonic()+timeout
        hosts=packets.config.get('http_tunnel_hosts',[])
        if not isinstance(hosts,list) or len(hosts)>32 or any(not isinstance(host,str) or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9.-]{0,252}',host) for host in hosts):
            raise ValueError('http_tunnel_hosts must contain at most 32 DNS hostnames')
        self.http_hosts={host.lower().rstrip('.') for host in hosts}
        self.http_requests=0
        socks_hosts=packets.config.get('socks_tunnel_hosts',[])
        socks_ports=packets.config.get('socks_tunnel_ports',[80,443])
        if not isinstance(socks_hosts,list) or len(socks_hosts)>32 or any(not isinstance(host,str) or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9.-]{0,252}',host) for host in socks_hosts):
            raise ValueError('socks_tunnel_hosts must contain at most 32 DNS hostnames')
        if not isinstance(socks_ports,list) or len(socks_ports)>16 or any(type(port) is not int or not 1<=port<=65535 for port in socks_ports):
            raise ValueError('socks_tunnel_ports must contain 1–16 TCP ports')
        self.socks_hosts={host.lower().rstrip('.') for host in socks_hosts}
        self.socks_ports=set(socks_ports);self.socks_connections=0
        from client_sync import BackgroundSync
        self.sync=BackgroundSync(slots=1)
        self.token=secrets.token_urlsafe(32);self.requests={};self.lock=threading.Lock();self.closed=False
        self.workers=[identity for identity,m in packets.config['members'].items() if identity!=packets.identity and not m.get('revoked') and {'function','result'}<=set(m.get('permissions',[]))]
    def __enter__(self):
        if not self.workers and not self.http_hosts and not self.socks_hosts:self.path=None;return self
        self.temp=tempfile.TemporaryDirectory(prefix='peer-threads-');self.path=str(Path(self.temp.name)/'broker.sock')
        broker=self
        class Handler(socketserver.StreamRequestHandler):
            def handle(self):
                self.request.settimeout(5)
                socks_connected=False
                try:
                    raw=self.rfile.readline(LIMIT+1)
                    if len(raw)>LIMIT or not raw.endswith(b'\n'):raise ValueError('Invalid broker frame')
                    value=json.loads(raw)
                    if not secrets.compare_digest(value.pop('token',''),broker.token):raise PermissionError('Invalid broker token')
                    if value.get('action')=='socks':
                        from socks_tunnel import dial,bridge
                        with broker.lock:
                            if broker.closed or time.monotonic()>=broker.deadline:raise TimeoutError('Parent job expired')
                            if not broker.socks_hosts or broker.socks_connections>=16:raise PermissionError('SOCKS tunnel unavailable or connection limit exceeded')
                            broker.socks_connections+=1
                        with dial(value.get('host'),value.get('port'),broker.socks_hosts,broker.socks_ports,broker.deadline) as remote:
                            self.request.sendall(b'{"connected":true}\n')
                            socks_connected=True
                            bridge(self.request,remote,broker.deadline)
                        return
                    response=broker.call(value)
                except Exception as error:
                    if socks_connected:return
                    response=dict(error=str(error)[:2000])
                try:self.wfile.write(canonical(response)+b'\n')
                except OSError:pass
        class Server(socketserver.ThreadingUnixStreamServer):
            daemon_threads=True
            request_queue_size=32
            slots=threading.BoundedSemaphore(16)
            def process_request(self,request,address):
                if not self.slots.acquire(blocking=False):request.close();return
                try:super().process_request(request,address)
                except BaseException:self.slots.release();raise
            def process_request_thread(self,request,address):
                try:super().process_request_thread(request,address)
                finally:self.slots.release()
        self.server=Server(self.path,Handler);os.chmod(self.path,0o600)
        self.thread=threading.Thread(target=self.server.serve_forever,kwargs=dict(poll_interval=.1),daemon=True);self.thread.start()
        return self
    def environment(self):return dict(PEER_THREADS_SOCKET=self.path,PEER_THREADS_TOKEN=self.token)
    def descriptor(self):return dict(socket=self.path,token=self.token,http=bool(self.http_hosts),socks=bool(self.socks_hosts)) if self.path else None
    def call(self,value):
        with self.lock:
            if self.closed or time.monotonic()>self.deadline:raise TimeoutError('Parent job broker expired')
            action=value.get('action')
            if action=='http':
                if not self.http_hosts:raise PermissionError('HTTP tunnel is disabled')
                if self.http_requests>=32:raise ValueError('HTTP tunnel limit: 32 requests per job')
                self.http_requests+=1
                # Egress happens after releasing the lock, so a slow remote web
                # server cannot stall other broker operations.
                http_request=value.copy()
                pass_http=True
            else:pass_http=False
            if action=='workers':return dict(workers=self.workers)
            elif action=='submit':
                worker=value['worker']
                if worker not in self.workers:raise PermissionError('Worker is not admitted for cooperative function execution')
                if len(self.requests)>=128:raise ValueError('Parent job remote-call limit reached')
                validate_call(value)
                identifier=uuid.uuid4().hex
                body={k:value[k] for k in ('function','args','kwargs','timeout')}
                body.update(parent=self.parent,expires_at=int(time.time()+max(1,self.deadline-time.monotonic())))
                self.requests[identifier]=worker
            elif action=='result':
                identifier=value['request'];worker=self.requests.get(identifier)
                if worker is None:raise PermissionError('Task does not belong to this parent job')
            else:
                if not pass_http:raise ValueError('Unknown broker action')
        if pass_http:
            from http_tunnel import fetch
            return fetch(http_request,self.http_hosts,self.deadline)
        # Network I/O must not hold the broker lock: a slow poll must not prevent
        # other threads from dispatching their tasks to another worker.
        if action=='submit':
            try:
                self.packets._put('function',body,worker,identifier=identifier,replicate=False)
                self.sync.request(self.packets)
            except BaseException:
                with self.lock:self.requests.pop(identifier,None)
                raise
            return dict(request=identifier)
        self.sync.request(self.packets)
        for header,payload in self.packets.read(replicate=False):
            if header['kind']=='result' and header['sender']==worker and isinstance(payload,dict) and payload.get('request')==identifier and payload.get('function_result') is True:
                return dict(done=True,value=payload.get('value'),failure=payload.get('failure'))
        return dict(done=False)
    def __exit__(self,*exc):
        self.closed=True
        if self.path:self.server.shutdown();self.server.server_close();self.thread.join(timeout=2);self.temp.cleanup()


def execute_function(payload,packages=(),memory_limit_mb=768,resource_config=None):
    validate_call(payload)
    from billed_executor import run
    # Build a pure-function guest. User prints are captured separately from its return value.
    source='''import contextlib, importlib, io, json, base64, marshal
spec=json.loads(SPEC)
namespace=dict(spec['function']['values'])
for alias,module in spec['function']['imports'].items():namespace[alias]=importlib.import_module(module)
output=io.StringIO()
try:
 with contextlib.redirect_stdout(output):
  code=marshal.loads(base64.b64decode(spec['function']['bytecode'])[16:]) if spec['function'].get('bytecode') else compile(spec['function']['source'],'<remote-function>','exec')
  exec(code,namespace)
  value=namespace[spec['function']['name']](*spec['args'],**spec['kwargs'])
 encoded=json.dumps({'value':value},allow_nan=False)
 if len(encoded.encode())>262144:raise ValueError('Remote return value exceeds 256 KiB')
 print(encoded)
except BaseException as error:
 print(json.dumps({'failure':type(error).__name__+': '+str(error)[:2000]}))
'''.replace('SPEC',repr(canonical(payload).decode()))
    result=run(source.encode(),{},list(packages),payload['timeout'],memory_limit_mb=memory_limit_mb,resource_config=resource_config)
    value=json.loads(result['stdout'])
    if not isinstance(value,dict) or not set(value)<= {'value','failure'}:raise ValueError('Invalid remote return envelope')
    return value


class FunctionService:
    def __init__(self,packets,stop,slots=2,executor=None):
        if type(slots) is not int or not 1<=slots<=16:raise ValueError('Function slots must be 1–16')
        self.packets=packets;self.stop=stop;self.slots=slots
        self.execute=executor or (lambda payload,packages:execute_function(payload,packages,packets.config.get('memory_limit_mb',768),packets.config))
        self.root=packets.directory.parent/'function-journal';self.root.mkdir(exist_ok=True)
        self.pool=ThreadPoolExecutor(max_workers=slots);self.running={};self.thread=threading.Thread(target=self.loop,daemon=True)
        # A claim from a previous process is ambiguous; never repeat its side effects.
        for path in self.root.glob('*.json'):
            record=read_private(path,packets.key,packets.config['environment'])
            if record['status']=='started':
                record.update(status='finished',reply=dict(function_result=True,request=record.get('request',path.stem[-32:]),failure='Worker restarted after claiming this task; execution was not retried'))
                self.write(path,record)
    def write(self,path,value):
        write_record(path,self.packets.private.seal(value,self.packets.config['environment'],context='function-state',recipients=[self.packets.cert]))
    def start(self):self.thread.start()
    def tick(self):
        self.running={k:f for k,f in self.running.items() if not f.done()}
        for header,payload in self.packets.read():
            if self.stop.is_set():return
            if header['kind']!='function':continue
            path=self.root/(header['sender']+'-'+header['id']+'.json')
            with writer_lock(self.root):
                if path.exists():
                    record=read_private(path,self.packets.key,self.packets.config['environment'])
                    if record['status']=='finished' and not record.get('delivered'):
                        self.packets.put('result',record['reply'],record['sender'])
                        record['delivered']=True;self.write(path,record)
                    continue
                if len(self.running)>=self.slots:continue
                self.write(path,dict(status='started',sender=header['sender'],request=header['id']))
                self.running[path.name]=self.pool.submit(self.finish,path,header,payload)
    def finish(self,path,header,payload):
        try:
            if self.packets.config.get('billing_price') is not None:raise ValueError('Paid workers require signed job budgets; cooperative function calls are not billed jobs')
            if type(payload.get('expires_at')) is not int or payload['expires_at']<time.time():raise TimeoutError('Parent job expired before execution')
            payload=dict(payload,timeout=min(payload['timeout'],max(1,int(payload['expires_at']-time.time()))))
            value=self.execute(payload,self.packets.config.get('function_packages',[]))
        except BaseException as error:value=dict(failure=type(error).__name__+': '+str(error)[:2000])
        with writer_lock(self.root):
            self.write(path,dict(status='finished',sender=header['sender'],request=header['id'],reply=dict(request=header['id'],function_result=True,**value)))
    def loop(self):
        while not self.stop.is_set():
            try:self.tick()
            except Exception as error:print('Function dispatcher paused:',type(error).__name__,str(error)[:200],flush=True)
            self.stop.wait(.5)
    def close(self):
        if self.thread.ident is not None:self.thread.join(timeout=6)
        self.pool.shutdown(wait=True)
