"""Standalone reverse HTTP(S) gateway for an outbound-connected peer.

Public routes are restricted to the peer's public block transport and peer
listing. The peer connects outward by long-polling the gateway for work.
"""
import argparse
import base64
from collections import deque
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
import json
import os
import re
import secrets
import ssl
import socket
import threading
import time
import uuid
from libraries.network.routes import public_peer_route

MAX_BODY=2*1024*1024
MAX_PENDING=64
MAX_CONNECTIONS=128


def allowed(method,path):
    return public_peer_route(method,path)


class Gateway(ThreadingHTTPServer):
    daemon_threads=True
    def __init__(self,address,peer_id,token,*,tls_context=None,max_connections=MAX_CONNECTIONS,
                 io_timeout=5,connection_lifetime=35):
        if max_connections<1 or io_timeout<=0 or connection_lifetime<=0:
            raise ValueError('Gateway connection limits must be positive')
        self.peer_id=peer_id;self.token=token;self.pending={};self.queue=deque();self.lock=threading.Condition()
        self.tls_context=tls_context
        self.io_timeout=io_timeout;self.connection_lifetime=connection_lifetime
        self.connection_slots=threading.BoundedSemaphore(max_connections)
        super().__init__(address,Handler)

    def process_request(self,request,client_address):
        # Never wait for capacity or a TLS handshake in the accept loop.
        if not self.connection_slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request,client_address)
        except BaseException:
            self.connection_slots.release()
            raise

    def process_request_thread(self,request,client_address):
        current=[request]
        def expire():
            try:current[0].shutdown(socket.SHUT_RDWR)
            except OSError:pass
        # An absolute deadline also bounds clients that drip bytes just before
        # each socket timeout. Long polls (20s) and peer replies (24s) fit in 35s.
        timer=threading.Timer(self.connection_lifetime,expire);timer.daemon=True
        try:
            timer.start()
            request.settimeout(self.io_timeout)
            if self.tls_context is not None:
                request=self.tls_context.wrap_socket(request,server_side=True,do_handshake_on_connect=False)
                current[0]=request
                request.do_handshake()
            self.finish_request(request,client_address)
        except OSError:
            # Invalid, stalled and disconnected TLS clients are local failures.
            pass
        except Exception:
            self.handle_error(request,client_address)
        finally:
            timer.cancel()
            try:self.shutdown_request(current[0])
            finally:self.connection_slots.release()

    def submit(self,request):
        with self.lock:
            if len(self.pending)>=MAX_PENDING:raise RuntimeError('Gateway queue full')
            ident=uuid.uuid4().hex
            item=dict(request=request,result=None,event=threading.Event(),created=time.monotonic())
            self.pending[ident]=item;self.queue.append(ident);self.lock.notify_all()
            return ident,item

    def discard(self,ident):
        with self.lock:
            self.pending.pop(ident,None)
            try:self.queue.remove(ident)
            except ValueError:pass  # Already taken by the connector.

    def next(self):
        with self.lock:
            end=time.monotonic()+20
            while not self.queue and time.monotonic()<end:
                self.lock.wait(timeout=max(0,end-time.monotonic()))
            while self.queue:
                ident=self.queue.popleft();item=self.pending.get(ident)
                if item:return dict(id=ident,**item['request'])
            return None

    def reply(self,ident,result):
        with self.lock:
            item=self.pending.get(ident)
            if item is None:return False
            item['result']=result;item['event'].set();return True


class Handler(BaseHTTPRequestHandler):
    protocol_version='HTTP/1.1'
    def log_message(self,*args):pass
    def send_data(self,status,payload,content_type='application/json'):
        if not isinstance(payload,bytes):payload=json.dumps(payload).encode()
        if not isinstance(content_type,str) or '\r' in content_type or '\n' in content_type:
            raise ValueError('Invalid content type')
        self.close_connection=True
        self.send_response(status);self.send_header('Content-Type',content_type)
        self.send_header('Connection','close')
        self.send_header('Cache-Control','no-store');self.send_header('Content-Length',str(len(payload)))
        self.end_headers();self.wfile.write(payload)
    def content(self):
        if self.headers.get('Transfer-Encoding') is not None or len(self.headers.get_all('Content-Length',[]))>1:
            raise ValueError('Unsupported request framing')
        length=int(self.headers.get('Content-Length','0'))
        if length<0 or length>MAX_BODY:raise ValueError('Request too large')
        data=self.rfile.read(length)
        if len(data)!=length:raise ValueError('Truncated body')
        return data
    def authorized(self):
        supplied=self.headers.get('Authorization','')
        return secrets.compare_digest(supplied.encode('utf-8'),('Bearer '+self.server.token).encode('utf-8'))
    def handle_one_request(self):
        try:super().handle_one_request()
        except OSError:pass  # Deadline expiry or a disconnected client.
        finally:self.close_connection=True
    def do_GET(self):self.route('GET')
    def do_POST(self):self.route('POST')
    def route(self,method):
        try:
            if self.path=='/connector/next':
                if method!='GET' or not self.authorized():self.send_data(403,dict(error='Unauthorized'));return
                self.send_data(200,dict(job=self.server.next()));return
            if self.path.startswith('/connector/reply/'):
                if method!='POST' or not self.authorized():self.send_data(403,dict(error='Unauthorized'));return
                ident=self.path.rsplit('/',1)[-1]
                if not re.fullmatch('[a-f0-9]{32}',ident):raise ValueError('Invalid job id')
                result=json.loads(self.content())
                if not isinstance(result,dict) or type(result.get('status')) is not int or not 100<=result['status']<=599 or not isinstance(result.get('body'),str):raise ValueError('Invalid reply')
                if len(result['body'])>3*MAX_BODY:raise ValueError('Reply too large')
                self.send_data(200 if self.server.reply(ident,result) else 410,dict(accepted=ident in self.server.pending));return
            prefix='/p/'+self.server.peer_id
            if not self.path.startswith(prefix+'/'):self.send_data(404,dict(error='Unknown route'));return
            path=self.path[len(prefix):]
            if not allowed(method,path):self.send_data(403,dict(error='This peer endpoint is not publicly exposed'));return
            body=self.content() if method=='POST' else b''
            request=dict(method=method,path=path,body=base64.b64encode(body).decode(),headers={key:self.headers[key] for key in ('Accept','Content-Type') if key in self.headers})
            ident,item=self.server.submit(request)
            try:
                if not item['event'].wait(24):self.send_data(504,dict(error='Peer did not answer in time'));return
                result=item['result'];raw=base64.b64decode(result['body'],validate=True)
                if len(raw)>MAX_BODY:raise ValueError('Peer response too large')
                self.send_data(result['status'],raw,result.get('content_type','application/octet-stream'))
            finally:
                self.server.discard(ident)
        except (ValueError,KeyError,TypeError) as error:self.send_data(400,dict(error=str(error)))
        except RuntimeError as error:self.send_data(503,dict(error=str(error)))


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--host',default='127.0.0.1');parser.add_argument('--port',type=int,default=8890)
    parser.add_argument('--peer-id',required=True,help='Public route identifier, e.g. alpha')
    parser.add_argument('--token-env',default='PEER_GATEWAY_TOKEN')
    parser.add_argument('--tls-cert');parser.add_argument('--tls-key')
    args=parser.parse_args()
    if not re.fullmatch('[A-Za-z0-9_-]{1,48}',args.peer_id):parser.error('Invalid peer ID')
    token=os.environ.get(args.token_env,'')
    if len(token)<32:parser.error('Set a random 32+ character gateway token in '+args.token_env)
    if bool(args.tls_cert)!=bool(args.tls_key):parser.error('Supply both TLS cert and key')
    if not args.tls_cert and args.host not in ('127.0.0.1','::1','localhost'):
        parser.error('Public binding requires --tls-cert and --tls-key')
    context=None
    if args.tls_cert:
        context=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);context.load_cert_chain(args.tls_cert,args.tls_key)
    server=Gateway((args.host,args.port),args.peer_id,token,tls_context=context)
    try:server.serve_forever()
    except KeyboardInterrupt:pass
    finally:server.server_close()


if __name__=='__main__':main()
