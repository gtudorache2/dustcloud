"""Peer packet replication endpoint; no plaintext database or code execution here."""
import argparse
import hashlib
from protocol_hash import hexdigest as hp_hexdigest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import re
import urllib.request
import urllib.error
import uuid
import base64
import time
import threading
from libraries.storage.packets import PacketStore, MAX_PACKET
from block_integrity import validate_packet, MalformedData, check_advertised_links
from peer_health import health
from chain_index import ChainIndex

# New peers request larger encrypted HTTP reads. Omitted size keeps the
# legacy wire response; UDP uses its own datagram-sized fragments.
TRANSFER_BYTES = 1024 * 1024
def transfer_bytes(body):
    size=body.get('max_bytes',64*1024)
    if type(size) is not int or size<=0:raise ValueError('Invalid transfer size')
    return min(size,TRANSFER_BYTES)

class Relay(ThreadingHTTPServer):
    daemon_threads = True
    def __init__(self, address, directory, private_context=None, public_network=None, public_members=None):
        self.directory = Path(directory); self.directory.mkdir(parents=True, exist_ok=True)
        self.private=private_context;self.seen={};self.private_lock=threading.Lock()
        self.public_network=public_network
        self.public_members=public_members
        super().__init__(address, Handler)
    def get_request(self):
        connection, address = super().get_request(); connection.settimeout(5)
        return connection, address

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass
    def do_GET(self):
        if self.server.public_network and (self.path=='/public/blocks' or re.fullmatch('/public/blocks/[A-F0-9]{128}',self.path)):
            from public_chain import names,store,MAX_PUBLIC_BLOCK,contains,read,blocks,BlockBatch
            if self.path=='/public/blocks':raw=json.dumps(names(self.server.directory)).encode()
            else:
                digest=self.path.rsplit('/',1)[1]
                if not contains(self.server.directory,digest):self.send_error(404);return
                raw=read(self.server.directory,digest)
                if len(raw)>MAX_PUBLIC_BLOCK:self.send_error(413);return
            self.send_response(200);self.send_header('Content-Length',str(len(raw)));self.end_headers();self.wfile.write(raw)
            return
        if self.server.private:
            if self.path=='/identity':
                from private_network import pem
                raw=json.dumps(dict(certificate=pem(self.server.private.cert))).encode()
                self.send_response(200);self.send_header('Content-Length',str(len(raw)));self.end_headers();self.wfile.write(raw)
            else:self.send_error(403,'Private certificate authentication required')
            return
        if self.path == '/packets':
            names = PacketStore(self.server.directory).names()
            raw = json.dumps(names[:10000]).encode()
        elif re.fullmatch('/packets/[A-F0-9]{128}', self.path):
            try: raw = PacketStore(self.server.directory).read(self.path.rsplit('/',1)[1])
            except FileNotFoundError: self.send_error(404); return
            if len(raw) > MAX_PACKET: self.send_error(413); return
        else: self.send_error(404); return
        self.send_response(200); self.send_header('Content-Length', str(len(raw))); self.end_headers(); self.wfile.write(raw)
    def do_POST(self):
        if self.path=='/public/blocks' and self.server.public_network:
            from public_chain import accept,MAX_PUBLIC_BLOCK
            try:
                length=int(self.headers.get('Content-Length','0'))
                if not 0<length<=MAX_PUBLIC_BLOCK:raise ValueError('Invalid public block size')
                raw=self.rfile.read(length)
                if len(raw)!=length:raise ValueError('Incomplete public block')
                members=self.server.public_members() if callable(self.server.public_members) else self.server.public_members
                digest=accept(self.server.directory,raw,self.server.public_network,members or {})
                result=json.dumps(dict(stored=digest)).encode()
                self.send_response(200);self.send_header('Content-Length',str(len(result)));self.end_headers();self.wfile.write(result)
            except (ValueError,TypeError,KeyError,PermissionError) as error:self.send_error(403,str(error)[:150])
            return
        if self.server.private:
            self.private_rpc();return
        if self.path != '/packets': self.send_error(404); return
        if getattr(self.server.private, 'redundancy_role', 'full') != 'full':
            self.send_error(403, 'No full packet storage'); return
        try:
            size = int(self.headers.get('Content-Length', '0'))
            if not 0 < size <= MAX_PACKET: raise ValueError('size')
            raw = self.rfile.read(size)
            if len(raw) != size: raise ValueError('partial packet')
            validate_packet(raw)
            digest = hp_hexdigest(raw).upper()
            directory = self.server.directory
            PacketStore(directory).write(raw,digest)
            self.send_response(200); self.send_header('Content-Length','0'); self.end_headers()
        except (ValueError, KeyError, TypeError): self.send_error(400)

    def private_rpc(self):
        from private_network import canonical,open_envelope,seal,fingerprint
        try:
            if self.path!='/private':raise PermissionError()
            size=int(self.headers.get('Content-Length','0'))
            if not 0<size<=6*1024*1024:raise ValueError()
            raw=self.rfile.read(size)
            message=self.server.private.open(json.loads(raw),context='rpc')
            if type(message['issued_at']) is not int or abs(time.time()-message['issued_at'])>300:raise PermissionError()
            client=__import__('cryptography.x509',fromlist=['load_pem_x509_certificate']).load_pem_x509_certificate(message['certificate'].encode())
            with self.server.private_lock:
                self.server.seen={k:t for k,t in self.server.seen.items() if time.time()-t<300}
                marker=(fingerprint(client),message['id'])
                if marker in self.server.seen or len(self.server.seen)>=4096:raise PermissionError()
                self.server.seen[marker]=time.time()
        except Exception:
            self.send_error(403,'Private certificate authentication required');return
        try:
            request=message['payload'];body=request.get('body') or {};scope=message['scope'];route=request['route']
            names=self.server.private.names(self.server.directory,scope)
            if route.startswith('/replicas/'):
                result=private_packets(self.server.directory,self.server.private,scope,route,body)
            elif route=='/packets/list':result=dict(names=names)
            elif route=='/packets/get':
                name=body['hash'];offset=body.get('offset',0)
                if name not in names or type(offset) is not int or offset<0:raise PermissionError('Unknown private packet')
                total,data=PacketStore(self.server.directory).chunk(name,offset,transfer_bytes(body))
                result=dict(data=base64.b64encode(data).decode(),total=total)
            elif route=='/packets/put':
                if getattr(self.server.private,'redundancy_role','full') != 'full':raise PermissionError('No full packet storage')
                raw=base64.b64decode(body['data'],validate=True)
                validate_packet(raw)
                opened=self.server.private.open(json.loads(raw),context='packet')
                if opened['scope']!=scope:raise PermissionError('Other private network')
                name=hp_hexdigest(raw).upper()
                PacketStore(self.server.directory).write(raw,name)
                result=dict(stored=name)
            else:raise ValueError('Unknown private transport route')
            payload=dict(result=result)
        except Exception as error:payload=dict(error=str(error))
        raw=canonical(seal(payload,[client],message['scope'],self.server.private.key,self.server.private.cert,'rpc-reply',message['id']))
        self.send_response(200);self.send_header('Content-Length',str(len(raw)));self.end_headers();self.wfile.write(raw)

def private_packets(directory,private,scope,route,body):
    """Shared encrypted packet RPC for a relay or a worker's existing API port."""
    directory=Path(directory);body=body or {}
    if route.startswith('/replicas/'):
        if not isinstance(scope,str) or not re.fullmatch('[A-Za-z0-9_-]{1,128}',scope):
            raise PermissionError('Invalid replica scope')
        from redundancy import ReplicaStore
        replica = ReplicaStore(directory.parent / 'replicas' / scope, private.identity,
                               'metadata' if private.redundancy_role == 'metadata' else 'data')
        if route == '/replicas/list':return dict(packets=replica.ids())
        if route == '/replicas/manifest':return dict(manifest=replica.manifest(body['packet']))
        if route == '/replicas/manifest-put':return dict(packet=replica.register(body['manifest']))
        if route == '/replicas/chunk':
            data=replica.get_chunk(body['hash'])
            return dict(data=base64.b64encode(data).decode())
        if route == '/replicas/chunk-put':
            raw=base64.b64decode(body['data'],validate=True)
            replica.put_chunk(body['hash'],raw)
            return dict(stored=body['hash'])
        raise ValueError('Unknown replica RPC')
    if route=='/packets/list':return dict(names=private.names(directory,scope))
    if route=='/packets/get':
        name=body['hash'];offset=body.get('offset',0)
        if not isinstance(name,str) or not re.fullmatch('[A-F0-9]{128}',name) or type(offset) is not int or offset<0:raise PermissionError('Unknown private packet')
        storage=PacketStore(directory)
        if not storage.contains(name):raise PermissionError('Unknown private packet')
        raw=storage.read(name);validate_packet(raw,name)
        if private.open(json.loads(raw),context='packet')['scope']!=scope:raise PermissionError('Other private network')
        return dict(data=base64.b64encode(raw[offset:offset+transfer_bytes(body)]).decode(),total=len(raw))
    if route=='/packets/put':
        if getattr(private,'redundancy_role','full') != 'full':raise PermissionError('No full packet storage')
        raw=base64.b64decode(body['data'],validate=True);validate_packet(raw)
        if private.open(json.loads(raw),context='packet')['scope']!=scope:raise PermissionError('Other private network')
        name=hp_hexdigest(raw).upper()
        PacketStore(directory).write(raw,name)
        return dict(stored=name)
    raise ValueError('Unknown private transport route')


def sync(directory, peers):
    directory = Path(directory); directory.mkdir(parents=True, exist_ok=True)
    reputation = health(directory)
    for endpoint in peers:
        if reputation.blocked(endpoint):
            raise OSError('Peer is locally quarantined: ' + endpoint)
        try:
            _sync(directory, [endpoint])
        except MalformedData as error:
            # UDP performs the same accounting in its persistent node wrapper.
            if not endpoint.startswith('udp://'):
                reputation.strike(endpoint, str(error))
            raise


def _sync(directory, peers):
    directory = Path(directory); directory.mkdir(parents=True, exist_ok=True)
    neighbors = ChainIndex(directory)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    for endpoint in peers:
        if endpoint.startswith('udp://'):
            from peer_udp import sync_udp
            sync_udp(directory, endpoint)
            continue
        from private_network import for_directory
        private=for_directory(directory)
        if private is not None:
            # Public data is independent of private certificate membership.
            _sync_public_http(directory,endpoint)
            try:_sync_private_http(directory,endpoint,private)
            except PermissionError:
                # Unknown public peers may relay public blocks; they are not
                # admitted to the encrypted client RPC or private packet store.
                pass
            continue
        if not endpoint.startswith(('http://', 'https://')): raise ValueError('Invalid peer URL')
        endpoint = endpoint.rstrip('/')
        with opener.open(endpoint+'/packets', timeout=5) as response:
            raw_listing = response.read(1024*1024)
        try: names = json.loads(raw_listing)
        except (ValueError, TypeError) as error: raise MalformedData('Invalid packet listing JSON') from error
        if not isinstance(names,list) or len(names)>10000: raise MalformedData('Invalid packet listing')
        for name in names:
            if not isinstance(name,str) or not re.fullmatch('[A-F0-9]{128}',name): raise MalformedData('Invalid packet hash')
            if PacketStore(directory).contains(name): continue
            with opener.open(endpoint+'/packets/'+name, timeout=5) as response: raw=response.read(MAX_PACKET+1)
            validate_packet(raw, name)
            neighbors.accept(raw, name)
            PacketStore(directory).write(raw,name)
        for path,raw in PacketStore(directory).entries():
            if path.name in names:continue
            if len(raw)>MAX_PACKET: continue
            request=urllib.request.Request(endpoint+'/packets',data=raw,method='POST')
            with opener.open(request,timeout=5) as response: response.read(1024)
class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*args): return None


def _sync_public_http(directory,endpoint):
    """Unauthenticated transport; the receiving peer validates block signatures."""
    from public_chain import names,store,MAX_PUBLIC_BLOCK,contains,read,blocks,BlockBatch
    from private_network import for_directory
    private=for_directory(directory)
    network=getattr(private,'public_network',None)
    members=getattr(private,'public_members',None)
    if not network or members is None:return
    opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect())
    endpoint=endpoint.rstrip('/')
    try:
        with opener.open(endpoint+'/public/blocks',timeout=5) as response:listing=response.read(1024*1024)
    except urllib.error.HTTPError as error:
        if error.code in (403,404):return  # Older private-only peers.
        raise
    remote=json.loads(listing)
    if not isinstance(remote,list) or len(remote)>10000 or any(not isinstance(n,str) or not re.fullmatch('[A-F0-9]{128}',n) for n in remote):
        raise MalformedData('Invalid public block inventory')
    with BlockBatch(directory,network,members) as batch:
        for digest in remote:
            if contains(directory,digest):continue
            with opener.open(endpoint+'/public/blocks/'+digest,timeout=5) as response:raw=response.read(MAX_PUBLIC_BLOCK+1)
            if hp_hexdigest(raw).upper()!=digest:raise MalformedData('Public block address mismatch')
            batch.add(raw)
    for digest,raw in blocks(directory,[name for name in names(directory) if name not in remote]):
        request=urllib.request.Request(endpoint+'/public/blocks',data=raw,method='POST')
        with opener.open(request,timeout=5) as response:response.read(1024)


def _sync_private_http(directory,endpoint,private):
    from private_network import PrivateRPC,fingerprint
    from cryptography import x509
    opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect())
    with opener.open(endpoint.rstrip('/')+'/identity',timeout=5) as response:raw=response.read(16385)
    peer=x509.load_pem_x509_certificate(json.loads(raw)['certificate'].encode())
    scopes=private.scopes_for(fingerprint(peer))
    if not scopes:raise PermissionError('Unknown private peer certificate')
    rpc=PrivateRPC(endpoint,private.key,private.cert,peer)
    for scope in scopes:
        names=rpc.call(scope,'/packets/list')['names']
        if not isinstance(names,list) or len(names)>10000 or any(not isinstance(n,str) or not re.fullmatch('[A-F0-9]{128}',n) for n in names):raise MalformedData('Invalid private inventory')
        for name in names:
            if PacketStore(directory).contains(name):continue
            content=bytearray();total=None
            while total is None or len(content)<total:
                part=rpc.call(scope,'/packets/get',dict(hash=name,offset=len(content),max_bytes=TRANSFER_BYTES))
                if type(part['total']) is not int or not 0<part['total']<=MAX_PACKET:raise MalformedData('Invalid private packet length')
                if total is not None and total!=part['total']:raise MalformedData('Changed private packet length')
                total=part['total'];data=base64.b64decode(part['data'],validate=True)
                if not data or len(content)+len(data)>total:raise MalformedData('Invalid private packet chunk')
                content.extend(data)
            validate_packet(content,name)
            if private.open(json.loads(content),context='packet')['scope']!=scope:raise MalformedData('Other private network')
            ChainIndex(directory).accept(content,name,private.open_packet)
            PacketStore(directory).write(content,name)
        for name in private.names(directory,scope):
            if name not in names:
                raw=PacketStore(directory).read(name)
                # Large packets use UDP chunking; avoid nested-envelope size expansion.
                if len(raw)>3*1024*1024:raise ValueError('Use private UDP for packets larger than 3 MiB')
                rpc.call(scope,'/packets/put',dict(data=base64.b64encode(raw).decode()))

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--store',default='db'); parser.add_argument('--host',default='127.0.0.1'); parser.add_argument('--port',type=int,default=8780)
    args=parser.parse_args()
    if args.host not in ('127.0.0.1','::1','localhost'):
        parser.error('Use peer.py for a certificate-authenticated private relay on a remote interface')
    Relay((args.host,args.port),args.store).serve_forever()
