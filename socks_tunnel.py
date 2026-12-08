"""Authenticated, bounded TCP CONNECT relay for isolated Python scripts.

The guest reaches a Unix-domain broker endpoint; the supervisor resolves and
connects to an explicitly allowed public destination, then forwards bytes.
"""
import ipaddress
import json
import os
import selectors
import socket
import time

MAX_TRANSFER = 2 * 1024 * 1024


def dial(host, port, allowed_hosts, allowed_ports, deadline):
    if not isinstance(host,str) or len(host)>253 or host.rstrip('.').lower() not in allowed_hosts:
        raise PermissionError('SOCKS destination is not allowed')
    if type(port) is not int or port not in allowed_ports:
        raise PermissionError('SOCKS destination port is not allowed')
    addresses=socket.getaddrinfo(host,port,type=socket.SOCK_STREAM)
    if not addresses:raise OSError('SOCKS destination did not resolve')
    # Reject mixed global/private DNS sets, not merely the address selected.
    if any(not ipaddress.ip_address(entry[4][0]).is_global for entry in addresses):
        raise PermissionError('SOCKS tunnel rejects local or reserved addresses')
    remaining=max(.1,min(8,deadline-time.monotonic()))
    return socket.create_connection((addresses[0][4][0],port),timeout=remaining)


def bridge(client, remote, deadline):
    """Duplex byte forwarding with a deadline and a total per-stream quota."""
    total=0
    with selectors.DefaultSelector() as selector:
        client.setblocking(False);remote.setblocking(False)
        selector.register(client,selectors.EVENT_READ,remote)
        selector.register(remote,selectors.EVENT_READ,client)
        while selector.get_map() and time.monotonic()<deadline:
            for key,_ in selector.select(min(.25,max(0,deadline-time.monotonic()))):
                chunk=key.fileobj.recv(16384)
                if not chunk:return
                total+=len(chunk)
                if total>MAX_TRANSFER:raise ValueError('SOCKS stream exceeds 2 MiB quota')
                # Never wait indefinitely on the other endpoint's send buffer.
                target=key.data;view=memoryview(chunk)
                while view:
                    if time.monotonic()>=deadline:raise TimeoutError('SOCKS stream deadline reached')
                    with selectors.DefaultSelector() as writer:
                        writer.register(target,selectors.EVENT_WRITE)
                        if not writer.select(min(.25,max(0,deadline-time.monotonic()))):continue
                    sent=target.send(view)
                    if sent<=0:return
                    view=view[sent:]


def connect(address,timeout=None):
    """Return a connected Unix socket carrying a TCP stream via the peer."""
    path=os.environ.get('PEER_SOCKS_SOCKET');token=os.environ.get('PEER_SOCKS_TOKEN')
    if not path or not token:raise OSError('SOCKS tunnel is not enabled on this worker')
    if not isinstance(address,tuple) or len(address)!=2:raise TypeError('Expected (host, port)')
    host,port=address
    connection=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)
    try:
        connection.settimeout(min(10,timeout) if timeout is not None else 10)
        connection.connect(path)
        raw=json.dumps(dict(token=token,action='socks',host=host,port=port)).encode()+b'\n'
        connection.sendall(raw)
        data=bytearray()
        while not data.endswith(b'\n'):
            if len(data)>2048:raise OSError('Invalid SOCKS handshake')
            part=connection.recv(1)
            if not part:raise OSError('SOCKS broker closed before handshake')
            data.extend(part)
        response=json.loads(data)
        if response.get('connected') is not True:raise OSError(response.get('error','SOCKS CONNECT denied'))
        connection.settimeout(timeout)
        return connection
    except BaseException:
        connection.close();raise


class Socket:
    """A conservative socket.socket(AF_INET, SOCK_STREAM) script adapter."""
    def __init__(self,family=socket.AF_INET,type=socket.SOCK_STREAM,proto=0,fileno=None):
        if family not in (socket.AF_INET,socket.AF_INET6) or type!=socket.SOCK_STREAM or proto not in (0,socket.IPPROTO_TCP) or fileno is not None:
            raise OSError('Only outbound TCP socket connections are supported')
        self._socket=None;self._timeout=None
    def connect(self,address):
        if self._socket is not None:raise OSError('Socket already connected')
        self._socket=connect(address,self._timeout)
    def connect_ex(self,address):
        import errno
        try:self.connect(address);return 0
        except OSError as error:return error.errno or errno.ECONNREFUSED
    def settimeout(self,value):
        self._timeout=value
        if self._socket:self._socket.settimeout(value)
    def gettimeout(self):return self._timeout
    def setblocking(self,flag):self.settimeout(None if flag else 0.0)
    def close(self):
        if self._socket:self._socket.close();self._socket=None
    def fileno(self):return self._socket.fileno() if self._socket else -1
    def send(self,*a,**kw):return self._socket.send(*a,**kw)
    def sendall(self,*a,**kw):return self._socket.sendall(*a,**kw)
    def recv(self,*a,**kw):return self._socket.recv(*a,**kw)
    def recv_into(self,*a,**kw):return self._socket.recv_into(*a,**kw)
    def makefile(self,*a,**kw):return self._socket.makefile(*a,**kw)
    def shutdown(self,*a,**kw):return self._socket.shutdown(*a,**kw)
    def __enter__(self):return self
    def __exit__(self,*exc):self.close()
    def __getattr__(self,name):
        if name in ('bind','listen','accept','detach','dup'):
            raise OSError('Inbound sockets are disabled in the worker')
        if self._socket is not None:return getattr(self._socket,name)
        raise AttributeError(name)
