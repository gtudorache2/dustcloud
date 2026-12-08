"""Bounded, opt-in HTTP(S) egress via the trusted worker supervisor.

The sandbox has no network namespace access. Its stdlib adapters communicate
over the existing authenticated per-job Unix-domain broker instead.
"""
import base64
import http.client
import ipaddress
import json
import os
import socket
import ssl
from urllib.parse import urlsplit

MAX_BODY = 128 * 1024
MAX_REPLY = 256 * 1024
ALLOWED_METHODS = {'GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'}


def _host_allowed(host, allowed):
    host = host.rstrip('.').lower()
    return host in allowed


def fetch(request, allowed, deadline=None):
    """Run one non-redirecting outbound request with hostname and IP checks."""
    import time
    if deadline is not None and time.monotonic() >= deadline:
        raise TimeoutError('Parent job expired')
    if not isinstance(request, dict):raise ValueError('Expected tunnel request')
    url=request.get('url')
    if not isinstance(url,str) or len(url)>4096:raise ValueError('Invalid URL')
    parsed=urlsplit(url)
    if parsed.scheme not in ('http','https') or not parsed.hostname or parsed.username or parsed.password or parsed.fragment:
        raise ValueError('Only absolute HTTP/HTTPS URLs without credentials or fragments are permitted')
    host=parsed.hostname.rstrip('.').lower()
    if not _host_allowed(host, allowed):raise PermissionError('HTTP tunnel destination is not in the peer allowlist')
    port=parsed.port or (443 if parsed.scheme=='https' else 80)
    if port not in (80,443):raise PermissionError('Only HTTP port 80 and HTTPS port 443 are permitted')
    method=request.get('method','GET')
    if method not in ALLOWED_METHODS:raise ValueError('Unsupported HTTP method')
    headers=request.get('headers',{})
    if not isinstance(headers,dict) or len(headers)>32:raise ValueError('Invalid headers')
    clean={}
    for name,value in headers.items():
        if (not isinstance(name,str) or not isinstance(value,str) or len(name)>100 or len(value)>4096 or
            not name.isascii() or not name.replace('-','').isalnum() or '\r' in value or '\n' in value):
            raise ValueError('Invalid HTTP header')
        if name.lower() in ('host','connection','proxy-authorization','transfer-encoding','content-length','upgrade'):
            raise ValueError('Reserved HTTP header')
        clean[name]=value
    body=base64.b64decode(request.get('body',''),validate=True)
    if len(body)>MAX_BODY:raise ValueError('HTTP request exceeds 128 KiB')
    addresses=socket.getaddrinfo(host,port,type=socket.SOCK_STREAM)
    if not addresses:raise OSError('Destination did not resolve')
    ips={info[4][0] for info in addresses}
    if any(not ipaddress.ip_address(ip).is_global for ip in ips):
        raise PermissionError('HTTP tunnel rejects private, loopback, link-local and special IP addresses')
    ip=sorted(ips)[0]
    timeout=min(8,max(.1,deadline-time.monotonic())) if deadline is not None else 8
    class PinnedHTTPS(http.client.HTTPSConnection):
        def connect(self):
            sock=socket.create_connection((ip,port),timeout=self.timeout)
            self.sock=self._context.wrap_socket(sock,server_hostname=host)
    connection=(PinnedHTTPS(host,port,timeout=timeout,context=ssl.create_default_context()) if parsed.scheme=='https'
                else http.client.HTTPConnection(ip,port,timeout=timeout))
    try:
        path=parsed.path or '/'
        if parsed.query:path+='?'+parsed.query
        clean['Host']=host if port in (80,443) else host+':'+str(port)
        connection.request(method,path,body=body if body else None,headers=clean)
        response=connection.getresponse()
        content=response.read(MAX_REPLY+1)
        if len(content)>MAX_REPLY:raise ValueError('HTTP response exceeds 256 KiB')
        return dict(status=response.status,reason=response.reason,headers=list(response.getheaders()),url=url,
                    body=base64.b64encode(content).decode())
    finally:connection.close()


def _rpc(payload):
    path=os.environ.get('PEER_HTTP_SOCKET');token=os.environ.get('PEER_HTTP_TOKEN')
    if not path or not token:raise OSError('HTTP tunnel is unavailable on this worker')
    raw=json.dumps(dict(payload,token=token),allow_nan=False).encode()+b'\n'
    if len(raw)>180000:raise ValueError('Tunnel request is too large')
    with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as connection:
        connection.settimeout(12);connection.connect(path);connection.sendall(raw)
        with connection.makefile('rb') as stream:reply=stream.readline(400000)
    if not reply.endswith(b'\n'):raise OSError('Incomplete tunnel response')
    value=json.loads(reply)
    if 'error' in value:raise OSError(value['error'])
    return value


def urlopen(url,data=None,timeout=socket._GLOBAL_DEFAULT_TIMEOUT,*,cafile=None,capath=None,cadefault=False,context=None):
    """urllib.request.urlopen-compatible response for HTTP(S) requests.

    Custom SSL contexts are deliberately unsupported: TLS validation is
    performed by the peer with its default trusted certificate roots.
    """
    import io
    import urllib.error
    import urllib.request
    from email.message import Message
    if context is not None or cafile or capath or cadefault:raise ValueError('Custom TLS contexts are unsupported in peer HTTP tunnel')
    if timeout is not socket._GLOBAL_DEFAULT_TIMEOUT and not (isinstance(timeout,(float,int)) and 0<timeout<=12):
        raise ValueError('Timeout must be 0–12 seconds')
    if isinstance(url,urllib.request.Request):
        method=url.get_method();headers=dict(url.header_items());body=url.data;url=url.full_url
    else:method='POST' if data is not None else 'GET';headers={};body=None
    if data is not None:body=data
    if body is not None and not isinstance(body,bytes):raise TypeError('data must be bytes')
    response=_rpc(dict(action='http',url=url,method=method,headers=headers,body=base64.b64encode(body or b'').decode()))
    headers_obj=Message()
    for key,value in response['headers']:headers_obj[key]=value
    from urllib.response import addinfourl
    result=addinfourl(io.BytesIO(base64.b64decode(response['body'])),headers_obj,response['url'],response['status'])
    result.msg=response['reason']
    if response['status']>=400:raise urllib.error.HTTPError(url,response['status'],response['reason'],headers_obj,result)
    return result


class TunnelHTTPConnection:
    """Basic http.client HTTPConnection-compatible request/response adapter."""
    scheme='http'
    def __init__(self,host,port=None,timeout=socket._GLOBAL_DEFAULT_TIMEOUT,source_address=None,blocksize=8192,**kwargs):
        if source_address is not None:raise ValueError('Custom source addresses are unavailable in the tunnel')
        self.host=host;self.port=port or (443 if self.scheme=='https' else 80)
        self.timeout=timeout;self._response=None;self._pending=None
    def connect(self):pass
    def request(self,method,url,body=None,headers={},*,encode_chunked=False):
        if encode_chunked:raise ValueError('Chunked requests are unsupported')
        if isinstance(body,str):body=body.encode()
        if body is not None and not isinstance(body,bytes):raise TypeError('Body must be bytes or string')
        absolute=url if url.startswith(('http://','https://')) else self.scheme+'://'+self.host+(':'+str(self.port) if self.port not in (80,443) else '')+(url if url.startswith('/') else '/'+url)
        self._pending=dict(action='http',url=absolute,method=method,headers=dict(headers),body=base64.b64encode(body or b'').decode())
    def getresponse(self):
        import io
        if self._pending is None:raise http.client.ResponseNotReady()
        raw=_rpc(self._pending);self._pending=None
        class Response:
            def __init__(self,value):
                self.status=self.code=value['status'];self.reason=value['reason'];self.version=11
                self.headers=value['headers'];self._body=io.BytesIO(base64.b64decode(value['body']))
            def read(self,amt=None):return self._body.read(amt)
            def getheader(self,name,default=None):return next((v for k,v in self.headers if k.lower()==name.lower()),default)
            def getheaders(self):return list(self.headers)
            def close(self):self._body.close()
            def isclosed(self):return self._body.closed
        return Response(raw)
    def close(self):self._pending=None
    def __enter__(self):return self
    def __exit__(self,*exc):self.close()


class TunnelHTTPSConnection(TunnelHTTPConnection):
    scheme='https'
    def __init__(self,*args,context=None,check_hostname=None,**kwargs):
        if context is not None or check_hostname is False:raise ValueError('Custom TLS contexts are unsupported')
        super().__init__(*args,**kwargs)
