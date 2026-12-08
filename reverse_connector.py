"""Peer-side outbound client for the reverse HTTP/HTTPS gateway."""
import base64
import json
import re
import threading
import time
import urllib.error
import urllib.request
from urllib.parse import urlsplit

from libraries.network.routes import public_peer_route

MAX_BODY=2*1024*1024


def endpoint(url,allow_local_http=False):
    parsed=urlsplit(url)
    if parsed.username or parsed.password or parsed.query or parsed.fragment or parsed.path not in ('','/') or not parsed.hostname:
        raise ValueError('Expected an HTTP(S) gateway base URL without credentials or path')
    if parsed.scheme=='https':return url.rstrip('/')
    if allow_local_http and parsed.scheme=='http' and parsed.hostname in ('localhost','127.0.0.1','::1'):
        return url.rstrip('/')
    raise ValueError('Gateway connections require HTTPS (HTTP allowed for local testing only)')


def request(url,token,data=None,timeout=30):
    if not isinstance(token,str) or len(token)<32:raise ValueError('Missing strong gateway token')
    headers={'Authorization':'Bearer '+token,'Accept':'application/json'}
    if data is not None:headers['Content-Type']='application/json';data=json.dumps(data).encode()
    req=urllib.request.Request(url,data,headers=headers,method='POST' if data is not None else 'GET')
    with urllib.request.urlopen(req,timeout=timeout) as response:
        raw=response.read(MAX_BODY+1)
        if len(raw)>MAX_BODY:raise ValueError('Gateway reply too large')
        return json.loads(raw)


def forward(job,public_url,api_url):
    method=job['method'];path=job['path']
    if not public_peer_route(method,path):raise PermissionError('Gateway requested a forbidden peer endpoint')
    url=(api_url if path=='/peers' else public_url)+path
    data=base64.b64decode(job['body'],validate=True)
    if len(data)>MAX_BODY:raise ValueError('Request exceeds relay limit')
    headers={key:value for key,value in job.get('headers',{}).items() if key in ('Accept','Content-Type') and isinstance(value,str) and len(value)<1000}
    local=urllib.request.Request(url,data=data if method=='POST' else None,headers=headers,method=method)
    try:
        with urllib.request.urlopen(local,timeout=8) as response:
            status=response.status;content_type=response.headers.get('Content-Type','application/octet-stream');body=response.read(MAX_BODY+1)
    except urllib.error.HTTPError as error:
        status=error.code;content_type='text/plain';body=error.read(MAX_BODY+1)
    if len(body)>MAX_BODY:raise ValueError('Local peer response exceeds gateway limit')
    return dict(status=status,content_type=content_type,body=base64.b64encode(body).decode())


def run(gateway,peer_id,token,public_url,api_url,stopped=None,allow_local_http=False):
    gateway=endpoint(gateway,allow_local_http)
    if not re.fullmatch('[A-Za-z0-9_-]{1,48}',peer_id):raise ValueError('Invalid gateway peer ID')
    stop=stopped or threading.Event()
    # The connector only talks to local peer listeners and never accepts a
    # remote-supplied URL or destination host.
    for local in (public_url,api_url):
        value=urlsplit(local)
        if value.scheme!='http' or value.hostname not in ('localhost','127.0.0.1','::1') or value.path not in ('','/'):
            raise ValueError('Reverse connector local destinations must be loopback HTTP')
    delay=.5
    while not stop.is_set():
        try:
            work=request(gateway+'/connector/next',token,timeout=30).get('job')
            delay=.5
            if not work:continue
            ident=work.get('id','')
            if not re.fullmatch('[a-f0-9]{32}',ident):continue
            try:result=forward(work,public_url,api_url)
            except Exception as error:result=dict(status=502,content_type='text/plain',body=base64.b64encode(('Peer forwarding error: '+type(error).__name__).encode()).decode())
            request(gateway+'/connector/reply/'+ident,token,result,timeout=12)
        except Exception as error:
            if not stop.is_set():print('Reverse gateway reconnecting:',type(error).__name__,str(error)[:130],flush=True)
            stop.wait(delay);delay=min(10,delay*2)
