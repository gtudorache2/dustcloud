"""Loopback-only peer administration; never mounted on the public peer API."""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ipaddress
import json
import os
from pathlib import Path
import secrets
import threading
from urllib.parse import urlsplit

from worker_resources import DEFAULTS as RESOURCE_DEFAULTS, settings as resource_settings

EDITABLE_FIELDS=set(RESOURCE_DEFAULTS)|{'environment','bootstrap_peers','database_config','billing_price','settlement_manifest',
                 'members','allow_legacy_database','private_network','function_slots','function_packages','public_api','discovery_interval','memory_limit_mb','trust_registry_url','trust_anchor','http_tunnel_hosts','socks_tunnel_hosts','socks_tunnel_ports'}


def validate_configuration(value,current,base,worker=False,transport='udp'):
    """Validate a complete form snapshot before atomically replacing the configuration."""
    if not isinstance(value,dict):raise ValueError('Expected configuration fields')
    defaults=dict(billing_price=None,settlement_manifest='',database_config='',allow_legacy_database=False,private_network=True)
    original={**defaults,**current}
    if any(key not in EDITABLE_FIELDS and (key not in original or item!=original[key]) for key,item in value.items()):
        raise ValueError('Identity, storage, managed connection fields and unknown fields are read-only')
    candidate={**current,**{key:item for key,item in value.items() if key in EDITABLE_FIELDS}}
    simple=validate_settings({key:candidate.get(key,default) for key,default in dict(environment='',bootstrap_peers=[],database_config='').items()})
    candidate.update(simple)
    memory=candidate.get('memory_limit_mb',768)
    if type(memory) is not int or not 256<=memory<=16384:raise ValueError('Worker memory limit must be 256–16384 MiB')
    interval=candidate.get('discovery_interval',5)
    if type(interval) is not int or not 1<=interval<=3600:raise ValueError('Discovery interval must be 1–3600 seconds')
    if transport=='http' and any(p.startswith('udp://') for p in simple['bootstrap_peers']):raise ValueError('UDP addresses require UDP transport')
    if candidate.get('private_network',True) is not True:raise ValueError('Private networks must remain enabled')
    if type(candidate.get('allow_legacy_database',False)) is not bool:raise ValueError('Legacy block setting must be a checkbox')
    price=candidate.get('billing_price')
    if price is not None and (type(price) is not int or not 0<price<=2**63-1):raise ValueError('Billing price must be a positive integer or disabled')
    if price is not None and not worker:raise ValueError('Billing requires starting this peer in worker mode')
    if price is not None and simple['database_config']:raise ValueError('Paid workers must not hold client private keys; clear owner configuration')
    base=Path(base)
    if simple['database_config']:
        target=base/simple['database_config']
        if not target.is_file():raise ValueError('Owner configuration does not exist')
        owner=json.loads(target.read_text())
        if owner.get('environment')!=candidate['environment']:raise ValueError('Owner and worker environments must match')
    from peer_packets import certificate,private_key,fingerprint
    own=certificate(base/current['certificate'])
    members=candidate.get('members')
    if not isinstance(members,dict) or not 1<=len(members)<=128:raise ValueError('Use 1–128 pinned members')
    for identity,member in members.items():
        if not isinstance(member,dict) or set(member)-{'certificate','permissions','revoked'}:raise ValueError('Invalid member fields')
        name=member.get('certificate')
        if not isinstance(name,str) or not name or len(name)>4096:raise ValueError('Member needs a public certificate path')
        cert=certificate(base/name)
        from cryptography.hazmat.primitives.asymmetric import ec
        if not isinstance(cert.public_key(),ec.EllipticCurvePublicKey) or not isinstance(cert.public_key().curve,ec.SECP256R1):raise ValueError('Members require P-256 public certificates')
        if fingerprint(cert)!=identity:raise ValueError('Member certificate fingerprint mismatch')
        permissions=member.get('permissions')
        if not isinstance(permissions,list) or any(p not in {'database','block:create','run','pip','result','wallet','settlement','relay','function'} for p in permissions):raise ValueError('Invalid member permissions')
        if type(member.get('revoked',False)) is not bool:raise ValueError('Revoked must be a checkbox')
    identity=fingerprint(own)
    if identity not in members or members[identity].get('revoked'):raise ValueError('The owner must remain an active pinned member')
    manifest=candidate.get('settlement_manifest','')
    if not isinstance(manifest,str) or len(manifest)>4096:raise ValueError('Invalid settlement manifest path')
    if price is not None and not manifest:raise ValueError('Paid workers require a private settlement manifest')
    if manifest:
        from private_network import read_private
        from settlement import validate_manifest
        validators=validate_manifest(read_private(base/manifest,private_key(base/current['key'])))
        if worker and identity in validators:raise ValueError('Worker and validator identities must be separate')
    for field in ('database_config','settlement_manifest'):
        if not candidate.get(field):candidate.pop(field,None)
    if price is None:candidate.pop('billing_price',None)
    slots=candidate.get('function_slots',2)
    if type(slots) is not int or not 1<=slots<=16:raise ValueError('Function slots must be 1–16')
    packages=candidate.get('function_packages',[])
    if not isinstance(packages,list) or len(packages)>16 or any(not isinstance(p,str) or not p or p.startswith('-') or '\n' in p or '\r' in p for p in packages):raise ValueError('Invalid cooperative function packages')
    import re
    hosts=candidate.get('http_tunnel_hosts',[])
    if not isinstance(hosts,list) or len(hosts)>32 or any(not isinstance(h,str) or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9.-]{0,252}',h) for h in hosts):
        raise ValueError('HTTP tunnel allowlist accepts up to 32 DNS hostnames')
    candidate['http_tunnel_hosts']=list(dict.fromkeys(h.lower().rstrip('.') for h in hosts))
    socks_hosts=candidate.get('socks_tunnel_hosts',[])
    socks_ports=candidate.get('socks_tunnel_ports',[80,443])
    if not isinstance(socks_hosts,list) or len(socks_hosts)>32 or any(not isinstance(h,str) or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9.-]{0,252}',h) for h in socks_hosts):
        raise ValueError('SOCKS tunnel allowlist accepts up to 32 DNS hostnames')
    if not isinstance(socks_ports,list) or len(socks_ports)>16 or any(type(port) is not int or not 1<=port<=65535 for port in socks_ports):
        raise ValueError('SOCKS tunnel ports must be 1–16 valid TCP port numbers')
    candidate['socks_tunnel_hosts']=list(dict.fromkeys(h.lower().rstrip('.') for h in socks_hosts))
    candidate['socks_tunnel_ports']=list(dict.fromkeys(socks_ports))
    if candidate.get('public_api'):
        from worker_market import endpoint
        candidate['public_api']=endpoint(candidate['public_api'])
    if bool(candidate.get('trust_registry_url')) != bool(candidate.get('trust_anchor')):
        raise ValueError('Set both trust registry URL and pinned CA certificate')
    if candidate.get('trust_registry_url'):
        for member_identity,member in members.items():
            if member_identity!=identity and 'block:create' in member.get('permissions',()):
                # Bootstrap stores CA-issued clients locally as well. Saving
                # unrelated settings must not mistake them for new manual grants.
                previous=current.get('members',{}).get(member_identity,{})
                if (candidate.get('trust_anchor')!=current.get('trust_anchor') or
                        candidate.get('trust_registry_url')!=current.get('trust_registry_url') or
                        'block:create' not in previous.get('permissions',()) or
                        not set(member['permissions'])<=set(previous.get('permissions',())) or
                        (previous.get('revoked',False) and not member.get('revoked',False))):
                    raise ValueError('New block creators must be issued by the trust authority, not manually pinned')
                from cryptography.hazmat.primitives.asymmetric import ec
                authority=certificate(base/candidate['trust_anchor'])
                creator=certificate(base/member['certificate'])
                if creator.issuer!=authority.subject:
                    raise ValueError('Block creator certificate was not issued by the configured trust authority')
                authority.public_key().verify(creator.signature,creator.tbs_certificate_bytes,
                                              ec.ECDSA(creator.signature_hash_algorithm))
    return candidate


def validate_settings(value):
    if not isinstance(value, dict) or set(value) - {'environment', 'bootstrap_peers', 'database_config'}:
        raise ValueError('Unknown configuration field')
    environment = value.get('environment')
    if not isinstance(environment, str) or not environment.strip() or len(environment) > 128:
        raise ValueError('Environment must contain 1 to 128 characters')
    peers = value.get('bootstrap_peers')
    if not isinstance(peers, list) or len(peers) > 64:
        raise ValueError('Provide at most 64 peer addresses')
    for endpoint in peers:
        if not isinstance(endpoint, str) or len(endpoint) > 2048:
            raise ValueError('Invalid peer address')
        url = urlsplit(endpoint)
        if (url.scheme not in ('udp', 'http', 'https') or not url.hostname or
                url.username or url.password or url.query or url.fragment or
                url.path not in ('', '/') or (url.scheme == 'udp' and not url.port)):
            raise ValueError('Use udp://HOST:PORT or an HTTP/HTTPS peer base URL')
        _ = url.port  # Validate range for HTTP URLs too.
    database = value.get('database_config', '')
    if not isinstance(database, str) or len(database) > 4096:
        raise ValueError('Invalid database config path')
    return dict(environment=environment.strip(), bootstrap_peers=list(dict.fromkeys(peers)),
                database_config=database.strip())


class Dashboard(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, port, status, settings, update, restart, diagnostics=None):
        self.status = status
        self.diagnostics = diagnostics or (lambda: dict(counters={}, peers=[], peer_health=[]))
        self.settings = settings
        self.update = update
        self.restart = restart
        self.token = secrets.token_urlsafe(32)
        self.mutation_lock = threading.Lock()
        self._port_mutex=None
        if os.name=='nt' and port:
            # Windows SO_REUSEADDR otherwise permits two dashboards to listen on
            # the same address, causing requests to reach different versions.
            import ctypes
            from ctypes import wintypes
            kernel=ctypes.WinDLL('kernel32',use_last_error=True)
            kernel.CreateMutexW.argtypes=[ctypes.c_void_p,wintypes.BOOL,wintypes.LPCWSTR];kernel.CreateMutexW.restype=wintypes.HANDLE
            kernel.CloseHandle.argtypes=[wintypes.HANDLE]
            handle=kernel.CreateMutexW(None,False,'Local\\dustcloud-dashboard-'+str(port))
            error=ctypes.get_last_error()
            if not handle:raise ctypes.WinError(error)
            if error==183:
                kernel.CloseHandle(handle);raise OSError('A dashboard already owns localhost port '+str(port)+'. Open it or select another port.')
            self._port_mutex=(kernel,handle)
        try:super().__init__(('127.0.0.1', port), Handler)
        except BaseException:
            if self._port_mutex:self._port_mutex[0].CloseHandle(self._port_mutex[1]);self._port_mutex=None
            raise

    def server_close(self):
        super().server_close()
        if self._port_mutex:self._port_mutex[0].CloseHandle(self._port_mutex[1]);self._port_mutex=None

    def get_request(self):
        connection, address = super().get_request()
        connection.settimeout(5)
        return connection, address


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _local(self):
        port = self.server.server_port
        hosts = {f'127.0.0.1:{port}', f'localhost:{port}'}
        if not ipaddress.ip_address(self.client_address[0]).is_loopback or self.headers.get('Host') not in hosts:
            self.send_error(403)
            return False
        origin = self.headers.get('Origin')
        if origin and origin not in {'http://' + host for host in hosts}:
            self.send_error(403)
            return False
        if self.headers.get('Sec-Fetch-Site') == 'cross-site':
            self.send_error(403)
            return False
        return True

    def _reply(self, value, status=200, html=False):
        raw = value.encode() if html else json.dumps(value).encode()
        self.send_response(status)
        self.send_header('Content-Type', 'text/html; charset=utf-8' if html else 'application/json')
        self.send_header('Content-Length', str(len(raw)))
        self.send_header('Cache-Control', 'no-store')
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.send_header('X-Frame-Options', 'DENY')
        self.send_header('Content-Security-Policy', "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        if not self._local():
            return
        if self.path == '/':
            self._reply((Path(__file__).parent/'assets/dashboards/peer_dashboard.html').read_text(encoding='utf-8'), html=True)
        elif self.path == '/api/status':
            self._reply(self.server.status())
        elif self.path == '/api/diagnostics':
            self._reply(self.server.diagnostics())
        elif self.path == '/api/config':
            self._reply(dict(settings=self.server.settings(), token=self.server.token))
        elif self.path == '/api/config/fields' and hasattr(self.server,'full_settings'):
            self._reply(dict(self.server.full_settings(),token=self.server.token))
        else:
            self.send_error(404)

    def do_POST(self):
        if not self._local():
            return
        if not secrets.compare_digest(self.headers.get('X-Peer-Token', '').encode(), self.server.token.encode()):
            self.send_error(403)
            return
        try:
            if self.headers.get('Content-Type') != 'application/json':
                raise ValueError('Expected application/json')
            size = int(self.headers.get('Content-Length', '0'))
            if not 0 < size <= 65536:
                raise ValueError('Invalid request size')
            raw = self.rfile.read(size)
            if len(raw) != size:
                raise ValueError('Incomplete request')
            value = json.loads(raw)
            with self.server.mutation_lock:
                if self.path == '/api/config/fields' and hasattr(self.server,'full_update'):
                    self.server.full_update(value)
                    self._reply(dict(message='Configuration saved. Restart this peer to apply changes.'))
                elif self.path == '/api/config':
                    self.server.update(validate_settings(value))
                    self._reply(dict(message='Configuration saved. Restart to apply it.'))
                elif self.path == '/api/restart':
                    self._reply(dict(message='Restart requested. Any current job will finish first.'))
                    self.server.restart()
                else:
                    self.send_error(404)
        except (ValueError, OSError, TypeError) as error:
            self._reply(dict(error=str(error)), status=400)
