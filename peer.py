"""Start a packet peer with LAN discovery and continuous replication."""
from client_debt import BLOCK_BYTES
from worker_resources import offer as resource_offer
import argparse
import ipaddress
import json
import os
from pathlib import Path
import socket
import threading
import time
import uuid
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit, parse_qs

from peer_api import enroll, load, poll
from peer_packets import certificate, fingerprint
from peer_transport import Relay, sync
from peer_udp import HASH as PACKET_HASH, PRIVATE_CHUNK

DISCOVERY_PORT = 8781
MAX_PEERS = 64


class PeerAPI(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, address, snapshot, authority=None, validator=None, settlement=None, private_context=None, work_quote=None,packet_store=None):
        self.snapshot = snapshot
        self.authority = authority
        self.validator = validator
        self.work_quote = work_quote
        self.packet_store=packet_store if callable(packet_store) else Path(packet_store) if packet_store is not None else None
        self.settlement = settlement
        self.private = private_context or (settlement.private if settlement is not None else None)
        if self.private is None and authority is not None:
            from private_network import from_packets
            self.private = from_packets(authority.packets)
        self.rpc_seen = {}; self.rpc_lock = threading.Lock()
        super().__init__(address, PeerAPIHandler)

    def get_request(self):
        connection, address = super().get_request()
        connection.settimeout(5)
        return connection, address


class PeerAPIHandler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        if self.path == '/identity' and self.server.private is not None:
            from private_network import pem
            raw = json.dumps(dict(certificate=pem(self.server.private.cert))).encode()
            self.send_response(200); self.send_header('Content-Type','application/json')
            self.send_header('Content-Length',str(len(raw))); self.end_headers(); self.wfile.write(raw)
            return
        if self.server.private is not None and self.path.startswith('/settlement/'):
            self.send_error(403, 'Use certificate-encrypted private RPC'); return
        if self.path.startswith('/settlement/') and self.server.settlement is not None:
            try:
                url = urlsplit(self.path); query = parse_qs(url.query)
                ledger = self.server.settlement
                if url.path == '/settlement/genesis':
                    result = dict(genesis=ledger.manifest, ledger=ledger.network)
                elif url.path == '/settlement/status':
                    result = ledger.status(query.get('account', [None])[0])
                elif url.path == '/settlement/certificates':
                    result = ledger.certificates(int(query.get('after', ['0'])[0]))
                else:
                    self.send_error(404); return
                raw = json.dumps(result).encode(); self.send_response(200)
            except Exception as error:
                raw = json.dumps(dict(error=str(error))).encode(); self.send_response(400)
            self.send_header('Content-Type', 'application/json'); self.send_header('Content-Length', str(len(raw)))
            self.send_header('Cache-Control', 'no-store'); self.end_headers(); self.wfile.write(raw)
            return
        if self.path != '/peers':
            self.send_error(404)
            return
        snapshot = dict(self.server.snapshot()); snapshot.pop('environment', None)
        raw = json.dumps(snapshot).encode()
        self.send_response(200)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Cache-Control', 'no-store')
        self.send_header('Content-Length', str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_POST(self):
        if self.path == '/private' and self.server.private is not None:
            self.private_rpc(); return
        if self.server.private is not None:
            self.send_error(403, 'Use certificate-encrypted private RPC'); return
        if not ((self.path == '/networks' and self.server.authority is not None) or
                (self.path == '/validate' and self.server.validator is not None) or
                (self.path == '/settlement/transactions' and self.server.settlement is not None)):
            self.send_error(404)
            return
        try:
            size = int(self.headers.get('Content-Length', '0'))
            if self.headers.get('Content-Type') != 'application/json' or not 0 < size <= 32768:
                raise ValueError('Expected JSON enrollment request within 32 KiB')
            raw = self.rfile.read(size)
            if len(raw) != size:
                raise ValueError('Incomplete request')
            request = json.loads(raw)
            if self.path == '/validate':
                receipt = self.server.validator(request.get('block'), request.get('nonce'))
            elif self.path == '/settlement/transactions':
                receipt = self.server.settlement.advertise(request)
            else:
                receipt = self.server.authority.create(request)
        except Exception as error:
            raw = json.dumps(dict(error=str(error) or 'Invalid enrollment proof')).encode()
            self.send_response(400)
        else:
            raw = json.dumps(receipt).encode()
            self.send_response(202 if self.path == '/settlement/transactions' else (200 if self.path == '/validate' else 201))
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(raw)))
        self.send_header('Cache-Control', 'no-store')
        self.end_headers()
        self.wfile.write(raw)

    def private_rpc(self):
        from private_network import canonical, open_envelope, seal, fingerprint
        try:
            size = int(self.headers.get('Content-Length', '0'))
            if self.headers.get('Content-Type') != 'application/json' or not 0 < size <= 6 * 1024 * 1024:
                raise ValueError('Invalid private request size')
            raw = self.rfile.read(size)
            if len(raw) != size: raise ValueError('Incomplete request')
            message, client = open_envelope(json.loads(raw), self.server.private.key)
            if message['context'] != 'rpc' or type(message['issued_at']) is not int or abs(time.time() - message['issued_at']) > 300:
                raise PermissionError('Invalid private request context or freshness')
            from certificate_wallet import require_current
            require_current(client)
            request = message['payload']; scope = message['scope']; route = request['route']
            identity = fingerprint(client)
            if self.server.authority:
                for record in self.server.authority.records.values():
                    body = record['receipt']['body']
                    from cryptography import x509
                    self.server.private.add(body['environment'], [x509.load_pem_x509_certificate(body['certificate'].encode())])
            enrollment = route == '/networks' and scope == 'enrollment' and self.server.authority is not None
            if not enrollment and not self.server.private.allowed(scope, identity):
                raise PermissionError('Not a private network member')
            with self.server.rpc_lock:
                self.server.rpc_seen = {k: t for k, t in self.server.rpc_seen.items() if time.time() - t < 300}
                marker = (identity, message['id'])
                if marker in self.server.rpc_seen or len(self.server.rpc_seen) >= 4096:
                    raise PermissionError('Replayed private request or capacity exceeded')
                self.server.rpc_seen[marker] = time.time()
        except Exception:
            self.send_error(403, 'Private certificate authentication required'); return
        try:
            body = request.get('body'); method = request.get('method')
            url = urlsplit(route); query = parse_qs(url.query)
            ledger = self.server.settlement
            if enrollment and method == 'POST':
                from cryptography import x509
                if fingerprint(x509.load_pem_x509_certificate(body['body']['certificate'].encode())) != identity:
                    raise PermissionError('Enrollment signing identities differ')
                result = self.server.authority.create(body)
                from cryptography import x509
                self.server.private.add(result['body']['environment'],[x509.load_pem_x509_certificate(result['body']['certificate'].encode())])
            elif url.path=='/network/ready' and method=='GET':
                result=dict(environment=scope,peer=fingerprint(self.server.private.cert),client=identity)
            elif url.path.startswith('/settlement/') and ledger is not None and scope == ledger.network:
                if url.path == '/settlement/genesis' and method == 'GET': result = dict(genesis=ledger.manifest, ledger=ledger.network)
                elif url.path == '/settlement/status' and method == 'GET': result = ledger.status(query.get('account',[None])[0])
                elif url.path == '/settlement/certificates' and method == 'GET': result = ledger.certificates(int(query.get('after',['0'])[0]))
                elif url.path == '/settlement/transactions' and method == 'POST': result = ledger.advertise(body)
                else: raise ValueError('Unknown private settlement route')
            elif (url.path.startswith('/packets/') or url.path.startswith('/replicas/')) and self.server.packet_store is not None:
                from peer_transport import private_packets
                store=self.server.packet_store(scope) if callable(self.server.packet_store) else self.server.packet_store
                result=private_packets(store,self.server.private,scope,url.path,body)
            elif url.path == '/work/quote' and method == 'GET' and self.server.work_quote:
                result = self.server.work_quote(scope)
            elif url.path == '/validate' and method == 'POST' and self.server.validator:
                result = self.server.validator(body.get('block'), body.get('nonce'), scope)
            else:
                raise PermissionError('Private route is unavailable in this network')
            payload = dict(result=result)
        except Exception as error:
            payload = dict(error=str(error))
        envelope = seal(payload, [client], scope, self.server.private.key, self.server.private.cert,
                        context='rpc-reply', reply_to=message['id'])
        raw = canonical(envelope)
        self.send_response(200); self.send_header('Content-Type','application/json')
        self.send_header('Cache-Control','no-store'); self.send_header('Content-Length',str(len(raw)))
        self.end_headers(); self.wfile.write(raw)


def save_config(path, config):
    path = Path(path)
    temporary = path.with_name('.peer-' + uuid.uuid4().hex + '.tmp')
    try:
        temporary.write_text(json.dumps(config, indent=2) + '\n', encoding='utf-8')
        temporary.replace(path)
    finally:
        temporary.unlink(missing_ok=True)


def trust_certificate(config, directory, cert_path, permissions):
    cert_path = Path(cert_path)
    identity = fingerprint(certificate(cert_path))
    target = Path(directory) / ('member-' + identity + '.pem')
    target.write_bytes(cert_path.read_bytes())
    previous = config['members'].get(identity, {}).get('permissions', [])
    config['members'][identity] = dict(certificate=target.name,
                                      permissions=sorted(set(previous) | set(permissions)))
    print('Trusted certificate:', identity, 'for', ', '.join(permissions))
    return identity


def discovery_endpoint(raw, address, environment, own_id, private=False):
    """Use the datagram source, never a URL supplied by an untrusted announcement."""
    if len(raw) > 1024:
        return None
    try:
        message = json.loads(raw)
        if (message['protocol'] != 'hole-peer-v1' or
                (not private and message.get('environment') != environment) or message['id'] == own_id):
            return None
        port = message['port']
        if type(port) is not int or not 1 <= port <= 65535:
            return None
        host = ipaddress.IPv4Address(address[0])
        if not (host.is_private or host.is_loopback) or host.is_multicast or host.is_unspecified:
            return None
        transport = message.get('transport', 'http')
        if transport not in ('http', 'udp'):
            return None
        return f'{transport}://{host}:{port}'
    except (ValueError, KeyError, TypeError):
        return None


class Discovery:
    def __init__(self, environment, port, discovery_port=DISCOVERY_PORT, transport='http', private=False, interval=5):
        if type(interval) is not int or not 1<=interval<=3600:raise ValueError('Discovery interval must be 1–3600 seconds')
        self.interval=interval
        self.environment = environment
        self.port = port
        self.transport = transport
        self.private=private
        self.id = uuid.uuid4().hex
        self.peers = {}
        self.lock = threading.Lock()
        self.socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
            self.socket.bind(('', discovery_port))
            self.socket.settimeout(0.5)
        except BaseException:
            self.socket.close()
            raise
        self.discovery_port = discovery_port

    def endpoints(self):
        with self.lock:
            now = time.monotonic()
            self.peers = {url: seen for url, seen in self.peers.items() if now - seen < max(30,self.interval*3)}
            return sorted(self.peers)

    def run(self, stopped):
        announcement=dict(protocol='hole-peer-v1',port=self.port,id=self.id,transport=self.transport)
        if not self.private:announcement['environment']=self.environment
        announcement=json.dumps(announcement).encode()
        next_send = 0
        while not stopped.is_set():
            if time.monotonic() >= next_send:
                for host in ('255.255.255.255', '127.0.0.1'):
                    try:
                        self.socket.sendto(announcement, (host, self.discovery_port))
                    except OSError:
                        pass
                next_send = time.monotonic() + self.interval
            try:
                raw, address = self.socket.recvfrom(1025)
            except socket.timeout:
                continue
            except OSError:
                return
            endpoint = discovery_endpoint(raw, address, self.environment, self.id,self.private)
            if endpoint:
                with self.lock:
                    if endpoint in self.peers or len(self.peers) < MAX_PEERS:
                        self.peers[endpoint] = time.monotonic()


def reset_configs(paths, workspace):
    """Switch to empty stores and a fresh group without deleting recovery data."""
    workspace = Path(workspace).resolve()
    generation = uuid.uuid4().hex[:12]
    prepared = []
    # Validate all targets before modifying any configuration.
    for path in paths:
        path = Path(path).resolve()
        if not path.is_relative_to(workspace):
            raise ValueError('Reset config must be inside the workspace')
        config = json.loads(path.read_text(encoding='utf-8'))
        store = (path.parent / config['store']).resolve()
        if not store.is_relative_to(workspace):
            raise ValueError('Reset store must be inside the workspace')
        prepared.append((path, config))
    backup = workspace / 'python_env/state' / ('reset-backup-' + generation)
    backup.mkdir(parents=True)
    for index, (path, config) in enumerate(prepared):
        (backup / f'{index}-peer.json').write_text(json.dumps(dict(path=str(path), config=config), indent=2))
    for path, config in prepared:
        config['store'] = 'packets-' + generation
        config['environment'] += '-reset-' + generation
        (path.parent / config['store']).mkdir()
        save_config(path, config)
    return backup


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--config', type=Path, default=Path(__file__).parent / 'state/alpha/peer.json')
    parser.add_argument('--environment', default='alpha', help='Environment for a NEW identity')
    parser.add_argument('--host', default='0.0.0.0')
    parser.add_argument('--port', type=int, default=8780)
    parser.add_argument('--transport', choices=['udp', 'http'], default='udp')
    parser.add_argument('--api-host', default='127.0.0.1', help='HTTP peer-list API bind address')
    parser.add_argument('--api-port', type=int, default=8782)
    parser.add_argument('--dashboard-port', type=int, default=8783, help='Localhost-only dashboard port')
    parser.add_argument('--public-peer', help='Advertised data endpoint for new networks, e.g. udp://peer.example.net:8780')
    parser.add_argument('--public-api',help='Reachable HTTP/HTTPS API base address advertised to private-network clients')
    parser.add_argument('--reverse-gateway',help='HTTPS reverse gateway base URL (peer connects outward)')
    parser.add_argument('--reverse-gateway-id',help='Public identifier configured at the gateway')
    parser.add_argument('--reverse-gateway-token-env',default='PEER_GATEWAY_TOKEN',help='Environment variable containing gateway connector token')
    parser.add_argument('--reverse-gateway-local-http',action='store_true',help='Allow loopback HTTP gateway for development only')
    parser.add_argument('--settlement-manifest', type=Path, help='Trusted genesis manifest for optional quorum settlement')
    parser.add_argument('--billing-price', type=int, help='Client-approved credits per validated 128 KiB output block')
    parser.add_argument('--peer', action='append', default=[], help='Seed relay URL (repeatable)')
    parser.add_argument('--no-discovery', action='store_true')
    parser.add_argument('--discovery-port', type=int, default=DISCOVERY_PORT)
    parser.add_argument('--discovery-interval',type=int,help='LAN discovery announcement interval in seconds (default: 5)')
    parser.add_argument('--worker', action='store_true', help='Run provisioned Linux VM jobs')
    parser.add_argument('--no-work', action='store_true', help='Disable automatic script work; relay packets only')
    parser.add_argument('--function-worker',action='store_true',help='Run isolated cooperative functions without a database owner key')
    parser.add_argument('--database-config', type=Path, help='Owner config already provisioned in this VM')
    parser.add_argument('--trust-worker', type=Path, help='Verified worker public PEM certificate; allow results')
    parser.add_argument('--reset-local', action='store_true', help='Reset this config and exit; preserve old store')
    parser.add_argument('--reset-all-local', action='store_true', help='Reset all identities under python_env/state and exit')
    args = parser.parse_args()
    if bool(args.reverse_gateway)!=bool(args.reverse_gateway_id):parser.error('Set both --reverse-gateway and --reverse-gateway-id')
    if args.no_work and args.worker:parser.error('Choose --worker or --no-work')
    if not args.worker and not args.no_work and not args.function_worker:
        try:
            from peer_vm import verify_vm
            verify_vm();args.worker=True
        except (RuntimeError,OSError):pass
    if args.function_worker:
        from peer_vm import verify_vm
        verify_vm()
    path = args.config.resolve()
    if args.reset_all_local:
        workspace = Path(__file__).resolve().parents[1]
        paths = sorted((workspace / 'python_env/state').rglob('peer.json'))
        if not paths:
            parser.error('No local identities to reset')
        print('Previous configurations saved in:', reset_configs(paths, workspace))
        return
    if not path.exists():
        if path.name != 'peer.json':
            parser.error('New identities must use a path ending in peer.json')
        environment = args.environment
        if args.database_config:
            environment = json.loads(args.database_config.read_text(encoding='utf-8'))['environment']
        enroll(path.parent, environment)
    if args.reset_local:
        print('Previous configuration saved in:', reset_configs([path], Path(__file__).resolve().parents[1]))
        return
    raw = json.loads(path.read_text(encoding='utf-8'))
    if args.public_api:
        from worker_market import endpoint
        raw['public_api']=endpoint(args.public_api)
    if raw.get('private_network', True) is not True:
        parser.error('Peers require private networks; migrate legacy stores with privacy_migrate.py first')
    redundancy_role = raw.get('redundancy_role', 'full')
    if redundancy_role not in ('full', 'shard', 'metadata'):
        parser.error('redundancy_role must be full, shard or metadata')
    if redundancy_role != 'full' and (args.worker or args.function_worker or args.settlement_manifest or raw.get('settlement_manifest')):
        parser.error('Shard/metadata-only peers cannot execute work or validate settlement state')
    if args.settlement_manifest:
        raw['settlement_manifest'] = str(args.settlement_manifest.resolve())
    if args.billing_price is not None:
        if not args.worker or not 0<args.billing_price<=2**63-1:parser.error('--billing-price requires worker mode and a positive integer price')
        raw['billing_price']=args.billing_price
    if args.database_config:
        raw['database_config'] = str(args.database_config.resolve())
    if args.trust_worker:
        trust_certificate(raw, path.parent, args.trust_worker, ['result'])
    if args.worker:
        if raw.get('billing_price') is not None and raw.get('database_config'):
            parser.error('Billable workers must not hold the client private key; remove database_config and use encrypted job snapshots')
        from peer_vm import verify_vm
        verify_vm()  # Refuse before consuming any queued jobs.
    if args.worker and raw.get('billing_price') is None and raw.get('database_config'):
        raw.pop('snapshot_worker',None)
        owner_path = (path.parent / raw['database_config']).resolve()
        owner_config, owner_packets = load(owner_path)
        if owner_config['environment'] != raw['environment']:
            parser.error('Worker and database owner must use the same environment')
        if args.database_config:
            trust_certificate(raw, path.parent, owner_config['members'][owner_packets.identity]['certificate'], ['run', 'pip'])
        sender = raw['members'].get(owner_packets.identity, {})
        if sender.get('revoked') or not {'run', 'pip'} <= set(sender.get('permissions', [])):
            parser.error('Worker must trust the database owner for run and pip')
    elif args.worker and raw.get('billing_price') is None:raw['snapshot_worker']=True
    if args.discovery_interval is not None:raw['discovery_interval']=args.discovery_interval
    raw.setdefault('discovery_interval',5)
    if type(raw.get('discovery_interval',5)) is not int or not 1<=raw.get('discovery_interval',5)<=3600:parser.error('Discovery interval must be 1–3600 seconds')
    seeds = list(dict.fromkeys(raw.get('bootstrap_peers', raw.get('peers', [])) + args.peer))
    if len(seeds) > MAX_PEERS or any(not url.startswith(('udp://', 'http://', 'https://')) for url in seeds):
        parser.error('Use at most 64 UDP/HTTP/HTTPS peer URLs')
    if args.transport == 'http' and any(url.startswith('udp://') for url in seeds):
        parser.error('Use the default UDP transport with UDP peers')
    raw['bootstrap_peers'] = seeds
    save_config(path, raw)
    config, packets = load(path)
    if config.get('trust_registry_url') or config.get('trust_anchor'):
        try:
            from trust_client import refresh
            refresh(packets,path)
        except Exception as error:
            print('Trusted client registry unavailable at startup:',str(error)[:200],flush=True)
    from redundancy import ReplicaManager
    replicas = ReplicaManager(packets)
    config['_key'] = str((path.parent / config['key']).resolve())
    config['_cert'] = str((path.parent / config['certificate']).resolve())
    relay = None
    udp = None
    if args.transport == 'udp':
        from peer_udp import UDPNode
        udp = UDPNode(packets.directory, config['environment'], args.host, args.port,private_context=packets.private,transport_options=config)
        port = udp.port
        if config.get('trust_registry_url') and config.get('trust_anchor'):
            def refresh_peer_certificates():
                from trust_client import refresh
                if refresh(packets,path):
                    udp.set_private_context(packets.private)
            udp.certificate_refresh = refresh_peer_certificates
    else:
        relay = Relay((args.host, args.port), packets.directory,private_context=packets.private)
        port = relay.server_port
    # CLI commands use the running local node, preserving the NAT socket mapping
    # used by remote peers instead of opening a new public-facing UDP socket.
    local_host = '127.0.0.1' if args.host in ('0.0.0.0', '') else args.host
    local = f'{args.transport}://{local_host}:{port}'
    raw['peers'] = [local]
    config['peers'] = [local]
    save_config(path, raw)
    stopped = threading.Event()
    discovery = None
    api = None
    api_thread = None
    dashboard = None
    dashboard_thread = None
    reverse_relay = None
    restart_requested = threading.Event()
    started = time.monotonic()
    threads = []
    try:
        ledger = None
        from private_network import from_packets
        private = from_packets(packets)
        private.public_network=config['environment']
        private.public_members=lambda:packets.config['members']
        if raw.get('settlement_manifest'):
            from settlement import Ledger
            manifest_path = (path.parent / raw['settlement_manifest']).resolve()
            from private_network import read_private
            manifest = read_private(manifest_path, packets.key)
            readers = [certificate(member['certificate']) for member in config['members'].values()
                       if not member.get('revoked') and 'settlement' in member.get('permissions', [])]
            ledger = Ledger(path.parent / 'settlement', packets.directory, manifest, packets.key, packets.cert, members=readers)
            for group, members in ledger.private.groups.items(): private.add(group, list(members.values()))
            if args.worker and ledger.voting:
                raise ValueError('Use a dedicated validator identity; a script worker cannot hold this validator key')
        if raw.get('billing_price') is not None and ledger is None:raise ValueError('Billable workers require a private settlement manifest')
        from network_enrollment import NetworkAuthority
        from block_integrity import validation_report, audit
        from peer_health import health
        authority = NetworkAuthority(path.parent / 'networks.json', packets, port, args.transport, args.public_peer)
        for record in authority.records.values():
            from cryptography import x509
            value=record['receipt']['body']
            private.add(value['environment'],[x509.load_pem_x509_certificate(value['certificate'].encode())])
        from private_network import register
        register(packets.directory,private)
        if relay:
            relay.private=private
            relay.public_network=config['environment']
            relay.public_members=lambda:packets.config['members']
        if args.reverse_gateway:
            from reverse_connector import endpoint
            endpoint(args.reverse_gateway,args.reverse_gateway_local_http)
            if len(os.environ.get(args.reverse_gateway_token_env,''))<32:
                raise ValueError('Reverse gateway requires a 32+ character token in '+args.reverse_gateway_token_env)
            # Dedicated loopback relay: no public/private administration routes.
            reverse_relay=Relay(('127.0.0.1',0),packets.directory,private_context=private,
                                public_network=config['environment'],public_members=lambda:packets.config['members'])
        def validator(identifier, nonce, scope=None):
            def opener(envelope):
                message = private.open(envelope, context='packet')
                if scope is not None and message['scope'] != scope: raise PermissionError('Other private network')
                return message['payload']
            return validation_report(packets.directory, identifier, nonce, packets.key, packets.cert, opener)
        if udp:
            udp.private=private;udp.chunk=PRIVATE_CHUNK
            udp.public_network=config['environment']
            udp.public_members=lambda:packets.config['members']
            udp.accept_environment = authority.accepts
            udp.validator = validator
        from peer_dashboard import Dashboard

        def settings():
            current = json.loads(path.read_text(encoding='utf-8'))
            return dict(environment=current['environment'], bootstrap_peers=current.get('bootstrap_peers', []),
                        database_config=current.get('database_config', ''))

        def update_settings(values):
            if restart_requested.is_set():
                raise ValueError('Restart is already in progress')
            current = json.loads(path.read_text(encoding='utf-8'))
            from peer_dashboard import validate_configuration
            candidate=validate_configuration(values,current,path.parent,worker=args.worker,transport=args.transport)
            save_config(path,candidate)

        def restart():
            restart_requested.set()
            stopped.set()

        def dashboard_status():
            settlement_status = None
            if ledger:
                try: settlement_status = ledger.status()
                except Exception as error: settlement_status = dict(halted=str(error))
            return dict(identity=packets.identity, environment=config['environment'], transport=args.transport,
                        port=port, worker=args.worker, function_worker=args.worker or args.function_worker,function_slots=config.get('function_slots',2),peers=udp.endpoints() if udp else [],
                        packet_count=sum(1 for p in packets.directory.iterdir() if p.is_file() and PACKET_HASH.fullmatch(p.name)),
                        uptime_seconds=int(time.monotonic() - started), restarting=restart_requested.is_set(),
                        integrity=audit(packets.directory,private.open_packet), peer_health=health(packets.directory).summary(), settlement=settlement_status)

        def dashboard_diagnostics():
            # Read only in-memory, bounded network counters; never expose keys,
            # decrypted data, private scopes, nonces or certificates.
            snapshot=udp.diagnostics.snapshot() if udp else dict(counters={},peers=[])
            snapshot['peer_health']=udp.health.summary() if udp else []
            return snapshot

        dashboard = Dashboard(args.dashboard_port, dashboard_status, settings, update_settings, restart,
                              diagnostics=dashboard_diagnostics)
        def full_settings():
            from peer_dashboard import EDITABLE_FIELDS
            from settlement import digest
            current=json.loads(path.read_text(encoding='utf-8'))
            revision=digest(current)
            for field,default in dict(billing_price=None,settlement_manifest='',database_config='',allow_legacy_database=False,private_network=True,function_slots=2,function_packages=[],memory_limit_mb=768,trust_anchor='',trust_registry_url='').items():current.setdefault(field,default)
            from worker_resources import DEFAULTS,gpu_devices,RANGES
            for field,default in DEFAULTS.items():current.setdefault(field,default)
            for member in current.get('members',{}).values():member.setdefault('revoked',False)
            return dict(configuration=current,editable=sorted(EDITABLE_FIELDS),revision=revision,gpu_devices=gpu_devices(),resource_ranges=RANGES)
        def full_update(values):
            from peer_dashboard import validate_configuration
            if restart_requested.is_set():raise ValueError('Restart is already in progress')
            current=json.loads(path.read_text(encoding='utf-8'))
            from settlement import digest
            if not isinstance(values,dict) or values.get('revision')!=digest(current):raise ValueError('Configuration changed since it was loaded. Reload saved fields before editing again.')
            candidate=validate_configuration(values.get('configuration'),current,path.parent,worker=args.worker,transport=args.transport)
            save_config(path,candidate)
        dashboard.full_settings=full_settings
        dashboard.full_update=full_update
        from enrolled_workers import EnrolledWorkers
        enrolled_workers=EnrolledWorkers(authority,stopped,ledger,config.get('function_slots',2)) if args.worker else None
        def work_quote(scope):
            import importlib.util
            if scope!=config['environment'] and enrolled_workers is not None:return enrolled_workers.quote(scope)
            if scope!=config['environment'] or not args.worker:raise ValueError('No script worker is configured in this network')
            return dict(version=1,worker=packets.identity,environment=scope,ledger=ledger.network if ledger else None,
                        resources=resource_offer(config),pricing='output-blocks-v1',amount=config.get('billing_price',0),rate=config.get('billing_price',0),block_bytes=BLOCK_BYTES,unit='credits/block',owners=None if config.get('billing_price') is not None else [identity for identity,member in config['members'].items() if not member.get('revoked') and 'run' in member.get('permissions',[])],
                        valid_until=int(time.time())+60,source_only=False,python_tag=sys.implementation.cache_tag,magic=importlib.util.MAGIC_NUMBER.hex(),busy=bool(config.get('_job_running')),capabilities=['projects-v1','pyc-v1','trace-v1','dbfs','peer_threads'])
        def packet_store(scope):
            if scope==config['environment'] or enrolled_workers is None or scope==getattr(ledger,'network',None):return packets.directory
            return enrolled_workers.get(scope).directory
        api = PeerAPI((args.api_host, args.api_port), lambda: dict(
            identity=packets.identity, environment=config['environment'],
            peers=udp.public_peers() if udp else [],
            public_addresses=sorted(address for address in (udp.observed_addresses() if udp else [])
                                    if ipaddress.IPv4Address(address.split('://', 1)[1].rsplit(':', 1)[0]).is_global)), authority, validator, ledger, private,work_quote,packet_store)
        if not args.no_discovery:
            try:
                discovery = Discovery(config['environment'], port, args.discovery_port, args.transport,private=True,interval=config.get('discovery_interval',5))
            except OSError as error:
                print(f'LAN discovery unavailable: {error}. Use --peer URL.')
        if args.worker and raw.get('billing_price') is None and raw.get('database_config'):
            # Database events reach this node's relay without needing a second relay process.
            owner_raw = json.loads(owner_path.read_text(encoding='utf-8'))
            worker_api=raw.get('public_api') or f'http://{args.api_host if args.api_host not in ("0.0.0.0", "") else "127.0.0.1"}:{api.server_port}'
            owner_raw['peers'] = list(dict.fromkeys([worker_api]+owner_raw.get('peers',[])))
            trust_certificate(owner_raw,owner_path.parent,packets.cert_path,['result'])
            owner_raw.setdefault('ui_settings',{}).setdefault('worker_endpoints',{})[packets.identity]=worker_api
            owner_raw.setdefault('managed_worker_endpoints',{})[packets.identity]=worker_api
            save_config(owner_path, owner_raw)
        if relay:
            threads.append(threading.Thread(target=relay.serve_forever, daemon=True))
        if reverse_relay:
            from reverse_connector import run as run_reverse
            threads.append(threading.Thread(target=reverse_relay.serve_forever,daemon=True))
            threads.append(threading.Thread(target=run_reverse,args=(args.reverse_gateway,args.reverse_gateway_id,
                os.environ[args.reverse_gateway_token_env],f'http://127.0.0.1:{reverse_relay.server_port}',
                f'http://127.0.0.1:{api.server_port}',stopped,args.reverse_gateway_local_http),daemon=True))
        if discovery:
            threads.append(threading.Thread(target=discovery.run, args=(stopped,), daemon=True))
        api_thread = threading.Thread(target=api.serve_forever, daemon=True)
        threads.append(api_thread)
        dashboard_thread = threading.Thread(target=dashboard.serve_forever, daemon=True)
        threads.append(dashboard_thread)

        def maintenance_loop():
            last_audit=0
            while not stopped.is_set():
                now = time.monotonic()
                if config.get('trust_registry_url'):
                    try:
                        from trust_client import refresh
                        if refresh(packets,path):
                            if udp:udp.set_private_context(packets.private)
                            if relay:relay.private=packets.private
                            if api:api.private=packets.private
                            print('Trusted client certificates refreshed',flush=True)
                    except Exception as error:
                        print('Trusted client refresh failed:',str(error)[:200],flush=True)
                try:
                    repairs=replicas.cycle()
                    if repairs['repaired'] or repairs['repaired_packets'] or repairs['errors'] or repairs.get('unavailable_remotely'):
                        print('Replica maintenance:',repairs,flush=True)
                except Exception as error:
                    print('Replica maintenance failed:',str(error)[:200],flush=True)
                if redundancy_role == 'full' and now-last_audit >= 300:
                    try:
                        from block_integrity import scan_store
                        from chain_index import ChainIndex
                        view=scan_store(packets.directory,packets.private.open_packet if packets.private else None)
                        ChainIndex(packets.directory).rebuild(
                            block for digest,block in view['blocks'].items()
                            if view['states'].get(digest)=='valid')
                        if view['errors'] or any(state != 'valid' for state in view['states'].values()):
                            from collections import Counter
                            print('Periodic chain audit:',len(view['errors']),'malformed blocks; states:',dict(Counter(view['states'].values())),flush=True)
                    except Exception as error:
                        print('Periodic chain audit failed:',str(error)[:200],flush=True)
                    last_audit=now
                stopped.wait(60)

        threads.append(threading.Thread(target=maintenance_loop,daemon=True))

        def replicate_loop():
            import queue
            from libraries.network.workers import PeerWorkers
            from libraries.network.errors import failure_code
            failures = {}
            candidates = {}
            previous_peers = None
            observed = set()
            last_offer = 0
            active = set()
            completed = queue.Queue(maxsize=MAX_PEERS)
            workers = PeerWorkers('peer-replication',workers=4,capacity=MAX_PEERS,per_peer=1)

            def replicate(endpoint):
                discovered = []
                stage_errors = {}
                try:
                    if udp and endpoint.startswith('udp://'):
                        try:
                            discovered = udp.probe(endpoint)
                        except Exception as error:
                            stage_errors['discovery'] = failure_code(error)
                        if redundancy_role == 'full':
                            report = udp.sync_with(endpoint)
                            stage_errors.update({lane:value['code'] for lane,value in report.items()
                                                 if value['status'] in ('error','denied','quarantined')})
                    elif redundancy_role == 'full':
                        sync(packets.directory,[endpoint])
                except Exception as error:
                    stage_errors['synchronization'] = failure_code(error)
                finally:
                    # At most MAX_PEERS jobs are outstanding, including results
                    # not yet consumed. No worker waits on the coordinator.
                    completed.put_nowait((endpoint,discovered,stage_errors))

            try:
                while not stopped.is_set():
                    now = time.monotonic()
                    if args.worker and now-last_offer>20:
                        from worker_market import publish
                        try:
                            api_address=raw.get('public_api') or f'http://{args.api_host if args.api_host not in ("0.0.0.0", "") else "127.0.0.1"}:{api.server_port}'
                            publish(packets,private,work_quote(config['environment']),api_address)
                        except Exception as error:
                            print('Worker offer unavailable:',failure_code(error),flush=True)
                        last_offer=now
                    while True:
                        try:endpoint,discovered,stage_errors = completed.get_nowait()
                        except queue.Empty:break
                        active.discard(endpoint)
                        for candidate in discovered:
                            if candidate in candidates or len(candidates)<MAX_PEERS:
                                candidates[candidate]=now
                        if stage_errors:
                            message=json.dumps(stage_errors,sort_keys=True)
                            if failures.get(endpoint)!=message:
                                print('Peer stage diagnostics:',endpoint,message,flush=True)
                            failures[endpoint]=message
                        else:
                            if endpoint in failures:print('Peer reconnected:',endpoint,flush=True)
                            failures.pop(endpoint,None)
                    if udp:
                        addresses=udp.observed_addresses()
                        for address in addresses-observed:
                            print('Address observed by peer:',address,flush=True)
                        observed.update(addresses)
                    candidates={url:seen for url,seen in candidates.items() if now-seen<60}
                    peers=list(dict.fromkeys(seeds+(discovery.endpoints() if discovery else [])+
                                             (udp.endpoints() if udp else [])+list(candidates)))[:MAX_PEERS]
                    if previous_peers!=peers:
                        previous_peers=peers
                        print('Peer addresses:',', '.join(peers) or '(none)',flush=True)
                    failures={url:reason for url,reason in failures.items() if url in peers or url in active}
                    for endpoint in peers:
                        if stopped.is_set():break
                        if endpoint in active or len(active)>=MAX_PEERS:continue
                        if not endpoint.startswith('udp://') and health(packets.directory).blocked(endpoint):continue
                        if workers.submit(endpoint,lambda endpoint=endpoint:replicate(endpoint)):
                            active.add(endpoint)
                    stopped.wait(2)
            finally:
                workers.close(timeout=1)

        threads.append(threading.Thread(target=replicate_loop, daemon=True))
        if ledger:
            def settlement_loop():
                while not stopped.is_set():
                    try:
                        ledger.tick()
                        ledger.last_error = ''
                    except Exception as error:
                        if ledger.last_error != str(error):
                            print('Settlement paused:', error, flush=True)
                        ledger.last_error = str(error)
                    stopped.wait(1)
            threads.append(threading.Thread(target=settlement_loop, daemon=True))
        function_service=None
        if args.worker or args.function_worker:
            from remote_functions import FunctionService
            function_service=FunctionService(packets,stopped,config.get('function_slots',2))
            function_service.start()
        for thread in threads:
            thread.start()
        print(f'Peer {packets.identity}\nEnvironment: {config["environment"]}\n'
              f'Listening: {args.host}:{port}\nTransport: {args.transport}\n'
              f'Peer API: http://{args.api_host}:{api.server_port}/peers\n'
              f'Dashboard: http://127.0.0.1:{dashboard.server_port}/\nConfig: {path}', flush=True)
        if args.worker:
            poll(packets, stop_event=stopped,settlement_ledger=ledger)
        else:
            while not stopped.wait(1):
                if any(not thread.is_alive() for thread in threads) or (udp and not udp.thread.is_alive()):
                    raise RuntimeError('A peer background service stopped')
    except KeyboardInterrupt:
        pass
    finally:
        stopped.set()
        if 'function_service' in locals() and function_service:function_service.close()
        if discovery:
            discovery.socket.close()
        if reverse_relay:
            reverse_relay.shutdown();reverse_relay.server_close()
        if relay and threads and threads[0].is_alive():
            relay.shutdown()
        if relay:
            relay.server_close()
        if udp:
            udp.close()
        if api:
            if api_thread and api_thread.is_alive():
                api.shutdown()
            api.server_close()
        if dashboard:
            if dashboard_thread and dashboard_thread.is_alive():
                dashboard.shutdown()
            dashboard.server_close()
        for thread in threads:
            if thread.is_alive():
                thread.join(timeout=6)
    if restart_requested.is_set():
        # Enrollment/trust flags and initial seeds must not override dashboard edits.
        arguments = restart_arguments(sys.argv[1:])
        arguments += ['--dashboard-port', str(dashboard.server_port)]
        print('Restarting peer…', flush=True)
        os.execv(sys.executable, [sys.executable, str(Path(__file__).resolve()), *arguments])


def restart_arguments(arguments):
    result = []
    skip_value = False
    one_time = {'--peer', '--database-config', '--trust-worker', '--environment', '--dashboard-port','--billing-price','--settlement-manifest','--public-api','--discovery-interval'}
    for argument in arguments:
        if skip_value:
            skip_value = False
            continue
        name = argument.split('=', 1)[0]
        if name in one_time:
            skip_value = '=' not in argument
            continue
        result.append(argument)
    return result


if __name__ == '__main__':
    main()
