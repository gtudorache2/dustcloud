"""Symmetric UDP packet replication, discovery via known peers, and NAT probes.

Each node listens and initiates requests on the SAME socket. Known peers act as
introducers; no dedicated rendezvous service is required. Symmetric NAT/CGNAT
may still require port forwarding or a relay.
"""
import base64
import hashlib
import ipaddress
import json
from pathlib import Path
from collections import deque
import queue
import re
import socket
import threading
import time
from urllib.parse import urlsplit
import uuid
from cryptography.exceptions import InvalidTag, InvalidSignature, UnsupportedAlgorithm

from libraries.storage.packets import PacketStore, MAX_PACKET
from block_integrity import validate_packet, MalformedData, check_advertised_links
from peer_health import health
from chain_index import ChainIndex
from libraries.network.diagnostics import ConnectionDiagnostics
from libraries.network.retries import RetryPolicy
from libraries.network.handshake import SyncCoordinator
from libraries.network.workers import PeerWorkers
from libraries.network.request_control import RequestControl, RequestExpired, RequestCancelled
from libraries.network.errors import (MESSAGES, failure_code, remote_code,
                                     PeerAuthenticationError, PeerRemoteError, PeerTransportTimeout)

WRITE_BATCH_BYTES = 1024 * 1024
CHUNK = 560  # Leave room for 128-hex HPHash packet identifiers.
PRIVATE_CHUNK = 320  # Also leave room for authenticated envelope overhead.
DATAGRAM = 1200
QUOTA = 256 * 1024 * 1024
HASH = re.compile(r'[A-F0-9]{128}')


def operation_lane(op):
    if op in ('hello','identity','peers','SYNC'):return 'discovery'
    return 'public' if isinstance(op,str) and op.startswith('public-') else 'private'


def endpoint_address(endpoint):
    value = urlsplit(endpoint)
    if (value.scheme != 'udp' or not value.hostname or not value.port or
            value.username or value.password or value.path not in ('', '/') or value.query or value.fragment):
        raise ValueError('Expected udp://HOST:PORT')
    address = socket.gethostbyname(value.hostname)
    host = ipaddress.IPv4Address(address)
    if host.is_multicast or host.is_unspecified or str(host) == '255.255.255.255':
        raise ValueError('Invalid UDP peer address')
    return address, value.port


def endpoint_url(address):
    return f'udp://{address[0]}:{address[1]}'


class UDPNode:
    def __init__(self, directory, environment='', host='0.0.0.0', port=0, private_context=None, *, transport_options=None):
        self.retry = RetryPolicy(transport_options)
        self.sync_context = threading.local()
        self.directory = Path(directory)
        self.storage = PacketStore(self.directory)
        self.environment = environment
        self.private = private_context
        self.redundancy_role = getattr(private_context, 'redundancy_role', 'full')
        self.chunk = PRIVATE_CHUNK if self.private else CHUNK
        # Certificate snapshots are validated against current membership and expiry.
        self.remote_certificates = {}
        self.certificate_cache_seconds = 60
        self.certificate_refresh = None
        self._certificate_refresh_times = {}
        self._certificate_refresh_lock = threading.Lock()
        # Retain every accepted nonce until its session tag can no longer be used.
        # At capacity reject new packets (fail closed), never clear live entries.
        self.private_seen = {}
        self.private_seen_expiry = deque()
        self.private_seen_limit = 262144
        self.accept_environment = lambda environment: False
        self.peer_environments = {}
        self.id = uuid.uuid4().hex
        self.health = health(self.directory)
        self.validator = None
        self.public_network = None
        self.public_members = None
        self.socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            self.socket.bind((host, port))
            self.socket.settimeout(.25)
        except BaseException:
            self.socket.close()
            raise
        self.port = self.socket.getsockname()[1]
        self.pending = {}
        self.peers = {}
        self.observed = set()
        self.incoming = {}
        self.lock = threading.Lock()
        self.stopped = threading.Event()
        self.diagnostics = ConnectionDiagnostics()
        self.requests = RequestControl()
        self.handshakes = SyncCoordinator()
        self.replay_lock = threading.Lock()
        self.incoming_lock = threading.Lock()
        def worker_error(address, error):
            self.diagnostics.record(address, 'worker_failure', code=failure_code(error))
        self.decode_workers = PeerWorkers('udp-decode', workers=2, on_error=worker_error)
        self.reply_workers = PeerWorkers('udp-replies', workers=2, on_error=worker_error)
        self.control_workers = PeerWorkers('udp-control', workers=2, capacity=64, on_error=worker_error)
        self.request_workers = PeerWorkers('udp-requests', workers=4, on_error=worker_error)
        self.maintenance_thread = threading.Thread(target=self._maintenance, daemon=True)
        self.maintenance_thread.start()
        self.thread = threading.Thread(target=self._receive, daemon=True)
        self.thread.start()

    def _send(self, message, address, padded=False, session=None):
        raw = json.dumps(message, separators=(',', ':')).encode()
        if session is not None:
            from private_network import b64
            from cryptography.hazmat.primitives.ciphers.aead import AESGCM
            import os
            if len(raw)>760: raise ValueError('Private UDP message too large')
            nonce=os.urandom(12)
            encrypted=AESGCM(session['key']).encrypt(nonce,raw.ljust(760,b' '),session['tag'].encode())
            raw=json.dumps(dict(protocol='hole-udp-private-v1',tag=session['tag'],nonce=b64(nonce),data=b64(encrypted)),separators=(',',':')).encode()
        if len(raw) > DATAGRAM:
            raise ValueError('UDP message exceeds datagram limit')
        self.socket.sendto(raw.ljust(DATAGRAM, b' ') if padded else raw, address)

    def set_private_context(self, context):
        """Refresh private membership without changing public discovery state."""
        with self.lock:
            self.private = context
            self.remote_certificates.clear()
        self.handshakes.invalidate()
        self.diagnostics.record(('127.0.0.1', 0), 'certificate_registry_updated',
                                stage='private', warn=False)

    def _peer_certificate(self,address,_deadline=None):
        from cryptography import x509
        from private_network import fingerprint
        now = time.time()
        with self.lock:
            cached = self.remote_certificates.get(address)
        if cached:
            cert, fetched = cached
            if (now-fetched < self.certificate_cache_seconds and
                    cert.not_valid_before_utc.timestamp() <= now < cert.not_valid_after_utc.timestamp() and
                    self.private and self.private.scopes_for(fingerprint(cert))):
                return cert
            with self.lock:
                self.remote_certificates.pop(address,None)
        result=self.request(address,'identity',_deadline=_deadline)
        cert=x509.load_pem_x509_certificate(result['certificate'].encode())
        if self.private and not self.private.scopes_for(fingerprint(cert)) and callable(self.certificate_refresh):
            # A missing identity may be newly issued by the pinned authority.
            # Refresh at most once per endpoint per 10 seconds, never on the UDP
            # receive thread. The signed registry is the ONLY source of rights.
            with self._certificate_refresh_lock:
                permitted = time.monotonic() - self._certificate_refresh_times.get(address, -1e9) >= 10
                if permitted: self._certificate_refresh_times[address] = time.monotonic()
            if permitted:
                self.diagnostics.record(address,'certificate_refresh_requested',stage='private',warn=False)
                try:
                    self.certificate_refresh()
                except Exception as error:
                    self.diagnostics.record(address,'certificate_download_failed',stage='private',code='authorization_failed')
        if (not self.private or not self.private.scopes_for(fingerprint(cert)) or
                not cert.not_valid_before_utc.timestamp() <= now < cert.not_valid_after_utc.timestamp()):
            self.diagnostics.record(address,'session_lookup_failed',stage='private',code='untrusted_certificate')
            raise PeerAuthenticationError('Peer certificate is not currently authorized')
        with self.lock:
            self.remote_certificates[address]=(cert,time.time())
        return cert

    def _expire_private_replays(self, now, budget=512):
        # Called under replay_lock. Expire only retired tags, incrementally.
        for _ in range(min(budget,len(self.private_seen_expiry))):
            expiry, marker = self.private_seen_expiry.popleft()
            if expiry > now:
                self.private_seen_expiry.append((expiry,marker))
            else:
                self.private_seen.pop(marker,None)

    def _sync_private(self, address, deadline):
        """Optional nonblocking-receiver SYNC before a private session lookup.

        Legacy peers that do not understand SYNC remain reachable: only the
        handshake scheduling hint is optional, never certificate validation.
        """
        if not self.private or self.stopped.is_set():
            return
        def exchange():
            nonce = uuid.uuid4().hex
            # Constrain the preflight to a fraction of the request budget.
            budget = min(deadline, time.monotonic()+min(1.0,self.retry.timeout*2))
            try:
                answer = self.request(address, 'SYNC', _deadline=budget,
                                      timestamp_ms=int(time.time()*1000),
                                      nonce=nonce, identity=self.private.identity)
                if (answer.get('nonce') != nonce or
                        not isinstance(answer.get('identity'),str) or
                        not re.fullmatch('[a-fA-F0-9]{64}',answer['identity'])):
                    raise ValueError('Invalid SYNC echo')
                self.diagnostics.record(address,'sync_completed',stage='discovery',warn=False)
                return answer['identity']
            except (OSError, ValueError, TimeoutError, PeerRemoteError) as error:
                self.diagnostics.record(address,'sync_preflight_failed',stage='discovery',
                                        code=failure_code(error))
                return None
        identity = self.handshakes.ensure(address,deadline,exchange)
        return identity

    def request(self, address, op, _scope=None, _deadline=None, **values):
        deadline = min(time.monotonic()+self.retry.deadline,
                       _deadline if _deadline is not None else float('inf'),
                       getattr(self.sync_context, 'deadline', float('inf')))
        lane = operation_lane(op)
        if lane!='discovery' and (self.health.blocked(endpoint_url(address)) or
                                  self.health.blocked(endpoint_url(address)+'#'+lane)):
            raise OSError('Peer is locally quarantined')
        identifier = uuid.uuid4().hex
        response = queue.Queue(maxsize=1)
        session=None
        if self.private and op not in ('identity','peers','SYNC') and not (op=='hello' and self.public_network and _scope is None) and not op.startswith('public-'):
            from private_network import fingerprint
            # NAT probes and public discovery never wait for private SYNC.
            # SYNC itself is an untrusted scheduling hint; the certificate is
            # always verified independently before private communication.
            claimed = self._sync_private(address,deadline)
            cert=self._peer_certificate(address,_deadline=deadline); peer=fingerprint(cert)
            if claimed == peer and self.handshakes.collision(address, peer) and self.private.identity < peer:
                # Deterministic tie-break only when both peers recently sent
                # SYNC. Never sleep on the socket receive or handler thread.
                self.stopped.wait(min(.035,max(0,deadline-time.monotonic())))
                self.diagnostics.record(address,'sync_collision_yield',stage='private',warn=False)
            scopes=self.private.scopes_for(peer)
            if not scopes or (_scope is not None and _scope not in scopes):
                self.diagnostics.record(address,'session_lookup_failed',stage='private',code='authorization_failed')
                self.diagnostics.state(address,'authentication','denied','authorization_failed')
                raise PeerAuthenticationError('No authorized private scope')
            scope=_scope or (self.environment if self.environment in scopes else scopes[0])
            session=self.private.session(peer,scope)
            self.diagnostics.state(address,'authentication','authenticated')
            self.diagnostics.state(address,'session','active')
            if op=='hello': values['environment']=scope
        with self.lock:
            if len(self.pending) >= 64:
                raise ValueError('Too many UDP requests')
            self.pending[identifier] = (address, response, session['tag'] if session else None)
        try:
            for attempt in range(self.retry.attempts):
                if attempt:
                    self.diagnostics.record(address,'request_retry',stage=lane,warn=False)
                if self.stopped.is_set():raise OSError('UDP node stopped')
                if time.monotonic() >= deadline:break
                message=dict(protocol='hole-udp-v1', request=identifier, op=op, **values)
                message['budget_ms']=max(1,min(60000,int((deadline-time.monotonic())*1000)))
                if session: self._send(message,address,padded=True,session=session)
                else: self._send(message,address,padded=True)
                try:
                    until = min(deadline, time.monotonic()+self.retry.interval(attempt))
                    while True:
                        if self.stopped.is_set():raise OSError('UDP node stopped')
                        remaining = until-time.monotonic()
                        if remaining <= 0:raise queue.Empty
                        try:
                            result = response.get(timeout=min(.1,remaining))
                            break
                        except queue.Empty:
                            if time.monotonic() >= until:raise
                except queue.Empty:
                    if self.stopped.is_set():
                        raise OSError('UDP node stopped')
                    continue
                if 'error' in result:
                    code = remote_code(result)
                    self.diagnostics.record(address,'remote_rejection',stage='private' if session else 'public',code=code)
                    # Plaintext responses are unverified remote claims. They are
                    # never counted as locally observed authentication failures.
                    if session and code in ('authentication_failed','authorization_failed'):
                        raise PeerAuthenticationError(MESSAGES[code])
                    raise PeerRemoteError(code)
                if 'result' not in result:
                    self.diagnostics.record(address,'malformed_packet',code='malformed_packet')
                    raise MalformedData('Malformed UDP response')
                self.diagnostics.record(address,'request_success',stage='private' if session else 'public',warn=False)
                self.diagnostics.state(address,lane,'responsive')
                # A sync budget is a *no-progress* deadline, not a cap on the
                # entire transfer. Large packets need thousands of UDP chunks.
                # Only completed responses renew it; silence never does.
                if getattr(self.sync_context, 'active', False):
                    self.sync_context.deadline = time.monotonic()+self.retry.sync_budget
                return result['result']
            if session:
                try:
                    self._send(dict(protocol='hole-udp-v1',request=uuid.uuid4().hex,op='cancel',target=identifier),address,padded=True,session=session)
                except (OSError,ValueError):pass
            self.diagnostics.record(address,'transport_timeout',stage='private' if session else 'public',code='transport_timeout')
            self.diagnostics.state(address,lane,'timeout','transport_timeout')
            raise PeerTransportTimeout('UDP peer did not respond: ' + endpoint_url(address))
        finally:
            with self.lock:
                self.pending.pop(identifier, None)

    @staticmethod
    def _transfer_address(key):
        return key[1] if key[0] == 'public' else key[0]

    def _expire(self, address):
        with self.incoming_lock:
            expired = [(key, value) for key, value in self.incoming.items()
                       if self._transfer_address(key) == address and time.monotonic()-value['seen'] > 30]
            for key, value in expired:
                del self.incoming[key]
        for key, value in expired:
            value['file'].discard()

    def _maintenance(self):
        while not self.stopped.wait(1):
            with self.incoming_lock:
                addresses = {self._transfer_address(key) for key in self.incoming}
            for address in addresses:
                self.request_workers.submit(address, lambda address=address: self._expire(address))
            with self.replay_lock:
                self._expire_private_replays(time.time(),budget=4096)

    def _receive(self):
        while not self.stopped.is_set():
            try:
                raw, address = self.socket.recvfrom(DATAGRAM + 1)
            except socket.timeout:
                continue
            except OSError:
                return
            if len(raw) > DATAGRAM:
                self.diagnostics.record(address,'malformed_packet',code='oversized_datagram')
                continue
            received = time.monotonic()
            with self.lock:
                awaiting = any(item[0] == address for item in self.pending.values())
            # Scheduling hint only; all decoded replies still require matching
            # request identifiers, source addresses and authenticated sessions.
            workers = self.reply_workers if awaiting else self.decode_workers
            if not workers.submit(address, lambda raw=raw, address=address, received=received: self._decode_packet(raw,address,received)):
                self.diagnostics.record(address,'queue_full',code='overloaded')

    def _decode_packet(self, raw, address, received=None):
        received = time.monotonic() if received is None else received
        session = None
        try:
            message = json.loads(raw)
            if not isinstance(message,dict):raise ValueError('Invalid message')
            private = self.private
            if private and message.get('protocol') == 'hole-udp-private-v1':
                from private_network import un64
                from cryptography.hazmat.primitives.ciphers.aead import AESGCM
                session = private.sessions().get(message.get('tag'))
                if session is None:
                    self.diagnostics.record(address,'unknown_session',stage='private',code='unknown_session_tag')
                    self.diagnostics.state(address,'session','unknown','unknown_session_tag')
                    return
                nonce = un64(message['nonce'])
                marker = (session['tag'],message['nonce'])
                clear = AESGCM(session['key']).decrypt(nonce,un64(message['data']),session['tag'].encode())
                message = json.loads(clear)
                with self.replay_lock:
                    if marker in self.private_seen:
                        self.diagnostics.record(address,'replay_rejected',stage='private',code='duplicate_nonce')
                        self.diagnostics.state(address,'authentication','rejected','duplicate_nonce')
                        return
                    self._expire_private_replays(time.time())
                    if len(self.private_seen) >= self.private_seen_limit:
                        self.diagnostics.record(address,'replay_cache_full',stage='private',code='overloaded')
                        return
                    # Even previous-window tags must remain protected until their
                    # reception window ends. Expiring an active nonce is unsafe.
                    expiry = (session['epoch'] + 1) * 600 + 90
                    self.private_seen[marker]=expiry
                    self.private_seen_expiry.append((expiry,marker))
            if not isinstance(message,dict) or message.get('protocol') != 'hole-udp-v1':
                raise ValueError('Invalid protocol')
            if 'reply' in message:
                if not isinstance(message['reply'],str):raise ValueError('Invalid reply')
                with self.lock:
                    pending = self.pending.get(message['reply'])
                if pending and pending[0] == address and pending[2] == (session['tag'] if session else None):
                    try:pending[1].put_nowait(message)
                    except queue.Full:pass
                return
            identifier = message.get('request')
            if not isinstance(identifier,str) or not re.fullmatch('[a-f0-9]{32}',identifier):
                raise ValueError('Invalid request identifier')
            if len(raw) != DATAGRAM:raise ValueError('Unpadded request')
            op = message.get('op')
            if not isinstance(op,str):raise ValueError('Invalid operation')
            lane = operation_lane(op)
            if self.private and session is None and op not in ('identity','peers','SYNC') and not (op=='hello' and self.public_network) and not op.startswith('public-'):
                self.diagnostics.record(address,'authorization_failed',stage='private',code='encryption_required')
                self.diagnostics.state(address,'authentication','denied','encryption_required')
                return
            if op == 'cancel':
                # Only authenticated sessions may cancel remote work. Plaintext
                # public requests still have independently enforced budgets.
                if session is None:raise PermissionError('Authenticated cancellation required')
                target = message.get('target')
                if not isinstance(target,str) or not re.fullmatch('[a-f0-9]{32}',target):
                    raise ValueError('Invalid cancellation target')
                outcome = self.requests.cancel((address,session['tag'],target))
                self._send(dict(protocol='hole-udp-v1',reply=identifier,result=dict(cancellation=outcome)),address,padded=True,session=session)
                return
            milliseconds = message.get('budget_ms',10000)
            if type(milliseconds) is not int or not 1 <= milliseconds <= 60000:
                raise ValueError('Invalid request budget')
            key = (address,session['tag'] if session else None,identifier)
            identity = json.dumps({k:v for k,v in message.items() if k!='budget_ms'},sort_keys=True,separators=(',',':'))
            status, budget = self.requests.admit(key,identity,received+milliseconds/1000)
            if status == 'completed':
                self.diagnostics.record(address,'cached_reply_replayed',stage=lane,warn=False)
                # Revalidate a private session before releasing a cached reply.
                if session and (not self.private or session['tag'] not in self.private.sessions()):return
                self._send(dict(protocol='hole-udp-v1',reply=identifier,**budget),address,padded=session is not None,session=session)
                return
            if status == 'pending':
                self.diagnostics.record(address,'inflight_duplicate',stage=lane,warn=False)
                return
            if status == 'full':
                self.diagnostics.record(address,'queue_full',stage=lane,code='overloaded')
                return
            workers = self.control_workers if lane == 'discovery' else self.request_workers
            if not workers.submit(address, lambda: self._process_request(message,address,session,key,budget)):
                self.requests.finish(key)
                self.diagnostics.record(address,'queue_full',stage=lane,code='overloaded')
        except Exception as error:
            code = failure_code(error)
            self.diagnostics.record(address,code,stage='private' if session else 'transport',code=code)

    def _process_request(self, message, address, session, key, budget):
        reply = None
        lane = operation_lane(message['op'])
        self.requests.local.budget = budget
        try:
            budget.check()
            if self.stopped.is_set():raise RequestCancelled('Node stopped')
            if lane != 'discovery' and (self.health.blocked(endpoint_url(address)) or
                                        self.health.blocked(endpoint_url(address)+'#'+lane)):
                raise PermissionError('Peer is quarantined')
            if session is not None:
                current = self.private.sessions().get(session['tag']) if self.private else None
                if current is None or current['key'] != session['key']:
                    raise PermissionError('Session no longer authorized')
            result = self._handle(message,address,session['scope'] if session else None)
            budget.check()
            reply = dict(result=result)
            wire=dict(protocol='hole-udp-v1',reply=message['request'],**reply)
            if len(json.dumps(wire,separators=(',',':')).encode())>(760 if session else DATAGRAM):
                raise ValueError('UDP response exceeds message limit')
        except Exception as error:
            code = failure_code(error)
            self.diagnostics.record(address,'request_rejected',stage=lane,code=code)
            reply = dict(error=MESSAGES[code],error_code=code)
        finally:
            self.requests.local.budget = None
            self.requests.finish(key,reply)
        if reply is not None and not self.stopped.is_set():
            try:
                self._send(dict(protocol='hole-udp-v1',reply=message['request'],**reply),address,
                           padded=session is not None,session=session)
            except (OSError, ValueError) as error:
                # The result remains in the replay cache. The requesting peer
                # may retry the same identifier without repeating the mutation.
                self.diagnostics.record(address,'reply_send_failed',stage=lane,
                                        code=failure_code(error))
        if lane != 'discovery':self._expire(address)

    def _new_transfer(self, key, total, root, used=0):
        temporary = PacketStore(root).temporary(create=False)
        transfer = dict(file=temporary,total=total,offset=0,seen=time.monotonic(),buffer=bytearray())
        with self.incoming_lock:
            if len(self.incoming) >= 4:raise ValueError('Too many incoming transfers')
            if used + total + sum(item['total'] for item in self.incoming.values()) > QUOTA:
                raise ValueError('Packet storage quota exceeded')
            self.incoming[key] = transfer
        try:
            if key[0]!='public':temporary.create()
        except Exception:
            self._drop_transfer(key)
            raise
        return transfer

    def _drop_transfer(self, key):
        with self.incoming_lock:
            self.incoming.pop(key,None)

    def _names(self,scope=None):
        if self.private:
            if scope is None: return []
            return self.private.names(self.directory,scope)
        return self.storage.names()

    def _handle(self, message, address, scope=None):
        self.requests.check()
        op = message['op']
        if op.startswith('public-'):
            return self._handle_public(message,address)
        if op=='SYNC':
            # An unauthenticated, rate-limited coordination hint. It does not
            # create a session, authorize private traffic or modify peer state.
            nonce=message.get('nonce')
            identity=message.get('identity')
            stamp=message.get('timestamp_ms')
            if (not isinstance(nonce,str) or not re.fullmatch('[a-f0-9]{32}',nonce) or
                    not isinstance(identity,str) or not re.fullmatch('[a-fA-F0-9]{64}',identity) or
                    type(stamp) is not int or abs(int(time.time()*1000)-stamp)>120000):
                raise ValueError('Invalid SYNC packet')
            self.handshakes.observe(address,identity)
            self.diagnostics.record(address,'sync_received',stage='discovery',warn=False)
            return dict(nonce=nonce,identity=self.private.identity if self.private else '',
                        timestamp_ms=int(time.time()*1000))
        if op=='identity' and self.private:
            from private_network import pem
            return dict(certificate=pem(self.private.cert))
        if op == 'validate':
            if self.validator is None:
                raise ValueError('Signed block validation is not configured on this relay')
            self.requests.check()
            result = self.validator(message.get('block'), message.get('nonce'),scope) if self.private else self.validator(message.get('block'), message.get('nonce'))
            self.requests.committed()
            return result
        if op == 'peers':
            after = message.get('after', '')
            if not isinstance(after, str) or len(after) > 100:
                raise ValueError('Invalid peer cursor')
            peers = [url for url in self.public_peers() if url > after]
            return dict(peers=peers[:16], more=len(peers) > 16)
        if op == 'hello':
            environment = message.get('environment')
            if not isinstance(environment,str) or not 1<=len(environment)<=128:
                raise ValueError('Peer environment differs')
            matches = environment==self.environment or self.accept_environment(environment) or (self.private and environment==scope)
            if not matches and not (self.public_network and scope is None):
                raise ValueError('Peer environment differs')
            if not matches:self.diagnostics.record(address,'environment_mismatch',stage='discovery',code='environment_mismatch')
            if message.get('node') == self.id:
                return dict(self=True, peers=[], observed=list(address))
            with self.lock:
                if len(self.peers) < 64 or address in self.peers:
                    self.peers[address] = time.monotonic()
                    self.peer_environments[address] = environment
                peers = [list(peer) for peer, seen in self.peers.items()
                         if peer != address and time.monotonic() - seen < 60][:8]
            return dict(self=False, peers=peers, observed=list(address),environment_matches=bool(matches),request_control=1,max_budget_ms=60000)
        if op == 'list':
            after = message.get('after', '')
            if not isinstance(after, str) or (after and not HASH.fullmatch(after)):
                raise ValueError('Invalid listing cursor')
            names = [name for name in self._names(scope) if name > after]
            size=4 if self.private else 6  # Keep 128-hex identifiers within UDP frames.
            return dict(names=names[:size], more=len(names) > size)
        digest = message.get('hash', '')
        if not isinstance(digest, str) or not HASH.fullmatch(digest):
            raise ValueError('Invalid packet hash')
        offset = message.get('offset')
        if type(offset) is not int or not 0 <= offset <= MAX_PACKET:
            raise ValueError('Invalid packet offset')
        if op == 'get':
            if self.private and digest not in self._names(scope): raise PermissionError('Packet is not in this private network')
            size,data=self.storage.chunk(digest,offset,self.chunk)
            return dict(total=size,data=base64.b64encode(data).decode())
        if op != 'put':
            raise ValueError('Unknown UDP operation')
        if self.redundancy_role != 'full':
            raise PermissionError('This node stores chunk replicas/metadata only')
        total = message['total']
        if type(total) is not int or not 0 < total <= MAX_PACKET:
            raise ValueError('Invalid packet size')
        if self.storage.contains(digest):
            return dict(offset=total)
        data = base64.b64decode(message['data'], validate=True)
        if not 0 < len(data) <= self.chunk or offset + len(data) > total:
            raise ValueError('Invalid chunk size')
        key = (address, digest)
        transfer = self.incoming.get(key)
        if transfer is None:
            if offset != 0:
                return dict(offset=0)
            used = self.storage.used()
            transfer = self._new_transfer(key,total,self.directory,used)
        if transfer['total'] != total:
            raise ValueError('Transfer size changed')
        transfer['seen'] = time.monotonic()
        if offset != transfer['offset']:
            return dict(offset=transfer['offset'])
        self.requests.check()
        transfer['buffer'].extend(data)
        if len(transfer['buffer'])>=WRITE_BATCH_BYTES or offset+len(data)==total:
            try:
                transfer['file'].append(transfer['buffer'])
            except OSError:
                self._drop_transfer(key);transfer['file'].discard();raise
            transfer['buffer'].clear()
        transfer['offset'] += len(data)
        if transfer['offset'] == total:
            try:
                raw = transfer['file'].read()
                validate_packet(raw, digest)
                ChainIndex(self.directory).accept(raw,digest,self.private.open_packet if self.private else None)
                if self.private:
                    opened=self.private.open(json.loads(raw),context='packet')
                    if opened['scope']!=scope:raise PermissionError('Wrong private packet network')
                self.requests.check()
                transfer['file'].commit(digest,check=self.requests.check)
                self.requests.committed()
            finally:
                transfer['file'].discard()
                self._drop_transfer(key)
        return dict(offset=transfer['offset'])

    def _handle_public(self,message,address):
        """Public block transport accepts unknown peers, not unsigned blocks."""
        from public_chain import names,store,accept,MAX_PUBLIC_BLOCK,contains,read_chunk,blocks,BlockBatch
        if not self.public_network:raise PermissionError('Public blockchain is disabled')
        op=message['op'];root=store(self.directory)
        if op=='public-list':
            after=message.get('after','')
            if not isinstance(after,str) or after and not HASH.fullmatch(after):raise ValueError('Invalid cursor')
            entries=[name for name in names(self.directory) if name>after]
            return dict(names=entries[:6],more=len(entries)>6)
        digest=message.get('hash','')
        if not isinstance(digest,str) or not HASH.fullmatch(digest):raise ValueError('Invalid public block address')
        offset=message.get('offset',0)
        if type(offset) is not int or not 0<=offset<=MAX_PUBLIC_BLOCK:raise ValueError('Invalid offset')
        if op=='public-get':
            size,data=read_chunk(self.directory,digest,offset,self.chunk)
            return dict(total=size,data=base64.b64encode(data).decode())
        if op!='public-put':raise ValueError('Unknown public operation')
        if self.redundancy_role!='full':raise PermissionError('This node stores verification metadata only')
        total=message.get('total')
        if type(total) is not int or not 0<total<=MAX_PUBLIC_BLOCK:raise ValueError('Invalid public block size')
        if contains(self.directory,digest):return dict(offset=total)
        data=base64.b64decode(message['data'],validate=True)
        if not 0<len(data)<=self.chunk or offset+len(data)>total:raise ValueError('Invalid public chunk')
        key=('public',address,digest)
        transfer=self.incoming.get(key)
        if transfer is None:
            if offset:return dict(offset=0)
            from libraries.storage.block_packs import get_store
            used = get_store(root).used()
            transfer = self._new_transfer(key,total,root,used)
        if transfer['total']!=total:raise ValueError('Changed transfer length')
        transfer['seen']=time.monotonic()
        if transfer['offset']!=offset:return dict(offset=transfer['offset'])
        self.requests.check()
        transfer['buffer'].extend(data);transfer['offset']+=len(data)
        if transfer['offset']==total:
            try:
                raw=bytes(transfer['buffer'])
                if __import__('protocol_hash').hexdigest(raw).upper()!=digest:raise MalformedData('Public block address mismatch')
                members=self.public_members() if callable(self.public_members) else self.public_members
                self.requests.check()
                budget=getattr(self.requests.local,'budget',None)
                accept(self.directory,raw,self.public_network,members or {},check=budget.check if budget else None)
                self.requests.committed()
            finally:
                transfer['file'].discard()
                self._drop_transfer(key)
        return dict(offset=transfer['offset'])

    def probe(self, endpoint):
        address = endpoint_address(endpoint)
        with self.lock:
            environment = self.peer_environments.get(address, self.environment)
        if environment != self.environment and not self.accept_environment(environment):
            environment = self.environment
        scope = None
        if self.private and not self.public_network and address in self.remote_certificates:
            from private_network import fingerprint
            scopes = self.private.scopes_for(fingerprint(self.remote_certificates[address]))
            if scopes:scope = environment if environment in scopes else scopes[0]
        try:
            result = self.request(address, 'hello', _scope=scope, environment=environment, node=self.id)
        except TimeoutError:
            if not self.private or not self.public_network or scope is not None:raise
            # Older private-only peers ignore plaintext hello. Retry only after
            # pinning their certificate, then use the authenticated private lane.
            from private_network import fingerprint
            cert = self._peer_certificate(address)
            scopes = self.private.scopes_for(fingerprint(cert))
            if not scopes:raise PermissionError('No authorized private scope')
            scope = environment if environment in scopes else scopes[0]
            result = self.request(address, 'hello', _scope=scope, environment=scope, node=self.id)
        if not isinstance(result,dict) or not isinstance(result.get('peers',[]),list):
            raise MalformedData('Malformed UDP discovery reply')
        if result.get('environment_matches') is False:
            self.diagnostics.record(address,'environment_mismatch',stage='discovery',code='environment_mismatch')
        self.diagnostics.state(address,'discovery','connected',
                               'environment_mismatch' if result.get('environment_matches') is False else None)
        if result.get('self'):
            return []
        observed = result.get('observed')
        if isinstance(observed, list) and len(observed) == 2:
            try:
                ipaddress.IPv4Address(observed[0])
                if type(observed[1]) is int and 1 <= observed[1] <= 65535:
                    with self.lock:
                        self.observed.add(endpoint_url(observed))
            except (ValueError, TypeError):
                pass
        with self.lock:
            if address in self.peers or len(self.peers) < 64:
                self.peers[address] = time.monotonic()
        candidates = []
        for value in result.get('peers', [])[:8]:
            try:
                if not isinstance(value, list) or len(value) != 2 or type(value[1]) is not int:
                    continue
                ipaddress.IPv4Address(value[0])
                candidate = endpoint_url(value)
                endpoint_address(candidate)
                if candidate != endpoint_url(address):
                    candidates.append(candidate)
            except (ValueError, TypeError, IndexError, OSError):
                pass
        return candidates

    def endpoints(self):
        with self.lock:
            now = time.monotonic()
            self.peers = {address: seen for address, seen in self.peers.items() if now - seen < 60}
            self.peer_environments = {address: environment for address, environment in self.peer_environments.items() if address in self.peers}
            return [endpoint_url(address) for address in self.peers]

    def public_peers(self):
        return sorted(url for url in self.endpoints()
                      if ipaddress.IPv4Address(urlsplit(url).hostname).is_global)

    def observed_addresses(self):
        with self.lock:
            return set(self.observed)

    def sync_with(self, endpoint):
        return self._sync_with(endpoint)

    def _sync_with(self, endpoint):
        address = endpoint_address(endpoint)
        endpoint=endpoint_url(address)
        report={};errors=[]
        def run_lane(lane, operation):
            if self.health.blocked(endpoint) or self.health.blocked(endpoint+'#'+lane):
                report[lane]=dict(status='quarantined',code='malformed_packet')
                self.diagnostics.state(address,lane,'quarantined','malformed_packet')
                errors.append(OSError('Peer synchronization lane is quarantined'))
                return
            self.diagnostics.state(address,lane,'syncing')
            self.sync_context.active=True
            self.sync_context.deadline=time.monotonic()+self.retry.sync_budget
            try:
                supported=operation()
                status='unsupported' if supported is False else 'ok'
                code='public_disabled' if supported is False else None
                report[lane]=dict(status=status,code=code)
                self.diagnostics.state(address,lane,status,code)
            except Exception as error:
                code=failure_code(error)
                status='denied' if isinstance(error,PermissionError) else 'error'
                report[lane]=dict(status=status,code=code)
                self.diagnostics.state(address,lane,status,code)
                self.diagnostics.record(address,'sync_failed',stage=lane,code=code)
                # Authorization failure does not quarantine public discovery or
                # the other synchronization lane. Invalid data is scoped too.
                if isinstance(error,MalformedData) or code in ('malformed_packet','invalid_signature'):
                    self.health.strike(endpoint+'#'+lane,code)
                errors.append(error)
            finally:
                self.sync_context.active=False
                self.sync_context.deadline=float('inf')
        if self.public_network:run_lane('public',lambda:self._sync_public(address))
        def sync_private():
            if not self.private:return self._sync_scope(address,None)
            from private_network import fingerprint
            peer=fingerprint(self._peer_certificate(address))
            scopes=self.private.scopes_for(peer)
            if not scopes:raise PeerAuthenticationError('No authorized private scope')
            for scope in scopes:self._sync_scope(address,scope)
        if self.private or not self.public_network:run_lane('private',sync_private)
        if not any(value['status']=='ok' for value in report.values()) and errors:raise errors[0]
        return report

    def _sync_public(self,address):
        from public_chain import names,store,accept,MAX_PUBLIC_BLOCK,contains,read_chunk,blocks,BlockBatch
        remote=set();cursor=''
        while True:
            try:
                page=self.request(address,'public-list',after=cursor)
            except ValueError as error:
                # Only an explicit initial capability refusal permits fallback.
                # Malformed blocks, failed signatures and timeouts must propagate.
                if not cursor and str(error)=='Public blockchain is disabled':return False
                raise
            entries=page['names']
            if (not isinstance(entries,list) or len(entries)>6 or entries!=sorted(set(entries)) or
                    any(not isinstance(n,str) or not HASH.fullmatch(n) or n<=cursor for n in entries) or len(remote)+len(entries)>10000):
                raise MalformedData('Invalid public block listing')
            remote.update(entries)
            if not page['more']:break
            if not entries:raise MalformedData('Empty public listing page')
            cursor=entries[-1]
        with BlockBatch(self.directory,self.public_network,self.public_members) as batch:
            for digest in remote:
                if contains(self.directory,digest):continue
                content=bytearray();total=None
                while total is None or len(content)<total:
                    part=self.request(address,'public-get',hash=digest,offset=len(content))
                    size=part['total'];data=base64.b64decode(part['data'],validate=True)
                    if (type(size) is not int or not 0<size<=MAX_PUBLIC_BLOCK or
                            total is not None and total!=size or not data or len(content)+len(data)>size):
                        raise MalformedData('Invalid public block chunk')
                    total=size;content.extend(data)
                if __import__('protocol_hash').hexdigest(content).upper()!=digest:raise MalformedData('Public block address mismatch')
                batch.add(bytes(content))
        for digest,raw in blocks(self.directory,[name for name in names(self.directory) if name not in remote]):
            offset=0
            while offset<len(raw):
                part=self.request(address,'public-put',hash=digest,offset=offset,total=len(raw),
                                  data=base64.b64encode(raw[offset:offset+self.chunk]).decode())
                following=part['offset']
                if type(following) is not int or not offset<following<=len(raw):raise MalformedData('Invalid public upload progress')
                offset=following

    def _sync_scope(self,address,scope):
        remote = set()
        cursor = ''
        while True:
            listing = self.request(address, 'list', _scope=scope,after=cursor)
            names = listing['names']
            if (not isinstance(names, list) or len(names) > 16 or
                    any(not isinstance(n, str) or not HASH.fullmatch(n) or n <= cursor for n in names) or
                    names != sorted(set(names)) or len(remote) + len(names) > 10000):
                raise MalformedData('Invalid UDP listing')
            remote.update(names)
            if not listing['more']:
                break
            if not names:
                raise MalformedData('Empty paginated listing')
            cursor = names[-1]
        for digest in sorted(remote):
            if self.storage.contains(digest):
                continue
            content = bytearray()
            total = None
            while total is None or len(content) < total:
                result = self.request(address, 'get', _scope=scope,hash=digest, offset=len(content))
                size = result['total']
                data = base64.b64decode(result['data'], validate=True)
                if (type(size) is not int or not 0 < size <= MAX_PACKET or
                        total is not None and size != total or not 0 < len(data) <= self.chunk or
                        len(content) + len(data) > size):
                    raise MalformedData('Invalid UDP chunk')
                total = size
                content.extend(data)
            validate_packet(content, digest)
            ChainIndex(self.directory).accept(content,digest,self.private.open_packet if self.private else None)
            if self.private:
                opened=self.private.open(json.loads(content),context='packet')
                if opened['scope']!=scope:raise MalformedData('Wrong private packet network')
            self.storage.write(content,digest)
        for digest in self._names(scope):
            if digest in remote:
                continue
            raw = self.storage.read(digest)
            if not 0 < len(raw) <= MAX_PACKET:
                continue
            offset = 0
            while offset < len(raw):
                result = self.request(address, 'put', _scope=scope,hash=digest, offset=offset, total=len(raw),
                                      data=base64.b64encode(raw[offset:offset + self.chunk]).decode())
                following = result['offset']
                if type(following) is not int or not offset < following <= len(raw):
                    raise MalformedData('Invalid UDP upload acknowledgement')
                offset = following

    def close(self):
        self.stopped.set()
        self.requests.stop()
        self.socket.close()
        self.thread.join(timeout=1)
        self.maintenance_thread.join(timeout=1)
        pools = (self.decode_workers,self.reply_workers,self.control_workers,self.request_workers)
        for pool in pools:pool.close(timeout=.25)
        def cleanup():
            # Do not delete a transfer while a filesystem operation still owns it.
            for pool in pools:
                for thread in pool.threads:thread.join()
            with self.incoming_lock:
                transfers = list(self.incoming.values())
                self.incoming.clear()
            for transfer in transfers:
                try:transfer['file'].discard()
                except OSError:pass
            self.diagnostics.close()
        threading.Thread(target=cleanup,name='udp-cleanup',daemon=True).start()


def sync_udp(directory, endpoint):
    from private_network import for_directory
    node = UDPNode(directory,private_context=for_directory(directory))
    try:
        node.sync_with(endpoint)
    finally:
        node.close()
