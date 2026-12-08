"""Certificate-recipient envelopes. No network names or recipient IDs in the outer frame."""
import base64
import hashlib
from protocol_hash import digest as hp_digest
import protocol_crypto as hpcrypto
import json
import os
from pathlib import Path
import random
import threading
import time
import uuid
import hmac
from collections import OrderedDict

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

FORMAT = 'hole-private-envelope-v1'
# A private UDP session is only valid within one time window. Previous-window
# receive-only overlap tolerates clock skew and in-flight encrypted replies.
UDP_SESSION_SECONDS = 600
UDP_SESSION_OVERLAP = 90
MAX_CLEAR = 4 * 1024 * 1024 - 4096
_opened=OrderedDict()
_opened_lock=threading.Lock()


from libraries.core.serialization import canonical
from libraries.security.identity import fingerprint


def b64(value): return base64.b64encode(value).decode()
def un64(value): return base64.b64decode(value, validate=True)
def pem(cert): return cert.public_bytes(serialization.Encoding.PEM).decode()


def seal(payload, recipients, scope, key=None, cert=None, context='packet', reply_to=None):
    message = dict(version=1, scope=scope, context=context, id=uuid.uuid4().hex,
                   issued_at=int(time.time()), reply_to=reply_to, payload=payload)
    if key is not None:
        if cert is None or key.public_key().public_numbers() != cert.public_key().public_numbers():
            raise ValueError('Private-envelope signing key mismatch')
        message['certificate'] = pem(cert)
        message['signature'] = b64(hpcrypto.sign(key,b'hole-private-auth-v1\0' + canonical(message)))
    clear = canonical(message)
    if len(clear) > MAX_CLEAR: raise ValueError('Private message exceeds 4 MiB')
    content_key, nonce = os.urandom(32), os.urandom(12)
    ephemeral = ec.generate_private_key(ec.SECP256R1())
    public = ephemeral.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    header = dict(version=3, format=FORMAT)
    aad = canonical(header) + public + nonce
    recipients = {fingerprint(c): c for c in recipients}
    if not 1 <= len(recipients) <= 128: raise ValueError('Use 1–128 certificate recipients')
    slots = []
    for recipient in recipients.values():
        shared = ephemeral.exchange(ec.ECDH(), recipient.public_key())
        wrapping = hpcrypto.derive(shared,length=32,salt=nonce,info=b'hole-private-wrap-hp-v1')
        iv = os.urandom(12)
        slots.append(dict(nonce=b64(iv), key=b64(AESGCM(wrapping).encrypt(iv, content_key, aad))))
    count = max(4, 1 << (len(slots) - 1).bit_length())
    while len(slots) < count: slots.append(dict(nonce=b64(os.urandom(12)), key=b64(os.urandom(48))))
    random.SystemRandom().shuffle(slots)
    body = dict(header=header, nonce=b64(nonce), ephemeral=b64(public), slots=slots)
    padded = len(clear).to_bytes(4, 'big') + clear
    padded += os.urandom((-len(padded)) % 4096)
    body['data'] = b64(AESGCM(content_key).encrypt(nonce, padded, canonical(body)))
    return dict(body=body)


def validate_frame(envelope):
    body = envelope['body']
    if set(envelope) != {'body'} or set(body) != {'header', 'nonce', 'ephemeral', 'slots', 'data'} or body['header'] != dict(version=3, format=FORMAT):
        raise ValueError('Invalid private envelope fields')
    if len(un64(body['nonce'])) != 12 or not isinstance(body['slots'], list) or not 1 <= len(body['slots']) <= 128:
        raise ValueError('Invalid private envelope framing')
    public = serialization.load_der_public_key(un64(body['ephemeral']))
    if not isinstance(public, ec.EllipticCurvePublicKey) or not isinstance(public.curve, ec.SECP256R1):
        raise ValueError('Invalid private ephemeral key')
    for slot in body['slots']:
        if set(slot) != {'nonce', 'key'} or len(un64(slot['nonce'])) != 12 or len(un64(slot['key'])) != 48:
            raise ValueError('Invalid recipient slot')
    if not 16 <= len(un64(body['data'])) <= MAX_CLEAR + 8192:
        raise ValueError('Invalid private ciphertext size')


def open_envelope(envelope, key, require_signature=True):
    numbers=key.public_key().public_numbers()
    cache_key=(numbers.x,numbers.y,hp_digest(canonical(envelope)),require_signature)
    with _opened_lock:
        cached=_opened.get(cache_key)
        if cached is not None:
            _opened.move_to_end(cache_key)
            return json.loads(cached[0]),cached[1]
    validate_frame(envelope)
    body = envelope['body']; nonce = un64(body['nonce']); public_bytes = un64(body['ephemeral'])
    public = serialization.load_der_public_key(public_bytes)
    wrapping = hpcrypto.derive(key.exchange(ec.ECDH(), public),length=32,salt=nonce,info=b'hole-private-wrap-hp-v1')
    aad = canonical(body['header']) + public_bytes + nonce
    content_key = None
    for slot in body['slots']:
        try:
            content_key = AESGCM(wrapping).decrypt(un64(slot['nonce']), un64(slot['key']), aad); break
        except Exception: continue
    if content_key is None: raise PermissionError('This certificate is not a recipient')
    framing = {k: v for k, v in body.items() if k != 'data'}
    padded = AESGCM(content_key).decrypt(nonce, un64(body['data']), canonical(framing))
    length = int.from_bytes(padded[:4], 'big')
    if not 0 < length <= MAX_CLEAR or length > len(padded) - 4: raise ValueError('Invalid private message length')
    message = json.loads(padded[4:4 + length])
    cert = None
    if 'signature' in message:
        cert = x509.load_pem_x509_certificate(message['certificate'].encode())
        signature = message['signature']
        signed = {k: v for k, v in message.items() if k != 'signature'}
        hpcrypto.verify(cert.public_key(),un64(signature),b'hole-private-auth-v1\0' + canonical(signed))
    elif require_signature:
        raise ValueError('Unsigned private message')
    if message.get('version') != 1 or not isinstance(message.get('scope'), str): raise ValueError('Invalid private message')
    if length<=131072:
        with _opened_lock:
            _opened[cache_key]=(padded[4:4+length],cert)
            while len(_opened)>512:_opened.popitem(last=False)
    return message, cert


class PrivateContext:
    def __init__(self, key, cert):
        self.key, self.cert = key, cert
        self.identity = fingerprint(cert)
        self.groups = {}
        self.lock = threading.RLock()
        self._sessions = None
        self._session_cache_key = None
        self._session_cache_expires = 0
        self.session_generation = 0
        self.redundancy_role = 'full'

    def add(self, scope, certificates):
        with self.lock:
            group = self.groups.setdefault(scope, {})
            before = set(group)
            group.update({fingerprint(cert): cert for cert in certificates})
            group[self.identity] = self.cert
            if set(group) != before:
                self._sessions = None
                self.session_generation += 1

    def allowed(self, scope, identity):
        with self.lock: return identity in self.groups.get(scope, {})

    def recipients(self, scope):
        with self.lock:
            if scope not in self.groups: raise PermissionError('Unknown private network')
            return list(self.groups[scope].values())

    def seal(self, payload, scope, context='packet', recipients=None, reply_to=None):
        return seal(payload, recipients or self.recipients(scope), scope, self.key, self.cert, context, reply_to)

    def open(self, envelope, context=None, authorize=True):
        message, cert = open_envelope(envelope, self.key)
        if context is not None and message['context'] != context: raise ValueError('Wrong private message context')
        if authorize and (cert is None or not self.allowed(message['scope'], fingerprint(cert))):
            raise PermissionError('Certificate is not a member of this private network')
        return message

    def open_packet(self, envelope):
        return self.open(envelope, context='packet')['payload']

    def scopes_for(self, peer):
        with self.lock: return [scope for scope, group in self.groups.items() if peer in group]

    def update_members(self, scope, certificates):
        """Replace a scope's authorized certificates; removed peers lose access immediately."""
        new = {fingerprint(cert): cert for cert in certificates}
        new[self.identity] = self.cert
        with self.lock:
            if set(new) != set(self.groups.get(scope, {})) or any(
                    pem(cert) != pem(self.groups.get(scope, {}).get(identity, cert))
                    for identity, cert in new.items()):
                self.groups[scope] = new
                self._sessions = None
                self.session_generation += 1

    @staticmethod
    def _epochs(now):
        current = int(now // UDP_SESSION_SECONDS)
        # Accept the previous generation only very close to a boundary.
        return (current, current - 1) if now % UDP_SESSION_SECONDS < UDP_SESSION_OVERLAP else (current,)

    def sessions(self):
        now = time.time()
        epochs = self._epochs(now)
        with self.lock:
            cache_key = (epochs, self.session_generation)
            if (self._sessions is not None and self._session_cache_key == cache_key
                    and now < self._session_cache_expires):
                return dict(self._sessions)
            # Cryptographic session identities are deterministic between trusted
            # peers, not based on a local registry refresh counter.
            values = {}
            earliest_expiry = float('inf')
            for scope, members in self.groups.items():
                for identity, cert in members.items():
                    if not (cert.not_valid_before_utc.timestamp() <= now < cert.not_valid_after_utc.timestamp()):
                        continue
                    earliest_expiry = min(earliest_expiry,cert.not_valid_after_utc.timestamp())
                    shared = self.key.exchange(ec.ECDH(), cert.public_key())
                    for epoch in epochs:
                        key = hpcrypto.derive(shared,length=32,
                            salt=hp_digest(scope.encode()),
                            info=b'hole-private-udp-hp-v2-epoch-' + str(epoch).encode())
                        tag = b64(hpcrypto.mac(key,b'session')[:16])
                        values[tag] = dict(key=key,scope=scope,peer=identity,tag=tag,
                                           epoch=epoch,generation=self.session_generation)
            self._sessions = values
            self._session_cache_key = cache_key
            self._session_cache_expires = min(earliest_expiry, now + 30)
            return dict(values)

    def session(self, peer, scope):
        current = int(time.time() // UDP_SESSION_SECONDS)
        for value in self.sessions().values():
            if value['peer'] == peer and value['scope'] == scope and value['epoch'] == current:
                return value
        raise PermissionError('Certificate is not authorized for this private network')

    def names(self, directory, scope):
        result = []
        import re
        from packet_files import packets as packet_files
        for path,raw in packet_files(directory):
            try:
                message = self.open(json.loads(raw),context='packet')
                if message['scope'] == scope: result.append(path.name)
            except Exception: continue
        return sorted(result)[:10000]


_contexts = {}
_contexts_lock = threading.Lock()


def register(directory, context):
    with _contexts_lock: _contexts[str(Path(directory).resolve())] = context


def for_directory(directory):
    with _contexts_lock: return _contexts.get(str(Path(directory).resolve()))


def from_packets(packets):
    context = PrivateContext(packets.key, packets.cert)
    context.public_network = packets.config['environment']
    context.public_members = lambda:packets.config['members']
    context.redundancy_role = packets.config.get('redundancy_role', 'full')
    certs = [packets.cert]
    for identity, member in packets.config.get('members', {}).items():
        # Trust-authority clients may create signed public blocks but are NOT
        # automatically recipients of private worker/wallet/database traffic.
        if not member.get('revoked') and not member.get('trust_client'):
            path = Path(member['certificate'])
            if not path.is_absolute(): path = packets.cert_path.parent / path
            cert = x509.load_pem_x509_certificate(path.read_bytes())
            if fingerprint(cert) != identity: raise ValueError('Private member certificate pin mismatch')
            certs.append(cert)
    context.add(packets.config['environment'], certs)
    manifest_path = packets.config.get('settlement_manifest')
    if manifest_path:
        path = Path(manifest_path)
        if not path.is_absolute(): path = packets.cert_path.parent / path
        manifest = read_private(path, packets.key)
        from settlement import validate_manifest, digest
        readers = list(validate_manifest(manifest).values())
        readers += [x509.load_pem_x509_certificate(value.encode()) for value in manifest.get('members', {}).values()]
        readers += [cert for cert in certs if 'settlement' in packets.config['members'].get(fingerprint(cert), {}).get('permissions', [])]
        context.add(digest(manifest), readers)
    return context


def read_private(path, key, scope=None):
    value = json.loads(Path(path).read_text())
    if value.get('body', {}).get('header', {}).get('version') == 3:
        message, _ = open_envelope(value, key, require_signature=False)
        if scope is not None and message['scope'] != scope: raise ValueError('Wrong private file scope')
        return message['payload']
    raise ValueError('Unencrypted private file; use the privacy migration command')


class PrivateRPC:
    def __init__(self, endpoint, key, cert, peer_cert):
        self.endpoint = endpoint.rstrip('/'); self.key = key; self.cert = cert; self.peer_cert = peer_cert

    def call(self, scope, route, body=None,timeout=20):
        import urllib.request
        import urllib.error
        from peer_transport import NoRedirect
        # Include the client to recover the encrypted request ID without exposing it.
        envelope = seal(dict(route=route, method='POST' if body is not None else 'GET', body=body), [self.peer_cert, self.cert], scope,
                        self.key, self.cert, context='rpc')
        request_id = open_envelope(envelope, self.key)[0]['id']
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
        operation = urllib.request.Request(self.endpoint + '/private', data=canonical(envelope), headers={'Content-Type': 'application/json'})
        try:
            with opener.open(operation, timeout=timeout) as response:
                raw = response.read(6 * 1024 * 1024 + 1)
                if len(raw) > 6 * 1024 * 1024: raise ValueError('Private RPC response too large')
                message, signer = open_envelope(json.loads(raw), self.key)
        except urllib.error.HTTPError as error:
            status=error.code
            error.close()
            raise ValueError(f'Private peer rejected the encrypted request (HTTP {status}); check membership, network ID, and certificate pins') from error
        if (signer is None or fingerprint(signer) != fingerprint(self.peer_cert) or message['context'] != 'rpc-reply' or
                message['scope'] != scope or message['reply_to'] != request_id):
            raise ValueError('Private RPC reply binding failed')
        if 'error' in message['payload']: raise ValueError(message['payload']['error'])
        return message['payload']['result']


def peer_certificate(endpoint, expected):
    import urllib.request
    from peer_transport import NoRedirect
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    with opener.open(endpoint.rstrip('/') + '/identity', timeout=10) as response:
        raw = response.read(16385)
    if len(raw) > 16384: raise ValueError('Peer public certificate too large')
    cert = x509.load_pem_x509_certificate(json.loads(raw)['certificate'].encode())
    if fingerprint(cert) != expected.lower(): raise ValueError('Peer public certificate pin mismatch')
    return cert
