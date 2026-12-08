"""Certificate-protected encrypted records carried by the existing db packet directory.
Only explicitly pinned certificates are trusted; relays do not receive decryption keys.
"""
import base64
import hashlib
from protocol_hash import hexdigest as hp_hexdigest
import json
import os
from pathlib import Path
import time
import uuid
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
import protocol_crypto as hpcrypto
from block_integrity import block_hash, next_link, writer_lock, scan_store

from libraries.storage.packets import PacketStore, MAX_PACKET

from libraries.core.serialization import canonical
from libraries.security.identity import fingerprint
def b64(value): return base64.b64encode(value).decode('ascii')
def un64(value): return base64.b64decode(value, validate=True)
def certificate(path): return x509.load_pem_x509_certificate(Path(path).read_bytes())
def private_key(path): return serialization.load_pem_private_key(Path(path).read_bytes(), None)
def derive(key, public):
    return hpcrypto.derive(key.exchange(ec.ECDH(), public), length=32, info=b'hole-punch-packet-hp-v1')

class Packets:
    def __init__(self, directory, config, key, cert):
        self.directory = Path(directory); self.directory.mkdir(parents=True, exist_ok=True)
        self.config = config
        self.key = private_key(key); self.cert = certificate(cert)
        if not hasattr(self.cert,'not_valid_before_utc'):
            raise RuntimeError('The cryptography package is too old for peer certificate validation. Install python_env/requirements.txt using the Python interpreter that starts this peer.')
        self.cert_path = Path(cert).resolve()
        if self.key.public_key().public_numbers() != self.cert.public_key().public_numbers():
            raise ValueError('Certificate and key do not match')
        self.identity = fingerprint(self.cert)
        from hp_certificate import load_pem_x509_certificate as load_hp_certificate
        hp_path = Path(config.get('hp_certificate', 'owner.hp.pem'))
        if not hp_path.is_absolute():
            hp_path = Path(cert).parent / hp_path
        if not hp_path.is_file():
            raise ValueError('Missing HPHash application certificate; re-enroll the peer')
        self.hp_cert = load_hp_certificate(hp_path.read_bytes())
        if self.hp_cert.public_key().public_numbers() != self.cert.public_key().public_numbers():
            raise ValueError('HPHash and transport certificates have different keys')
        self.hp_identity = self.hp_cert.fingerprint().hex()
        self.private = None
        if config.get('private_network', True):
            from private_network import from_packets
            self.private = from_packets(self)
            from private_network import register
            register(self.directory,self.private)

    def put(self, kind, payload, recipient, identifier=None):
        if identifier is not None and (not isinstance(identifier,str) or len(identifier)!=32 or any(c not in '0123456789abcdef' for c in identifier)):
            raise ValueError('Invalid packet request ID')
        if kind == 'database':
            self.require_block_creator(self.identity)
            with writer_lock(self.directory):
                identifier = self._put(kind, payload, recipient, replicate=False,identifier=identifier)
            self.replicate()
            return identifier
        return self._put(kind, payload, recipient,identifier=identifier)

    def require_block_creator(self, identity):
        """Creation requires explicit certificate authorization, even locally."""
        member=self.config['members'].get(identity)
        if not member or member.get('revoked') or not {'database','block:create'} <= set(member.get('permissions',())):
            raise PermissionError('Certificate is not authorized to create blockchain blocks')

    def _put(self, kind, payload, recipient, replicate=True,identifier=None):
        if kind == 'database':self.require_block_creator(self.identity)
        group = self.config['environment']
        peer = certificate(self.config['members'][recipient]['certificate'])
        if fingerprint(peer) != recipient: raise ValueError('Recipient certificate pin mismatch')
        ephemeral = ec.generate_private_key(ec.SECP256R1())
        header = dict(version=1, environment=group, kind=kind, sender=self.identity,
                      recipient=recipient, id=identifier or uuid.uuid4().hex, timestamp=time.time_ns())
        if kind == 'database':
            header['version'] = 2
            header['chain'] = next_link(self.directory, group, self.identity, recipient,
                                        opener=self.private.open_packet if self.private else None)
            header['timestamp'] = header['chain'].pop('timestamp')
        nonce = os.urandom(12)
        ciphertext = AESGCM(derive(ephemeral, peer.public_key())).encrypt(nonce, canonical(payload), canonical(header))
        body = dict(header=header, nonce=b64(nonce), data=b64(ciphertext),
                    ephemeral=b64(ephemeral.public_key().public_bytes(serialization.Encoding.DER,
                                 serialization.PublicFormat.SubjectPublicKeyInfo)))
        if kind == 'database':
            body['certificate'] = self.cert.public_bytes(serialization.Encoding.PEM).decode()
            body['block_hash'] = block_hash(body)
        packet = dict(body=body, signature=b64(hpcrypto.sign(self.key, canonical(body))),
                      hp_certificate=self.hp_cert.public_bytes(serialization.Encoding.PEM).decode())
        if self.private:
            # Reload administrator-selected membership before each publication.
            from private_network import from_packets
            self.private = from_packets(self)
            from private_network import register
            register(self.directory,self.private)
            packet = self.private.seal(packet, group)
        raw = canonical(packet)
        if len(raw) > MAX_PACKET: raise ValueError('Packet too large')
        digest = hp_hexdigest(raw).upper()
        PacketStore(self.directory).write(raw,digest)
        if kind=='database' and self.config.get('public_block_mirror',True) and self.private:
            # Publish only the already-encrypted packet envelope. Never mirror
            # run/pip/results or other private traffic to the public lane.
            try:
                from public_chain import signed_block,accept
                public=signed_block(group,packet,self.key,self.cert)
                accept(self.directory,public,group,self.config['members'])
            except (ValueError,OSError,PermissionError) as error:
                # Preserve existing database write semantics; the caller must
                # be told that its optional public mirror needs attention.
                import sys
                print('Public block mirror unavailable:',str(error)[:200],file=sys.stderr,flush=True)
        deliver=getattr(self,'_deliver_job',None)
        if kind=='run' and deliver is not None:deliver(recipient,raw)
        if replicate: self.replicate()
        return header['id']

    def replicate(self):
        background=getattr(self,'_replicate_async',None)
        if background is not None:
            background(self)
            return
        from peer_transport import sync
        for peer in self.config.get('peers', []):
            try: sync(self.directory, [peer])
            except (OSError, ValueError): pass

    def read(self, replicate=True, kinds=None):
        if replicate:self.replicate()
        if self.private:
            from private_network import from_packets
            self.private = from_packets(self)
        view = scan_store(self.directory, opener=self.private.open_packet if self.private else None) if kinds is None or 'database' in kinds else None
        records = []
        seen = set()
        from packet_files import packets as packet_files
        for path,raw in packet_files(self.directory):
            try:
                if len(raw) > MAX_PACKET or hp_hexdigest(raw).upper() != path.name.upper(): continue
                packet = json.loads(raw)
                if self.private:
                    packet = self.private.open_packet(packet)
                body = packet['body']; h = body['header']
                if h['version'] not in (1, 2) or h['environment'] != self.config['environment'] or h['recipient'] != self.identity: continue
                if kinds is not None and h['kind'] not in kinds:continue
                if h['kind'] == 'database':
                    if h['version'] == 1:
                        if not self.config.get('allow_legacy_database', False): continue
                    else:
                        digest = body.get('block_hash')
                        if view['states'].get(digest) != 'valid' or digest in seen: continue
                        if block_hash(body) != digest: continue
                        seen.add(digest)
                if kinds is not None and h['kind'] not in kinds:continue
                member = self.config['members'][h['sender']]
                if member.get('revoked') or h['kind'] not in member['permissions']: continue
                if h['kind']=='database' and 'block:create' not in member['permissions']:continue
                cert = certificate(member['certificate'])
                from hp_certificate import load_pem_x509_certificate as load_hp_certificate
                hp_cert = load_hp_certificate(packet['hp_certificate'].encode())
                if hp_cert.public_key().public_numbers() != cert.public_key().public_numbers(): continue
                from datetime import datetime, timezone
                now = datetime.now(timezone.utc)
                if not cert.not_valid_before_utc <= now <= cert.not_valid_after_utc: continue
                if not hp_cert.not_valid_before_utc <= now <= hp_cert.not_valid_after_utc: continue
                if fingerprint(cert) != h['sender']: continue
                hpcrypto.verify(hp_cert.public_key(), un64(packet['signature']), canonical(body))
                public = serialization.load_der_public_key(un64(body['ephemeral']))
                value = AESGCM(derive(self.key, public)).decrypt(un64(body['nonce']), un64(body['data']), canonical(h))
                value = json.loads(value)
                if h['kind'] == 'database':
                    if not isinstance(value, dict) or value.get('op') not in ('create_table', 'put', 'delete', 'import_table') or not isinstance(value.get('table'), str): continue
                    if value['op'] in ('put', 'delete') and not isinstance(value.get('key'), str): continue
                    if value['op'] == 'put' and 'value' not in value: continue
                    if value['op']=='import_table' and (not isinstance(value.get('rows'),dict) or len(value['rows'])>10000):continue
                records.append((h, value))
            except Exception:
                continue  # Untrusted unrelated/invalid peer packets cannot stop the poller.
        return sorted(records, key=lambda item: (item[0]['timestamp'], item[0]['id']))

class Database:
    """Owner-signed event database. Concurrent conflicting writes use deterministic ordering.
    No claim of consensus, transactions, or protection against relay withholding.
    """
    def __init__(self, packets): self.packets = packets
    @property
    def name(self): return self.packets.config['environment']
    def _state(self):
        tables = {}
        for h, event in self.packets.read():
            if h['kind'] != 'database': continue
            table = tables.setdefault(event['table'], {})
            if event['op']=='import_table':table.update(event['rows'])
            if event['op'] == 'put': table[event['key']] = event['value']
            elif event['op'] == 'delete': table.pop(event['key'], None)
        return tables
    def _write(self, op, table, **kw):
        if not isinstance(table, str) or any(not isinstance(kw[k], str) for k in ('key',) if k in kw):
            raise ValueError('Table and key must be strings')
        return self.packets.put('database', dict(op=op, table=table, **kw), self.packets.identity)
    def create_table(self, table): return self._write('create_table', table)
    def put(self, table, key, value): return self._write('put', table, key=key, value=value)
    def delete(self, table, key): return self._write('delete', table, key=key)
    def get(self, table, key, default=None): return self._state().get(table, {}).get(key, default)
    def items(self, table): return list(self._state().get(table, {}).items())
    def tables(self): return list(self._state())
