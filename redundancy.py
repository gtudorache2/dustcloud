"""Experimental replicated chunk store with metadata-only verifier nodes.

Replicas are RAID-1-like, not erasure-coded. A manifest is untrusted until its
reassembled packet matches its content address and validates as a signed packet.
"""
import json
import os
from pathlib import Path
from libraries.storage.coordination import read_slot, write_slot
import re
import threading
import time
import uuid
from protocol_hash import hexdigest
from block_integrity import validate_packet, canonical

CHUNK_BYTES = 64 * 1024
MAX_CHUNKS = 128
HASH_RE = re.compile('[a-f0-9]{128}')


def address(data):
    return hexdigest(data).upper()


def placements(packet, index, identities, copies=2):
    """Stable rendezvous ranking, independent of peer list order."""
    roster = sorted(set(identities))
    if not roster:
        raise ValueError('No authorized storage peers')
    return sorted(roster, key=lambda peer: (address(f'{packet}:{index}:{peer}'.encode()), peer),
                  reverse=True)[:min(copies, len(roster))]


def make_manifest(raw, peers, copies=2):
    if not raw or len(raw) > 6 * 1024 * 1024:
        raise ValueError('Invalid packet size')
    name = address(raw)
    hashes = [address(raw[i:i + CHUNK_BYTES]) for i in range(0, len(raw), CHUNK_BYTES)]
    if len(hashes) > MAX_CHUNKS:
        raise ValueError('Too many chunks')
    return dict(format='hp-replicated-chunks-v1', packet=name, length=len(raw),
                chunk_bytes=CHUNK_BYTES, chunks=hashes,
                holders=[placements(name, n, peers, copies) for n in range(len(hashes))])


def verify_signed_packet(raw, packet, opener=None):
    """Exclude legacy opaque v1 records that lack authenticated block framing."""
    value = json.loads(raw)
    version = value['body']['header']['version']
    if version not in (2, 3):
        raise ValueError('Replica storage requires authenticated v2/v3 packets')
    result = validate_packet(raw, packet)
    if version == 3:
        if opener is None:
            raise PermissionError('Encrypted packet authenticity requires an authorized decryptor')
        inner = opener(value)  # Checks authenticated private envelope and membership.
        inner_raw = canonical(inner)
        from hp_certificate import load_pem_x509_certificate as load_hp_certificate
        if not isinstance(inner,dict) or 'hp_certificate' not in inner:
            raise ValueError('Missing HPHash packet certificate')
        cert=load_hp_certificate(inner['hp_certificate'].encode())
        import protocol_crypto as hpcrypto
        import base64
        hpcrypto.verify(cert.public_key(),base64.b64decode(inner['signature'],validate=True),canonical(inner['body']))
        if inner.get('body',{}).get('header',{}).get('version') == 2:
            validate_packet(inner_raw)
    return result


def check_manifest(manifest):
    if not isinstance(manifest, dict) or set(manifest) != {'format', 'packet', 'length', 'chunk_bytes', 'chunks', 'holders'}:
        raise ValueError('Invalid chunk manifest fields')
    if manifest['format'] != 'hp-replicated-chunks-v1' or not isinstance(manifest['packet'], str) or not HASH_RE.fullmatch(manifest['packet'].lower()):
        raise ValueError('Invalid packet ID')
    if type(manifest['length']) is not int or not 0 < manifest['length'] <= 6 * 1024 * 1024 or manifest['chunk_bytes'] != CHUNK_BYTES:
        raise ValueError('Invalid chunk sizing')
    hashes = manifest['chunks']; holders = manifest['holders']
    if not isinstance(hashes, list) or not 1 <= len(hashes) <= MAX_CHUNKS or len(hashes) != (manifest['length'] + CHUNK_BYTES - 1) // CHUNK_BYTES:
        raise ValueError('Invalid chunk count')
    if not isinstance(holders, list) or len(holders) != len(hashes):
        raise ValueError('Invalid holder count')
    for name, nodes in zip(hashes, holders):
        if not isinstance(name, str) or not HASH_RE.fullmatch(name.lower()):
            raise ValueError('Invalid chunk digest')
        if not isinstance(nodes, list) or not 1 <= len(nodes) <= 4 or any(not isinstance(x, str) or not x or len(x) > 256 for x in nodes) or len(set(nodes)) != len(nodes):
            raise ValueError('Invalid replica roster')
    return manifest


def _replica_read(path):
    with read_slot(resource=path):
        return path.read_bytes()


class ReplicaStore:
    def __init__(self, root, identity, role='data'):
        if role not in ('data', 'metadata'):
            raise ValueError('Storage role must be data or metadata')
        self.root = Path(root)
        self.identity, self.role = identity, role
        self.manifests = self.root / 'manifests'
        self.chunks = self.root / 'chunks'
        self.manifests.mkdir(parents=True, exist_ok=True)
        self.chunks.mkdir(parents=True, exist_ok=True)
        self.lock = threading.RLock()

    def _atomic(self, destination, raw):
        temporary = destination.parent / ('.incoming-' + uuid.uuid4().hex)
        try:
            with write_slot(resource=destination):
                with temporary.open('xb') as stream:
                    stream.write(raw); stream.flush(); os.fsync(stream.fileno())
                os.replace(temporary, destination)
        finally:
            temporary.unlink(missing_ok=True)

    def register(self, manifest):
        check_manifest(manifest)
        name = manifest['packet'].upper()
        path = self.manifests / (name + '.json')
        with self.lock:
            if not path.exists() and len(list(self.manifests.glob('*.json'))) >= 10000:
                raise ValueError('Replica manifest quota exceeded')
            if path.exists() and json.loads(_replica_read(path)) != manifest:
                raise ValueError('Conflicting chunk manifest')
            if not path.exists():
                self._atomic(path, canonical(manifest))
        return name

    def put_chunk(self, digest, data):
        if self.role != 'data':
            raise PermissionError('Metadata-only verifier cannot store payload bytes')
        if not isinstance(digest, str) or not HASH_RE.fullmatch(digest.lower()) or not data or len(data) > CHUNK_BYTES or address(data) != digest.upper():
            raise ValueError('Chunk HPHash mismatch')
        path = self.chunks / digest.upper()
        with self.lock:
            if not path.exists() or address(_replica_read(path)) != digest.upper():
                self._atomic(path, bytes(data))

    def get_chunk(self, digest):
        if not isinstance(digest, str) or not HASH_RE.fullmatch(digest.lower()):
            raise ValueError('Invalid chunk digest')
        path = self.chunks / digest.upper()
        data = _replica_read(path)
        if address(data) != digest.upper():
            raise ValueError('Corrupt local replica')
        return data

    def manifest(self, packet):
        if not isinstance(packet, str) or not HASH_RE.fullmatch(packet.lower()):
            raise ValueError('Invalid packet ID')
        return check_manifest(json.loads(_replica_read(self.manifests / (packet.upper() + '.json'))))

    def ids(self):
        return sorted(path.stem for path in self.manifests.glob('*.json') if HASH_RE.fullmatch(path.stem.lower()))

    def seed(self, raw, peers, copies=2, opener=None):
        """Create metadata and locally assigned chunks from a validated packet."""
        verify_signed_packet(raw, address(raw), opener=opener)
        manifest = make_manifest(raw, peers, copies)
        self.register(manifest)
        if self.role == 'data':
            for index, digest in enumerate(manifest['chunks']):
                if self.identity in manifest['holders'][index]:
                    self.put_chunk(digest, raw[index * CHUNK_BYTES:(index + 1) * CHUNK_BYTES])
        return manifest

    def assemble(self, packet, fetch=None, opener=None):
        manifest = self.manifest(packet)
        pieces = []
        for digest, holders in zip(manifest['chunks'], manifest['holders']):
            try:
                part = self.get_chunk(digest)
            except (FileNotFoundError, ValueError):
                if fetch is None:
                    raise FileNotFoundError('Missing verified replica: ' + digest)
                part = None
                for holder in holders:
                    try:
                        candidate = fetch(holder, digest)
                        if address(candidate) == digest.upper():
                            part = candidate; break
                    except (OSError, ValueError, KeyError):
                        continue
                if part is None:
                    raise FileNotFoundError('No valid replica available: ' + digest)
            pieces.append(part)
        raw = b''.join(pieces)
        if len(raw) != manifest['length'] or address(raw) != packet.upper():
            raise ValueError('Reconstructed packet does not match manifest')
        verify_signed_packet(raw, packet, opener=opener)
        return raw

    def scrub(self, fetch=None):
        """Periodic repair of locally assigned chunks. Never trust fetched bytes unchecked."""
        report = dict(checked=0, repaired=0, missing=0, corrupt=0)
        for packet in self.ids():
            manifest = self.manifest(packet)
            for digest, holders in zip(manifest['chunks'], manifest['holders']):
                if self.role != 'data' or self.identity not in holders:
                    continue
                report['checked'] += 1
                try:
                    self.get_chunk(digest)
                    continue
                except FileNotFoundError:
                    report['missing'] += 1
                except ValueError:
                    report['corrupt'] += 1
                if fetch is None:
                    continue
                for holder in holders:
                    if holder == self.identity:
                        continue
                    try:
                        data = fetch(holder, digest)
                        self.put_chunk(digest, data)
                        report['repaired'] += 1
                        break
                    except (OSError, ValueError, KeyError):
                        continue
        return report


class ReplicaManager:
    """Periodic private-RPC placement, inventory exchange and best-effort repair.

    Peer list is explicitly pinned by certificate. No inferred trust from a URL.
    """
    def __init__(self, packets):
        from cryptography import x509
        from private_network import fingerprint
        self.packets = packets
        self.scope = packets.config['environment']
        if not isinstance(self.scope,str) or not re.fullmatch('[A-Za-z0-9_-]{1,128}',self.scope):
            raise ValueError('Invalid replica scope')
        self.role = packets.config.get('redundancy_role', 'full')
        if self.role not in ('full', 'shard', 'metadata'):
            raise ValueError('Invalid redundancy role')
        self.store = ReplicaStore(packets.directory.parent / 'replicas' / self.scope,
                                  packets.identity, 'metadata' if self.role == 'metadata' else 'data')
        self.nodes = {}
        self._cursor = 0
        self._acknowledged = {}
        self._verification_cursor = 0
        for item in packets.config.get('redundancy_nodes', []):
            if not isinstance(item, dict) or set(item) != {'identity', 'endpoint', 'certificate', 'role'}:
                raise ValueError('Invalid pinned redundancy peer')
            if item['role'] not in ('full', 'shard', 'metadata') or not item['endpoint'].startswith(('http://', 'https://')):
                raise ValueError('Replica RPC requires HTTP(S) and an explicit role')
            cert_path = Path(item['certificate'])
            if not cert_path.is_absolute():cert_path = packets.cert_path.parent / cert_path
            cert = x509.load_pem_x509_certificate(cert_path.read_bytes())
            if fingerprint(cert) != item['identity'] or item['identity'] not in packets.config.get('members', {}):
                raise ValueError('Replica peer is not pinned in membership')
            if item['identity'] == packets.identity:
                raise ValueError('Do not list the local identity as a remote replica peer')
            self.nodes[item['identity']] = dict(**item, cert=cert)

    def _call(self, peer, path, body=None):
        from private_network import PrivateRPC
        entry = self.nodes[peer]
        return PrivateRPC(entry['endpoint'], self.packets.key, self.packets.cert, entry['cert']).call(
            self.scope, '/replicas/' + path, body, timeout=10)

    def _fetch(self, peer, digest):
        return __import__('base64').b64decode(self._call(peer,'chunk',dict(hash=digest))['data'],validate=True)

    def cycle(self, max_new=16):
        """Run from a timer; no whole-chain checks in the download hot path."""
        from packet_files import packets as stored_packets
        report = dict(published=0, imported=0, errors=0)
        roster = [self.packets.identity] if self.role != 'metadata' else []
        roster += [identity for identity, node in self.nodes.items() if node['role'] != 'metadata']
        if self.role == 'full' and roster:
            local_packets = list(stored_packets(self.packets.directory))
            batch = (local_packets[self._cursor:self._cursor+max_new] or local_packets[:max_new])
            self._cursor = (self._cursor + len(batch)) % len(local_packets) if local_packets else 0
            for path, raw in batch:
                try:
                    manifest = self.store.seed(raw, roster, opener=self.packets.private.open_packet if self.packets.private else None)
                    for identity, node in self.nodes.items():
                        if time.monotonic()-self._acknowledged.get((identity,manifest['packet']),float('-inf')) < 600:continue
                        try:
                            self._call(identity,'manifest-put',dict(manifest=manifest))
                            if node['role'] != 'metadata':
                                for index, digest in enumerate(manifest['chunks']):
                                    if identity in manifest['holders'][index]:
                                        part=raw[index*CHUNK_BYTES:(index+1)*CHUNK_BYTES]
                                        self._call(identity,'chunk-put',dict(hash=digest,data=__import__('base64').b64encode(part).decode()))
                            self._acknowledged[(identity,manifest['packet'])] = time.monotonic()
                        except (OSError, ValueError, KeyError):
                            report['errors'] += 1
                    report['published'] += 1
                except (OSError, ValueError, KeyError):
                    report['errors'] += 1
        for identity in self.nodes:
            try:
                for packet in self._call(identity,'list')['packets'][:1000]:
                    if packet in self.store.ids():continue
                    self.store.register(self._call(identity,'manifest',dict(packet=packet))['manifest'])
                    report['imported'] += 1
            except (OSError, ValueError, KeyError):
                report['errors'] += 1
        report.update(self.store.scrub(self._fetch if self.nodes else None))
        report['repaired_packets'] = 0
        if self.role == 'full':
            from chain_index import ChainIndex
            for packet in self.store.ids():
                path = self.packets.directory / packet
                try:
                    if path.is_file() and address(path.read_bytes()) == packet:
                        continue
                    restored = self.store.assemble(packet,self._fetch if self.nodes else None,
                                                   opener=self.packets.private.open_packet if self.packets.private else None)
                    self.store._atomic(path,restored)
                    ChainIndex(self.packets.directory).accept(restored,packet,
                        self.packets.private.open_packet if self.packets.private else None)
                    report['repaired_packets'] += 1
                except (OSError,ValueError,KeyError,PermissionError):
                    report['errors'] += 1
        if self.role == 'metadata' and self.nodes:
            # Metadata verifiers sample remote replicas without persisting payloads.
            commitments = [(digest, holders) for packet in self.store.ids()
                           for digest, holders in zip(self.store.manifest(packet)['chunks'],
                                                      self.store.manifest(packet)['holders'])]
            if commitments:
                sample = (commitments[self._verification_cursor:self._verification_cursor + 32]
                          or commitments[:32])
                self._verification_cursor = (self._verification_cursor + len(sample)) % len(commitments)
                report['verified_remotely'] = 0
                for digest, holders in sample:
                    for peer in holders:
                        if peer not in self.nodes:continue
                        try:
                            if address(self._fetch(peer,digest)) == digest.upper():
                                report['verified_remotely'] += 1
                                break
                        except (OSError,ValueError,KeyError):continue
                report['unavailable_remotely'] = len(sample) - report['verified_remotely']
        return report
