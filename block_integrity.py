"""Signed SHA-256 block links and independently verifiable validation reports."""
import base64
from contextlib import contextmanager
from datetime import datetime, timezone
import hashlib
from protocol_hash import hexdigest as hp_hexdigest, ZERO, HEX_SIZE
import json
import os
from pathlib import Path
import re
import sys
import threading
import time
import uuid

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
import protocol_crypto as hpcrypto

DOMAIN = b'hole-database-block-v2\x00'
_locks = {}
_locks_lock = threading.Lock()


class MalformedData(ValueError):
    """Objective invalid bytes/protocol; not a timeout or missing ancestor."""


from libraries.core.serialization import canonical


def hash_input(body):
    content = {key: value for key, value in body.items() if key != 'block_hash'}
    return DOMAIN + bytes.fromhex(body['header']['chain']['previous']) + canonical(content)


def block_hash(body):
    return hp_hexdigest(hash_input(body))


def validate_packet(raw, filename=None, computed_digest=None):
    try:
        if len(raw) > 6 * 1024 * 1024:
            raise ValueError('Packet size')
        if filename is not None and hp_hexdigest(raw).upper() != filename.upper():
            raise ValueError('Content address mismatch')
        packet = json.loads(raw)
        body = packet['body']
        header = body['header']
        if type(header['version']) is not int or header['version'] not in (1, 2, 3):
            raise ValueError('Unsupported packet version')
        if header['version'] == 3:
            from private_network import validate_frame
            validate_frame(packet)
            return None
        if header['version'] == 1:
            if 'chain' in header or 'block_hash' in body:
                raise ValueError('Chained packet cannot downgrade its version')
            return None  # Historical opaque packet; not claimed as a validated block.
        if header['kind'] != 'database':
            raise ValueError('Version 2 requires a database block')
        chain = header['chain']
        if set(chain) != {'writer', 'sequence', 'previous'}:
            raise ValueError('Invalid chain fields')
        if not isinstance(chain['writer'], str) or not re.fullmatch('[a-f0-9]{32}', chain['writer']):
            raise ValueError('Invalid writer')
        if type(chain['sequence']) is not int or not 1 <= chain['sequence'] <= 2**63 - 1:
            raise ValueError('Invalid sequence')
        if not isinstance(chain['previous'], str) or not re.fullmatch('[a-f0-9]{128}', chain['previous']):
            raise ValueError('Invalid predecessor hash')
        if (chain['sequence'] == 1) != (chain['previous'] == ZERO):
            raise ValueError('Invalid genesis link')
        if not isinstance(body['block_hash'], str) or body['block_hash'] != (computed_digest if computed_digest is not None else block_hash(body)):
            raise ValueError('Block HPHash-512 mismatch')
        for key in ('sender', 'recipient'):
            if not isinstance(header[key], str) or not re.fullmatch('[a-f0-9]{64}', header[key]):
                raise ValueError('Invalid identity')
        if not isinstance(header['environment'], str) or not 1 <= len(header['environment']) <= 128:
            raise ValueError('Invalid environment')
        if not isinstance(header['id'], str) or not re.fullmatch('[a-f0-9]{32}', header['id']):
            raise ValueError('Invalid event ID')
        if type(header['timestamp']) is not int or header['timestamp'] < 0:
            raise ValueError('Invalid block timestamp')
        cert = x509.load_pem_x509_certificate(body['certificate'].encode())
        public = cert.public_key()
        if not isinstance(public, ec.EllipticCurvePublicKey) or not isinstance(public.curve, ec.SECP256R1):
            raise ValueError('Invalid block key')
        if cert.fingerprint(hashes.SHA256()).hex() != header['sender']:
            raise ValueError('Block certificate fingerprint mismatch')
        from hp_certificate import load_pem_x509_certificate as load_hp_certificate
        hp_cert = load_hp_certificate(packet['hp_certificate'].encode())
        if hp_cert.public_key().public_numbers() != public.public_numbers():
            raise ValueError('HPHash certificate does not match the pinned transport key')
        now = datetime.now(timezone.utc)
        if not hp_cert.not_valid_before_utc <= now <= hp_cert.not_valid_after_utc:
            raise ValueError('HPHash certificate is outside its validity period')
        hpcrypto.verify(hp_cert.public_key(), base64.b64decode(packet['signature'], validate=True), canonical(body))
        if len(base64.b64decode(body['nonce'], validate=True)) != 12 or len(base64.b64decode(body['data'], validate=True)) < 16:
            raise ValueError('Invalid ciphertext framing')
        from cryptography.hazmat.primitives.serialization import load_der_public_key
        ephemeral = load_der_public_key(base64.b64decode(body['ephemeral'], validate=True))
        if not isinstance(ephemeral, ec.EllipticCurvePublicKey) or not isinstance(ephemeral.curve, ec.SECP256R1):
            raise ValueError('Invalid ephemeral key')
        return dict(hash=body['block_hash'], previous=chain['previous'], sequence=chain['sequence'],
                    channel=(header['environment'], header['sender'], header['recipient'], chain['writer']),
                    header=header, packet=packet)
    except MalformedData:
        raise
    except Exception as error:
        raise MalformedData(str(error) or 'Invalid block signature or envelope') from error


def scan_store(directory, opener=None):
    blocks, files, errors, legacy, opaque = {}, {}, {}, 0, 0
    pending, inputs, input_names = [], [], []
    from packet_files import packets as packet_files
    for path,raw in packet_files(directory):
        try:
            expected_name = path.name
            try:
                outer = json.loads(raw)
                if outer['body']['header']['version'] == 3:
                    validate_packet(raw, path.name)
                    if opener is None:
                        opaque += 1; continue
                    raw = canonical(opener(outer)); expected_name = None
                elif opener is not None:
                    legacy += 1; continue
            except PermissionError:
                opaque += 1; continue
            pending.append((path, raw, expected_name))
            try:
                body = json.loads(raw)['body']
                if body['header']['version'] == 2:
                    inputs.append(hash_input(body)); input_names.append(path.name)
            except (ValueError, KeyError, TypeError):
                pass
        except (OSError, ValueError, KeyError, TypeError) as error:
            errors[path.name.upper()] = str(error)
    digests, backend = [hp_hexdigest(value) for value in inputs], 'hphash512-avx2'
    computed = dict(zip(input_names, digests))
    for path, raw, expected_name in pending:
        try:
            block = validate_packet(raw, expected_name, computed.get(path.name))
            if block is None:
                legacy += 1
                continue
            blocks[block['hash']] = block
            files[path.name.upper()] = block['hash']
        except (OSError, ValueError) as error:
            errors[path.name.upper()] = str(error)
    siblings = {}
    for digest, block in blocks.items():
        siblings.setdefault((block['channel'], block['previous']), set()).add(digest)
    states = {}
    for digest, block in sorted(blocks.items(), key=lambda item: item[1]['sequence']):
        parent = blocks.get(block['previous'])
        if len(siblings[(block['channel'], block['previous'])]) > 1:
            state = 'fork'
        elif block['previous'] == ZERO:
            state = 'valid'
        elif parent is None:
            state = 'missing_parent'
        elif (parent['channel'] != block['channel'] or parent['sequence'] + 1 != block['sequence'] or
              parent['header']['timestamp'] >= block['header']['timestamp']):
            state = 'invalid_parent'
        else:
            parent_state = states.get(block['previous'], 'invalid_parent')
            state = 'valid' if parent_state == 'valid' else ('missing_parent' if parent_state == 'missing_parent' else 'invalid_parent')
        states[digest] = state
    return dict(blocks=blocks, files=files, errors=errors, states=states, legacy=legacy, opaque=opaque, hash_backend=backend)


def audit(directory, opener=None):
    view = scan_store(directory, opener)
    counts = {}
    for state in view['states'].values():
        counts[state] = counts.get(state, 0) + 1
    parents = {block['previous'] for block in view['blocks'].values()}
    return dict(algorithm='hphash512-crossmix8-v1', hash_backend=view['hash_backend'], blocks=len(view['blocks']), states=counts,
                malformed=len(view['errors']), legacy_packets=view['legacy'], opaque_packets=view['opaque'],
                errors=dict(list(view['errors'].items())[:20]),
                heads=[digest for digest in view['blocks'] if view['states'][digest] == 'valid' and
                       digest not in parents][:64])


def check_advertised_links(directory, names):
    """Penalize only ancestry contradictions backed by actual signed blocks."""
    view = scan_store(directory)
    advertised = {view['files'][name.upper()] for name in names if name.upper() in view['files']}
    siblings = {}
    for digest in advertised:
        block = view['blocks'][digest]
        parent = view['blocks'].get(block['previous'])
        if parent and (parent['channel'] != block['channel'] or parent['sequence'] + 1 != block['sequence'] or
                       parent['header']['timestamp'] >= block['header']['timestamp']):
            raise MalformedData('Peer advertised a signed block with contradictory ancestry')
        key = (block['channel'], block['previous'])
        siblings.setdefault(key, set()).add(digest)
        if len(siblings[key]) > 1:
            raise MalformedData('Peer advertised both sides of a signed writer fork')


@contextmanager
def writer_lock(directory):
    from libraries.storage.coordination import mutation_lock
    with mutation_lock(directory,'.block-writer.lock'):
        yield


def next_link(directory, environment, sender, recipient, opener=None):
    path = Path(directory) / '.block-writer.json'
    if path.exists():
        writer = json.loads(path.read_text())['writer']
    else:
        writer = uuid.uuid4().hex
        from libraries.storage.atomic import write_record
        write_record(path,dict(writer=writer))
    if not isinstance(writer, str) or not re.fullmatch('[a-f0-9]{32}', writer):
        raise ValueError('Invalid local block writer state')
    view = scan_store(directory, opener)
    channel = (environment, sender, recipient, writer)
    own = [block for block in view['blocks'].values() if block['channel'] == channel]
    if any(view['states'][block['hash']] != 'valid' for block in own):
        raise ValueError('Local writer chain is incomplete or forked; audit before writing')
    head = max(own, key=lambda block: block['sequence']) if own else None
    return dict(writer=writer, sequence=head['sequence'] + 1 if head else 1, previous=head['hash'] if head else ZERO,
                timestamp=max(time.time_ns(), head['header']['timestamp'] + 1 if head else 0))


def validation_report(directory, identifier, nonce, key, cert, opener=None):
    if not isinstance(identifier, str) or not re.fullmatch('[A-Fa-f0-9]{128}', identifier):
        raise ValueError('Expected a packet filename or SHA-256 block hash')
    if not isinstance(nonce, str) or not re.fullmatch('[a-f0-9]{32}', nonce):
        raise ValueError('Expected a fresh 32-hex nonce')
    view = scan_store(directory, opener)
    digest = view['files'].get(identifier.upper(), identifier)
    block = view['blocks'].get(digest)
    state = view['states'].get(digest, 'malformed' if identifier.upper() in view['errors'] else 'missing')
    body = dict(version=1, block=identifier, digest=digest if block else '', state=state,
                previous=block['previous'] if block else '', sequence=block['sequence'] if block else 0,
                nonce=nonce, checked_at=int(time.time()), peer=cert.fingerprint(hashes.SHA256()).hex())
    return dict(body=body, signature=base64.b64encode(hpcrypto.sign(key, canonical(body))).decode())


def verify_report(report, identifier, nonce, cert):
    body = report['body']
    if (body['version'] != 1 or body['block'] != identifier or body['nonce'] != nonce or
            body['peer'] != cert.fingerprint(hashes.SHA256()).hex() or
            type(body['checked_at']) is not int or abs(time.time() - body['checked_at']) > 60 or
            body['state'] not in {'valid', 'missing_parent', 'fork', 'invalid_parent', 'malformed', 'missing'}):
        raise MalformedData('Validation response identity, request, or freshness mismatch')
    now = datetime.now(timezone.utc)
    if not cert.not_valid_before_utc <= now <= cert.not_valid_after_utc:
        raise ValueError('Validator certificate expired or not yet valid')
    hpcrypto.verify(cert.public_key(), base64.b64decode(report['signature'], validate=True), canonical(body))
    return body


def ask_validation(endpoint, identifier, cert, scratch_directory=None, private_context=None, scope=None):
    nonce = uuid.uuid4().hex
    if endpoint.startswith('udp://'):
        from peer_udp import UDPNode, endpoint_address
        import tempfile
        import shutil
        base = Path(scratch_directory or tempfile.gettempdir()).resolve()
        directory = base / ('.validation-' + uuid.uuid4().hex)
        directory.mkdir()
        try:
            node = UDPNode(directory, private_context=private_context)
            try:
                report = node.request(endpoint_address(endpoint), 'validate', _scope=scope, block=identifier, nonce=nonce)
            finally:
                node.close()
        finally:
            if directory.resolve().parent != base:
                raise ValueError('Validation scratch directory escaped its parent')
            shutil.rmtree(directory)
    elif private_context is not None:
        from private_network import PrivateRPC
        report = PrivateRPC(endpoint, private_context.key, private_context.cert, cert).call(scope,'/validate',dict(block=identifier,nonce=nonce))
    else:
        import urllib.request
        from peer_transport import NoRedirect
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
        request = urllib.request.Request(endpoint.rstrip('/') + '/validate', data=canonical(dict(block=identifier, nonce=nonce)),
                                         headers={'Content-Type': 'application/json'}, method='POST')
        with opener.open(request, timeout=10) as response:
            raw = response.read(8193)
            if len(raw) > 8192:
                raise MalformedData('Validation response too large')
            report = json.loads(raw)
    return verify_report(report, identifier, nonce, cert)
