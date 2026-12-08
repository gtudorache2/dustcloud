"""Proof-of-possession network enrollment. Client private keys never cross the wire."""
import base64
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import re
import threading
import time

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
import protocol_crypto as hpcrypto
from peer_packets import canonical, fingerprint


def public_pem(cert):
    return cert.public_bytes(serialization.Encoding.PEM).decode()


def verify_request(request):
    body = request['body']
    if set(body) != {'version', 'id', 'name', 'certificate', 'timestamp'} or body['version'] != 1:
        raise ValueError('Invalid enrollment schema')
    if not isinstance(body['id'], str) or not re.fullmatch('[a-f0-9]{32}', body['id']):
        raise ValueError('Invalid network request ID')
    if not isinstance(body['name'], str) or not re.fullmatch('[a-z][a-z0-9_-]{0,47}', body['name']):
        raise ValueError('Invalid network name')
    if type(body['timestamp']) is not int or abs(time.time() - body['timestamp']) > 300:
        raise ValueError('Enrollment request expired; check system clocks')
    pem = body['certificate']
    if not isinstance(pem, str) or len(pem) > 16384 or 'PRIVATE KEY' in pem:
        raise ValueError('Provide only a public certificate')
    cert = x509.load_pem_x509_certificate(pem.encode())
    public = cert.public_key()
    if not isinstance(public, ec.EllipticCurvePublicKey) or not isinstance(public.curve, ec.SECP256R1):
        raise ValueError('A P-256 owner key is required')
    now = datetime.now(timezone.utc)
    if not cert.not_valid_before_utc <= now <= cert.not_valid_after_utc:
        raise ValueError('Owner certificate expired or not yet valid')
    hpcrypto.verify(public,base64.b64decode(request['signature'], validate=True), canonical(body))
    return body, cert


class NetworkAuthority:
    def __init__(self, path, packets, port, transport='udp', public_peer=None):
        self.path = Path(path)
        self.packets = packets
        self.port = port
        self.transport = transport
        self.public_peer = public_peer
        self.lock = threading.RLock()
        if self.path.exists():
            from private_network import read_private
            self.records = read_private(self.path, packets.key, 'authority-registry')
        else:
            self.records = {}

    def accepts(self, environment):
        with self.lock:
            return any(record['receipt']['body']['environment'] == environment for record in self.records.values())

    def create(self, request):
        body, cert = verify_request(request)
        with self.lock:
            existing = self.records.get(body['id'])
            if existing:
                if existing['requester'] != fingerprint(cert):
                    raise ValueError('Network request ID already belongs to another certificate')
                return existing['receipt']
            if len(self.records) >= 128:
                raise ValueError('This peer has reached its 128-network enrollment limit')
            now = datetime.now(timezone.utc)
            authority = self.packets.cert
            if not authority.not_valid_before_utc <= now <= authority.not_valid_after_utc:
                raise ValueError('Peer signing certificate expired or not yet valid')
            environment = body['name'] + '-' + body['id']
            issued = (x509.CertificateBuilder()
                      .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, environment)]))
                      .issuer_name(authority.subject).public_key(cert.public_key())
                      .serial_number(x509.random_serial_number()).not_valid_before(now - timedelta(minutes=1))
                      .not_valid_after(min(now + timedelta(days=365), authority.not_valid_after_utc))
                      .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
                      .sign(self.packets.key, hashes.SHA256()))
            receipt_body = dict(version=1, id=body['id'], environment=environment,
                                owner=fingerprint(issued), certificate=public_pem(issued),
                                peer=fingerprint(authority), peer_certificate=public_pem(authority),
                                transport=self.transport, port=self.port,
                                peers=[self.public_peer] if self.public_peer else [])
            receipt = dict(body=receipt_body, signature=base64.b64encode(
                hpcrypto.sign(self.packets.key,canonical(receipt_body))).decode())
            records = dict(self.records)
            records[body['id']] = dict(requester=fingerprint(cert), receipt=receipt)
            from peer import save_config
            from private_network import seal
            save_config(self.path, seal(records, [self.packets.cert], 'authority-registry', self.packets.key, self.packets.cert, context='authority-file'))
            self.records = records
            return receipt


def verify_receipt(receipt, expected_peer, request_id, public_key):
    body = receipt['body']
    authority = x509.load_pem_x509_certificate(body['peer_certificate'].encode())
    now = datetime.now(timezone.utc)
    if not authority.not_valid_before_utc <= now <= authority.not_valid_after_utc:
        raise ValueError('Peer certificate is outside its validity period')
    if fingerprint(authority) != expected_peer.lower() or body['peer'] != expected_peer.lower():
        raise ValueError('Peer certificate fingerprint does not match the expected peer')
    hpcrypto.verify(authority.public_key(),base64.b64decode(receipt['signature'], validate=True),canonical(body))
    cert = x509.load_pem_x509_certificate(body['certificate'].encode())
    authority.public_key().verify(cert.signature, cert.tbs_certificate_bytes, ec.ECDSA(cert.signature_hash_algorithm))
    if (body['version'] != 1 or body['id'] != request_id or fingerprint(cert) != body['owner'] or
            cert.public_key().public_numbers() != public_key.public_numbers()):
        raise ValueError('Enrollment receipt does not match this client request/key')
    now = datetime.now(timezone.utc)
    if not cert.not_valid_before_utc <= now <= cert.not_valid_after_utc:
        raise ValueError('Issued certificate is outside its validity period')
    return body, cert
