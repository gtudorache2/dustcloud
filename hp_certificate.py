"""Pinned HPHash certificates. These are signed JSON, NOT X.509/TLS certificates.

An embedded issuer proves possession only; authorization still requires a pin
or a receipt verified against a pinned authority. No legacy certificate parsing.
"""
import base64
import json
from datetime import datetime, timezone
from cryptography import x509 as _x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
import protocol_crypto
from protocol_hash import digest

Name = _x509.Name
NameAttribute = _x509.NameAttribute
BasicConstraints = _x509.BasicConstraints
random_serial_number = _x509.random_serial_number
FORMAT = 'hp-certificate-crossmix8-v1'
BEGIN = b'-----BEGIN HP CERTIFICATE-----'
END = b'-----END HP CERTIFICATE-----'

from libraries.core.serialization import canonical

def _pem(public):
    return base64.b64encode(public.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)).decode()

def _name(name):
    return [[a.oid.dotted_string, a.value] for a in name]

def _decode_name(value):
    if not isinstance(value, list) or not 1 <= len(value) <= 32:
        raise ValueError('Invalid certificate name')
    return Name([NameAttribute(_x509.ObjectIdentifier(oid), text) for oid, text in value])

class Certificate:
    def __init__(self, envelope):
        if set(envelope) != {'body', 'signature'}:
            raise ValueError('Invalid certificate envelope')
        body = envelope['body']
        expected = {'format','suite','subject','issuer','public','issuer_public','serial','before','after','ca'}
        if set(body) != expected or body['format'] != FORMAT or body['suite'] != protocol_crypto.SUITE:
            raise ValueError('Wrong certificate suite')
        if type(body['serial']) is not int or not 0 < body['serial'] < 2**159:
            raise ValueError('Invalid certificate serial')
        if type(body['before']) is not int or type(body['after']) is not int or body['after'] <= body['before'] or type(body['ca']) is not bool:
            raise ValueError('Invalid certificate validity')
        self.subject = _decode_name(body['subject']); self.issuer = _decode_name(body['issuer'])
        self._public = serialization.load_der_public_key(base64.b64decode(body['public'], validate=True))
        self.issuer_public = serialization.load_der_public_key(base64.b64decode(body['issuer_public'], validate=True))
        protocol_crypto._public(self._public); protocol_crypto._public(self.issuer_public)
        self.tbs_certificate_bytes = canonical(body)
        self.signature = base64.b64decode(envelope['signature'], validate=True)
        protocol_crypto.verify(self.issuer_public, self.signature, b'hp-certificate\0' + self.tbs_certificate_bytes)
        self.not_valid_before_utc = datetime.fromtimestamp(body['before'], timezone.utc)
        self.not_valid_after_utc = datetime.fromtimestamp(body['after'], timezone.utc)
        self.serial_number = body['serial']
        self._envelope = envelope
    def public_key(self):
        return self._public
    def fingerprint(self):
        # Stable identity independent of randomized ECDSA signature encoding.
        return digest(b'hp-certificate-id\0' + self.tbs_certificate_bytes)
    def public_bytes(self, encoding):
        if encoding != serialization.Encoding.PEM:
            raise ValueError('HP certificates have a custom PEM format, not X.509 DER')
        encoded = base64.b64encode(canonical(self._envelope))
        return BEGIN + b'\n' + b'\n'.join(encoded[i:i+64] for i in range(0,len(encoded),64)) + b'\n' + END + b'\n'

def load_pem_x509_certificate(raw):
    """Compatibility spelling for application callers; accepts HP format only."""
    if not isinstance(raw, bytes) or len(raw) > 16384:
        raise ValueError('Invalid HP certificate size')
    lines = raw.strip().splitlines()
    if len(lines) < 3 or lines[0] != BEGIN or lines[-1] != END:
        raise ValueError('HP certificate required; migrate/re-enroll the old SHA identity')
    decoded = base64.b64decode(b''.join(lines[1:-1]), validate=True)
    value = json.loads(decoded)
    if decoded != canonical(value):
        raise ValueError('Non-canonical HP certificate')
    return Certificate(value)

class CertificateBuilder:
    def __init__(self):
        self.values = {'format': FORMAT, 'suite': protocol_crypto.SUITE, 'ca': False}
    def subject_name(self, name): self.values['subject'] = _name(name); return self
    def issuer_name(self, name): self.values['issuer'] = _name(name); return self
    def public_key(self, public): self.values['public'] = _pem(protocol_crypto._public(public)); return self
    def serial_number(self, number): self.values['serial'] = number; return self
    def not_valid_before(self, value): self.values['before'] = int(value.timestamp()); return self
    def not_valid_after(self, value): self.values['after'] = int(value.timestamp()); return self
    def add_extension(self, extension, critical):
        if not isinstance(extension, BasicConstraints):
            raise ValueError('HP certificates support only the basic CA constraint')
        self.values['ca'] = extension.ca
        return self
    def sign(self, key):
        body = dict(self.values, issuer_public=_pem(key.public_key()))
        signature = protocol_crypto.sign(key, b'hp-certificate\0' + canonical(body))
        return Certificate(dict(body=body, signature=base64.b64encode(signature).decode()))

def verify_issued(cert, authority):
    if cert.issuer != authority.subject or cert.issuer_public.public_numbers() != authority.public_key().public_numbers():
        raise ValueError('Certificate issuer is not the pinned authority')
    protocol_crypto.verify(authority.public_key(), cert.signature, b'hp-certificate\0' + cert.tbs_certificate_bytes)
