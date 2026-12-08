"""Experimental HPHash protocol suite; deliberately incompatible with SHA peers.

ECDSA remains P-256. OpenSSL receives an already computed HPHash digest.
SHA512 below is ONLY the 64-byte Prehashed API descriptor: no SHA is computed.
It does not describe the wire signature, which is ECDSA-P256-HPHash512.
HMAC and extract/expand use HPHash directly, not OpenSSL's SHA-based HKDF.
"""
import hmac
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, utils
from protocol_hash import digest, Hash, ALGORITHM

SUITE = 'hp-crossmix8-p256-aesgcm-v1'
DOMAIN = (SUITE + '\0').encode()

def _public(key):
    if not isinstance(key, ec.EllipticCurvePublicKey) or not isinstance(key.curve, ec.SECP256R1):
        raise ValueError('Protocol requires P-256 keys')
    return key

def sign(key, data):
    _public(key.public_key())
    return key.sign(digest(DOMAIN + bytes(data)), ec.ECDSA(utils.Prehashed(hashes.SHA512())))

def verify(key, signature, data):
    _public(key).verify(signature, digest(DOMAIN + bytes(data)), ec.ECDSA(utils.Prehashed(hashes.SHA512())))

def mac(key, data):
    return hmac.new(key, data, Hash).digest()

def derive(shared, *, length=32, salt=None, info=b''):
    if type(length) is not int or not 1 <= length <= 255 * 64:
        raise ValueError('Invalid derived-key length')
    prk = mac(bytes(64) if salt is None else salt, shared)
    output = bytearray(); previous = b''
    for i in range(1, (length + 63) // 64 + 1):
        previous = mac(prk, previous + DOMAIN + info + bytes([i]))
        output.extend(previous)
    return bytes(output[:length])

class HKDF:
    def __init__(self, *, length, salt, info):
        self.length, self.salt, self.info = length, salt, info
    def derive(self, shared):
        return derive(shared, length=self.length, salt=self.salt, info=self.info)
