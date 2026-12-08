"""Final HPHash-512 CrossMix, with explicitly selected portable/native backends.

The portable implementation is the supplied reference, not another algorithm.
No startup tests or benchmarks are run. HPHash is experimental.
"""
import os
from vendor.hphash512_crossmix.hphash512_python import hp512_cross8

ALGORITHM = 'hphash512-crossmix8-v1'
HEX_SIZE = 128
ZERO = '0' * HEX_SIZE

def digest(data):
    data = bytes(data)
    backend = os.environ.get('HPHASH_BACKEND', 'avx2')
    if backend == 'python':
        return hp512_cross8(data)
    if backend == 'avx2':
        from vendor.hphash512_crossmix.hphash512_avx2 import hphash512
        return hphash512(data)
    raise ValueError('HPHASH_BACKEND must be python or avx2')

def hexdigest(data):
    return digest(data).hex()

class Hash:
    name = ALGORITHM
    digest_size = 64
    block_size = 64
    def __init__(self, data=b''):
        self._data = bytearray(data)
    def update(self, data):
        self._data.extend(data)
    def digest(self):
        return digest(self._data)
    def hexdigest(self):
        return self.digest().hex()
    def copy(self):
        return Hash(self._data)
