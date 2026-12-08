"""Standard SHA-256: native CPU, or optional CuPy batch/hybrid validation."""
from concurrent.futures import ThreadPoolExecutor
import hashlib
import os
import threading

_gpu = None
_gpu_lock = threading.Lock()

KERNEL = r'''
extern "C" __global__ void sha256_batch(const unsigned char* data,
 const unsigned long long* offsets, const unsigned long long* lengths,
 unsigned char* output, int count) {
 int i=blockDim.x*blockIdx.x+threadIdx.x; if(i>=count)return;
 const unsigned int K[64]={
 0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
 0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
 0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
 0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
 0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
 0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
 0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
 0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2};
 unsigned int H[8]={0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19};
 #define R(x,n) (((x)>>(n))|((x)<<(32-(n))))
 for(unsigned long long p=0;p<lengths[i];p+=64){
  unsigned int w[64];
  for(int t=0;t<16;t++){unsigned long long j=offsets[i]+p+4*t;
   w[t]=((unsigned int)data[j]<<24)|((unsigned int)data[j+1]<<16)|((unsigned int)data[j+2]<<8)|data[j+3];}
  for(int t=16;t<64;t++){unsigned int x=w[t-15],y=w[t-2];
   w[t]=w[t-16]+(R(x,7)^R(x,18)^(x>>3))+w[t-7]+(R(y,17)^R(y,19)^(y>>10));}
  unsigned int a=H[0],b=H[1],c=H[2],d=H[3],e=H[4],f=H[5],g=H[6],h=H[7];
  for(int t=0;t<64;t++){unsigned int t1=h+(R(e,6)^R(e,11)^R(e,25))+((e&f)^((~e)&g))+K[t]+w[t];
   unsigned int t2=(R(a,2)^R(a,13)^R(a,22))+((a&b)^(a&c)^(b&c));
   h=g;g=f;f=e;e=d+t1;d=c;c=b;b=a;a=t1+t2;}
  H[0]+=a;H[1]+=b;H[2]+=c;H[3]+=d;H[4]+=e;H[5]+=f;H[6]+=g;H[7]+=h;
 }
 for(int t=0;t<8;t++)for(int j=0;j<4;j++)output[i*32+t*4+j]=(H[t]>>(24-j*8))&255;
 #undef R
}
'''


class GPU:
    def __init__(self):
        import cupy as cp
        import numpy as np
        if cp.cuda.runtime.getDeviceCount() < 1:
            raise RuntimeError('No CUDA device')
        self.cp, self.np = cp, np
        self.kernel = cp.RawKernel(KERNEL, 'sha256_batch')
        vectors = [b'', b'abc', *[b'a' * n for n in (55, 56, 63, 64, 65, 1000)]]
        if self.hashes(vectors) != [hashlib.sha256(v).hexdigest() for v in vectors]:
            raise RuntimeError('GPU SHA-256 self-test failed')

    def hashes(self, values):
        if not values:
            return []
        offsets, lengths, parts = [], [], []
        size = 0
        for value in values:
            padded = value + b'\x80' + b'\0' * ((55 - len(value)) % 64) + (len(value) * 8).to_bytes(8, 'big')
            offsets.append(size); lengths.append(len(padded)); parts.append(padded)
            size += len(padded)
        cp, np = self.cp, self.np
        data = cp.asarray(np.frombuffer(b''.join(parts), dtype=np.uint8))
        output = cp.empty((len(values), 32), dtype=cp.uint8)
        self.kernel(((len(values) + 63) // 64,), (64,),
                    (data, cp.asarray(np.array(offsets, dtype=np.uint64)),
                     cp.asarray(np.array(lengths, dtype=np.uint64)), output, np.int32(len(values))))
        return [row.tobytes().hex() for row in cp.asnumpy(output)]


def cpu_hashes(values):
    total = sum(map(len, values))
    if not values or total < 32 * 1024 * 1024 or total // len(values) < 256 * 1024:
        return [hashlib.sha256(value).hexdigest() for value in values]
    with ThreadPoolExecutor(max_workers=min(4, os.cpu_count() or 1)) as pool:
        return list(pool.map(lambda value: hashlib.sha256(value).hexdigest(), values))


def sha256_many(values, backend='cpu'):
    values = list(values)
    if backend not in ('cpu', 'gpu', 'hybrid', 'auto'):
        raise ValueError('Hash backend must be cpu, gpu, hybrid, or auto')
    if backend == 'cpu' or not values or (backend == 'auto' and (len(values) < 256 or sum(map(len, values)) < 1024 * 1024)):
        return cpu_hashes(values), 'cpu'
    global _gpu
    try:
        with _gpu_lock:
            if _gpu is None:
                _gpu = GPU()
        if backend == 'gpu':
            return _gpu.hashes(values), 'gpu'
        split = max(1, len(values) // 4)
        with ThreadPoolExecutor(max_workers=1) as pool:
            cpu = pool.submit(cpu_hashes, values[:split])
            gpu = _gpu.hashes(values[split:])
            return cpu.result() + gpu, 'hybrid'
    except Exception:
        if backend == 'gpu':
            raise
        return cpu_hashes(values), 'cpu-fallback'
