# Fresh-start HPHash-512 AVX2 migration

This build uses the experimental HPHash-512 CrossMix AVX2 implementation for
application content addressing and commitments (block links, settlement IDs,
packet names, job budgets, output blocks, filesystem checksums and revision
tokens). Its default backend is `avx2` and fails closed if the required native
Linux x86-64 AVX2/GCC environment is absent. Set `HPHASH_BACKEND=python` only
when explicitly testing reference behavior; it computes the same CrossMix.

Hash identifiers are now 128 hexadecimal characters. Peer packet inventory
pages and chunk sizes were reduced accordingly. Old SHA-named packet stores,
blockchains, settlement ledgers, and client commitments are **not wire-compatible**.
Start from empty peer/client state and enroll new peers.

Standard cryptographic primitives have **not** been replaced: X.509/TLS,
and SHA-256 X.509 certificate issuance/fingerprints remain necessary for
existing transport interoperability. Application packets now carry a separate
HPHash-signed, self-issued application certificate, bound to the already pinned
X.509 public key; peers check its validity and HPHash-signed packet contents.
Wallets, settlement votes, private frames, and enrollment receipts are signed
using ECDSA over the HPHash-512 CrossMix digest, and application ECDH key
derivation and message tags use the experimental HPHash suite. The ECDSA
`Prehashed(SHA512)` descriptor in `protocol_crypto.py` communicates the
64-byte digest size to OpenSSL; it does not itself compute SHA-512.
Legacy SHA migration utilities and SHA benchmarks are retained. The build
does **not** modify the standard TLS handshake or the signature algorithm of
its X.509 transport certificates.

**Security warning:** HPHash is experimental and has not received independent
cryptanalysis. Its 512-bit digest length is not a security-strength guarantee.
Do not rely on this build for production financial settlement without auditing
the protocol changes, testing all peer/client workflows, and evaluating the
underlying hash function.
