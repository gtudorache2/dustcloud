"""Permissionless distribution of signed, publicly readable block proposals.

This is a public replication lane, not a fork-choice or consensus protocol.
The existing encrypted private packet store remains private.
"""
import base64
import argparse
from datetime import datetime,timezone
import json
from pathlib import Path
import re
import time
import uuid

from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization, hashes
import protocol_crypto as crypto
from protocol_hash import hexdigest

from libraries.storage.block_packs import BLOCK_LIMIT, BATCH_BYTES, BATCH_COUNT, get_store, write

MAX_PUBLIC_BLOCK=BLOCK_LIMIT  # Entire signed envelope, including encryption/signature overhead.
HEX=re.compile('[A-F0-9]{128}')


from libraries.core.serialization import canonical


def store(directory):
    path=Path(directory).parent/'public-blocks'
    path.mkdir(parents=True,exist_ok=True)
    return path


def names(directory):
    return get_store(store(directory)).names()


def signed_block(network,data,key,cert):
    if not isinstance(network,str) or not 1<=len(network)<=128:raise ValueError('Invalid public network')
    from private_network import validate_frame
    validate_frame(data)  # Only encrypted envelopes may enter public storage.
    body=dict(version=1,network=network,issued_at=int(time.time()),id=uuid.uuid4().hex,
              certificate=cert.public_bytes(serialization.Encoding.PEM).decode(),data=data)
    signature=crypto.sign(key,b'public-block-request-v1\0'+canonical(body))
    result=canonical(dict(body=body,signature=base64.b64encode(signature).decode()))
    if len(result)>MAX_PUBLIC_BLOCK:raise ValueError('Public block too large')
    return result


def verify(raw,network,trust_members):
    if len(raw)>MAX_PUBLIC_BLOCK:raise ValueError('Public block too large')
    packet=json.loads(raw)
    if not isinstance(packet,dict) or set(packet)!={'body','signature'}:raise ValueError('Invalid public block envelope')
    if not isinstance(packet['signature'],str):raise ValueError('Invalid public block signature')
    body=packet['body']
    if (not isinstance(body,dict) or set(body)!={'version','network','issued_at','id','certificate','data'} or
            type(body['version']) is not int or body['version']!=1 or body['network']!=network or type(body['issued_at']) is not int or
            not isinstance(body['certificate'],str) or len(body['certificate'])>16384 or
            not isinstance(body['id'],str) or not re.fullmatch('[a-f0-9]{32}',body['id'])):
        raise ValueError('Invalid public block format')
    from private_network import validate_frame
    try:
        validate_frame(body['data'])
    except (ValueError,KeyError,TypeError,AttributeError,UnsupportedAlgorithm) as error:
        raise ValueError('Invalid encrypted public block payload') from error
    cert=x509.load_pem_x509_certificate(body['certificate'].encode())
    identity=cert.fingerprint(hashes.SHA256()).hex()
    member=trust_members.get(identity)
    if not member or member.get('revoked') or not {'database','block:create'}<=set(member.get('permissions',())):
        raise PermissionError('Untrusted block creation certificate')
    configured=x509.load_pem_x509_certificate(Path(member['certificate']).read_bytes())
    if configured.fingerprint(hashes.SHA256())!=cert.fingerprint(hashes.SHA256()):
        raise PermissionError('Certificate pin mismatch')
    now=datetime.now(timezone.utc)
    if not cert.not_valid_before_utc<=now<=cert.not_valid_after_utc:raise PermissionError('Client certificate expired')
    try:
        crypto.verify(cert.public_key(),base64.b64decode(packet['signature'],validate=True),b'public-block-request-v1\0'+canonical(body))
    except (InvalidSignature,UnsupportedAlgorithm) as error:
        raise ValueError('Invalid public block signature') from error
    return hexdigest(raw).upper()


def contains(directory,digest):
    return get_store(store(directory)).contains(digest)


def read(directory,digest):
    return get_store(store(directory)).read(digest)


def read_chunk(directory,digest,offset,length):
    return get_store(store(directory)).chunk(digest,offset,length)


def blocks(directory,digests=None):
    return get_store(store(directory)).blocks(digests)


def accept(directory,raw,network,trust_members,check=None):
    if check:check()
    digest=verify(raw,network,trust_members)
    write(get_store(store(directory)),digest,raw,check)
    return digest


class BlockBatch:
    """Validate each block, then commit bounded batches during replication."""
    def __init__(self,directory,network,members,check=None):
        self.storage=get_store(store(directory))
        self.network=network
        self.members=members
        self.check=check
        self.pending={}
        self.bytes=0

    def add(self,raw):
        if self.check:self.check()
        members=self.members() if callable(self.members) else self.members
        digest=verify(raw,self.network,members or {})
        if digest in self.pending:return digest
        if self.bytes+len(raw)>BATCH_BYTES or len(self.pending)>=BATCH_COUNT:self.flush()
        self.pending[digest]=bytes(raw);self.bytes+=len(raw)
        if self.bytes>=BATCH_BYTES or len(self.pending)>=BATCH_COUNT:self.flush()
        return digest

    def flush(self):
        if not self.pending:return
        # Revalidate current registry membership at the commit boundary.
        members=self.members() if callable(self.members) else self.members
        for digest,raw in self.pending.items():verify(raw,self.network,members or {})
        self.storage.write_many(list(self.pending.items()),self.check)
        self.pending.clear();self.bytes=0

    def __enter__(self):return self

    def __exit__(self,*error):
        # Valid downloaded blocks survive a later peer failure. No partial or
        # unverified block enters the batch.
        self.flush()


def submit(endpoint,raw):
    if endpoint.startswith('udp://'):
        from peer_udp import UDPNode,endpoint_address
        import base64
        with __import__('tempfile').TemporaryDirectory(prefix='public-client-') as temp:
            node=UDPNode(Path(temp)/'store')
            try:
                address=endpoint_address(endpoint);digest=hexdigest(raw).upper();offset=0
                while offset<len(raw):
                    result=node.request(address,'public-put',hash=digest,total=len(raw),offset=offset,
                                        data=base64.b64encode(raw[offset:offset+node.chunk]).decode())
                    following=result['offset']
                    if type(following) is not int or not offset<following<=len(raw):raise ValueError('Invalid upload acknowledgement')
                    offset=following
                return digest
            finally:node.close()
    if not endpoint.startswith(('http://','https://')):raise ValueError('Use HTTP(S) or UDP endpoint')
    import urllib.request
    request=urllib.request.Request(endpoint.rstrip('/')+'/public/blocks',raw,method='POST',headers={'Content-Type':'application/json'})
    opener=urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(request,timeout=20) as response:
        return json.load(response)['stored']


def main():
    parser=argparse.ArgumentParser(description='Submit a certificate-signed encrypted public block proposal')
    parser.add_argument('--network',required=True);parser.add_argument('--key',required=True)
    parser.add_argument('--certificate',required=True);parser.add_argument('--recipient',action='append',required=True)
    parser.add_argument('--json',required=True,help='JSON payload to encrypt for recipient certificates')
    parser.add_argument('--endpoint',required=True)
    args=parser.parse_args()
    from private_network import seal
    key=serialization.load_pem_private_key(Path(args.key).read_bytes(),None)
    cert=x509.load_pem_x509_certificate(Path(args.certificate).read_bytes())
    if key.public_key().public_numbers()!=cert.public_key().public_numbers():raise ValueError('Client certificate/key mismatch')
    recipients=[x509.load_pem_x509_certificate(Path(path).read_bytes()) for path in args.recipient]
    data=json.loads(Path(args.json).read_text())
    encrypted=seal(data,recipients,args.network,key,cert,context='public-block')
    print(submit(args.endpoint,signed_block(args.network,encrypted,key,cert)))


if __name__=='__main__':main()
