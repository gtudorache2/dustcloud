"""Certificate-key encrypted wallets. Local custody and signed transfer intents only.
The peer ledger/consensus must separately validate balances, nonces and settlement.
"""
import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import time
import uuid
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
import protocol_crypto as hpcrypto
from peer_packets import canonical, b64, un64, fingerprint, certificate, private_key
from runtime import exclusive

FORMAT='hole-certificate-wallet-v1'
MAX_SIZE=2*1024*1024
MAX_AMOUNT=2**63-1

class WalletError(ValueError): pass

def require_current(cert, at=None):
    at=datetime.now(timezone.utc) if at is None else datetime.fromtimestamp(at,timezone.utc)
    if not cert.not_valid_before_utc<=at<=cert.not_valid_after_utc:
        raise WalletError('Certificate is outside its validity period')

def public_bytes(public):
    return public.public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)

def derive(key, public, salt):
    return hpcrypto.derive(key.exchange(ec.ECDH(),public),length=32,salt=salt,info=b'hole-certificate-wallet-hp-v1')

def encrypt(payload,cert,signing_key):
    public=cert.public_key()
    if not isinstance(public,ec.EllipticCurvePublicKey) or not isinstance(public.curve,ec.SECP256R1):
        raise WalletError('Wallets require P-256 certificate keys')
    require_current(cert)
    if signing_key.public_key().public_numbers()!=public.public_numbers(): raise WalletError('Wallet signature key does not match certificate')
    ephemeral=ec.generate_private_key(ec.SECP256R1())
    header=dict(format=FORMAT,owner=fingerprint(cert),salt=b64(os.urandom(32)),
                ephemeral=b64(public_bytes(ephemeral.public_key())),nonce=b64(os.urandom(12)))
    key=derive(ephemeral,public,un64(header['salt']))
    raw=canonical(payload)
    if len(raw)>MAX_SIZE//2: raise WalletError('Wallet payload is too large')
    envelope=dict(header=header,ciphertext=b64(AESGCM(key).encrypt(un64(header['nonce']),raw,canonical(header))))
    envelope['signature']=b64(hpcrypto.sign(signing_key,b'hole-wallet-auth-v1\0'+canonical(envelope)))
    return envelope

def decrypt(envelope,cert,key):
    try:
        if set(envelope)!={'header','ciphertext','signature'}: raise WalletError('Wrong wallet envelope fields')
        header=envelope['header']
        if header['format']!=FORMAT or header['owner']!=fingerprint(cert): raise WalletError('Wrong wallet certificate')
        if not isinstance(key,ec.EllipticCurvePrivateKey) or key.public_key().public_numbers()!=cert.public_key().public_numbers():
            raise WalletError('Certificate private key does not match')
        hpcrypto.verify(cert.public_key(),un64(envelope['signature']),b'hole-wallet-auth-v1\0'+canonical(dict(header=header,ciphertext=envelope['ciphertext'])))
        public=serialization.load_der_public_key(un64(header['ephemeral']))
        if not isinstance(public,ec.EllipticCurvePublicKey) or not isinstance(public.curve,ec.SECP256R1): raise WalletError('Invalid ephemeral key')
        salt=un64(header['salt']); nonce=un64(header['nonce'])
        if len(salt)!=32 or len(nonce)!=12: raise WalletError('Invalid wallet parameters')
        wrapping=derive(key,public,salt)
        raw=AESGCM(wrapping).decrypt(nonce,un64(envelope['ciphertext']),canonical(header))
        payload=json.loads(raw)
        if not isinstance(payload,dict) or payload['version']!=1: raise WalletError('Invalid wallet payload')
        return payload
    except WalletError: raise
    except Exception as error: raise WalletError('Wallet authentication/decryption failed') from error

def write_atomic(path,envelope,create=False):
    path=Path(path); raw=canonical(envelope)
    temporary=path.parent/('.wallet-pending-'+uuid.uuid4().hex)
    try:
        fd=os.open(temporary,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
        with os.fdopen(fd,'wb') as stream:
            stream.write(raw); stream.flush(); os.fsync(stream.fileno())
        if create:
            # Atomic no-overwrite installation. Wallet and temporary are on one filesystem.
            os.link(temporary,path)
        else: os.replace(temporary,path)
    finally: temporary.unlink(missing_ok=True)

class Wallet:
    def __init__(self,path,cert_path,key_path):
        self.path=Path(path); self.cert=certificate(cert_path); self.key_path=Path(key_path)
        self.address=fingerprint(self.cert)
    def _key(self):
        key=private_key(self.key_path)
        if key.public_key().public_numbers()!=self.cert.public_key().public_numbers():
            raise WalletError('Certificate private key does not match')
        return key
    def create(self,label=''):
        self._key()  # Demonstrate possession; a public certificate alone cannot enroll a wallet here.
        value=dict(version=1,wallet_id=uuid.uuid4().hex,created_at=int(time.time()),label=label,notes={})
        with exclusive(str(self.path)+'.lock'):
            write_atomic(self.path,encrypt(value,self.cert,self._key()),create=True)
        return self.address
    def open(self):
        with self.path.open('rb') as stream: raw=stream.read(MAX_SIZE+1)
        if len(raw)>MAX_SIZE: raise WalletError('Wallet exceeds size limit')
        return decrypt(json.loads(raw),self.cert,self._key())
    def set_note(self,name,value):
        if not isinstance(name,str) or not isinstance(value,str): raise WalletError('Notes must be strings')
        with exclusive(str(self.path)+'.lock'):
            payload=self.open(); payload['notes'][name]=value
            write_atomic(self.path,encrypt(payload,self.cert,self._key()))
    def rotate(self,new_certificate,new_private_key):
        # Both key holders must authorize rewrapping; a public certificate cannot replace a wallet.
        cert=certificate(new_certificate)
        with exclusive(str(self.path)+'.lock'):
            payload=self.open(); write_atomic(self.path,encrypt(payload,cert,private_key(new_private_key)))
        return fingerprint(cert)
    def sign_transfer(self,network,recipient,amount,nonce,lifetime=3600,invoice=None):
        self.open(); require_current(self.cert)
        if not isinstance(network,str) or not 1<=len(network)<=128: raise WalletError('A network ID is required')
        if not isinstance(recipient,str) or not re.fullmatch('[a-f0-9]{64}',recipient): raise WalletError('Invalid certificate wallet address')
        for name,value in [('amount',amount),('nonce',nonce),('lifetime',lifetime)]:
            if type(value) is not int or not 1<=value<=(86400 if name=='lifetime' else MAX_AMOUNT):
                raise WalletError(name+' must be a positive bounded integer')
        now=int(time.time())
        body=dict(version=1,kind='certificate-wallet-transfer-intent',network=network,sender=self.address,
                  recipient=recipient,amount=amount,nonce=nonce,issued_at=now,expires_at=now+lifetime)
        if invoice is not None:
            from client_debt import verify_invoice,invoice_id
            bill=verify_invoice(invoice,network)
            if (bill['owner'],bill['worker'],bill['amount'])!=(self.address,recipient,amount):raise WalletError('Invoice payment does not match the authorized debt')
            body['invoice']=invoice_id(invoice)
        envelope=dict(body=body,certificate=self.cert.public_bytes(serialization.Encoding.PEM).decode('ascii'),
                      signature=b64(hpcrypto.sign(self._key(),canonical(body))))
        if invoice is not None:envelope['invoice']=invoice
        return envelope

def verify_transfer(envelope,network,now=None):
    try:
        body=envelope['body']; now=int(time.time()) if now is None else now
        expected={'version','kind','network','sender','recipient','amount','nonce','issued_at','expires_at'}
        if set(body) not in (expected,expected|{'invoice'}) or body['version']!=1 or body['kind']!='certificate-wallet-transfer-intent' or body['network']!=network:
            raise WalletError('Wrong transfer schema/network')
        cert=x509.load_pem_x509_certificate(envelope['certificate'].encode('ascii'))
        if not isinstance(cert.public_key(),ec.EllipticCurvePublicKey) or not isinstance(cert.public_key().curve,ec.SECP256R1):
            raise WalletError('Wrong transfer key type')
        require_current(cert,now)
        if body['sender']!=fingerprint(cert): raise WalletError('Wrong sender certificate')
        if not isinstance(body['recipient'],str) or not re.fullmatch('[a-f0-9]{64}',body['recipient']): raise WalletError('Wrong recipient')
        for name in ('amount','nonce','issued_at','expires_at'):
            if type(body[name]) is not int or not 0<body[name]<=MAX_AMOUNT: raise WalletError('Invalid integer '+name)
        if body['issued_at']>now+30 or not body['issued_at']<body['expires_at'] or body['expires_at']<now or body['expires_at']-body['issued_at']>86400:
            raise WalletError('Transfer is outside validity window')
        hpcrypto.verify(cert.public_key(),un64(envelope['signature']),canonical(body))
        if 'invoice' in body:
            from client_debt import verify_invoice,invoice_id
            bill=verify_invoice(envelope['invoice'],network)
            if body['invoice']!=invoice_id(envelope['invoice']) or (bill['owner'],bill['worker'],bill['amount'])!=(body['sender'],body['recipient'],body['amount']):raise WalletError('Invalid invoice payment binding')
        return body
    except WalletError: raise
    except Exception as error: raise WalletError('Transfer signature validation failed') from error

def add_commands(parent):
    parser=parent.add_parser('wallet',help='Certificate-encrypted wallet operations')
    parser.add_argument('--file',help='Defaults to wallet.json next to the peer configuration')
    commands=parser.add_subparsers(dest='wallet_action',required=True)
    create=commands.add_parser('create'); create.add_argument('--label',default='')
    commands.add_parser('show'); commands.add_parser('publish'); commands.add_parser('restore')
    note=commands.add_parser('note'); note.add_argument('name'); note.add_argument('value')
    rotate=commands.add_parser('rotate'); rotate.add_argument('certificate'); rotate.add_argument('--new-key',required=True)
    sign=commands.add_parser('sign-transfer'); sign.add_argument('recipient'); sign.add_argument('amount',type=int)
    sign.add_argument('--network',required=True); sign.add_argument('--nonce',type=int,required=True)
    sign.add_argument('--output',required=True)

def command(args,packets):
    base=Path(args.config).resolve().parent
    config=json.loads(Path(args.config).read_text())
    wallet=Wallet(Path(args.file) if args.file else base/'wallet.json',base/config['certificate'],base/config['key'])
    action=args.wallet_action
    if action=='create': print(wallet.create(args.label))
    elif action=='show': print(json.dumps(dict(address=wallet.address,**wallet.open()),ensure_ascii=False))
    elif action=='note': wallet.set_note(args.name,args.value); print('Wallet updated')
    elif action=='rotate': print(wallet.rotate(args.certificate,args.new_key))
    elif action=='restore':
        member=packets.config['members'].get(packets.identity)
        if member is None: raise WalletError('Own certificate must be pinned in peer configuration')
        if 'wallet' not in member['permissions']: member['permissions'].append('wallet')
        backups=[payload for header,payload in packets.read() if header['kind']=='wallet' and header['sender']==packets.identity]
        if not backups: raise WalletError('No signed wallet backup found')
        envelope=backups[-1]
        decrypt(envelope,wallet.cert,wallet._key())
        with exclusive(str(wallet.path)+'.lock'): write_atomic(wallet.path,envelope,create=True)
        print('Encrypted wallet restored')
    elif action=='publish':
        wallet.open()  # Verify ownership and authenticity before publishing a backup.
        print(packets.put('wallet',json.loads(wallet.path.read_text()),packets.identity))
    else:
        envelope=wallet.sign_transfer(args.network,args.recipient,args.amount,args.nonce)
        # A transfer intent is public and intentionally exported, never a private key or decrypted wallet.
        with open(args.output,'x',encoding='utf-8') as stream: json.dump(envelope,stream,indent=2)
        print('Signed transfer intent exported; not settled or broadcast')
