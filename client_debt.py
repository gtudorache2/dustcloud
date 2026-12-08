"""Client-authorized work invoices and post-settlement result-key release."""
import base64
import hashlib
from protocol_hash import hexdigest as hp_hexdigest, ZERO
import json
import os
from pathlib import Path
import re
import time
import uuid

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
import protocol_crypto as hpcrypto
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from peer_packets import canonical, fingerprint
from private_network import pem, seal, read_private, open_envelope

BLOCK_BYTES=128*1024
LEGACY_BLOCK_BYTES=64*1024
BLOCK_PRICING='output-blocks-v1'


def hash_value(value): return hp_hexdigest(canonical(value))
def invoice_id(invoice): return hash_value(invoice['body'])


def signed(body, key, cert, domain):
    return dict(body=body,certificate=pem(cert),signature=base64.b64encode(hpcrypto.sign(key,domain+canonical(body))).decode())


def verified(envelope, domain):
    cert=x509.load_pem_x509_certificate(envelope['certificate'].encode())
    hpcrypto.verify(cert.public_key(),base64.b64decode(envelope['signature'],validate=True),domain+canonical(envelope['body']))
    return envelope['body'],cert


def make_budget(packets,worker,ledger,amount,code,job=None,snapshot=None,execution=None,max_blocks=16):
    if type(amount) is not int or not 0<amount<=2**63-1:raise ValueError('Approved job price must be a positive integer')
    if not isinstance(ledger,str) or not re.fullmatch('[a-f0-9]{128}',ledger):raise ValueError('Use a trusted settlement ledger ID')
    if type(max_blocks) is not int or not 1<=max_blocks<=64 or amount*max_blocks>2**63-1:raise ValueError('Use an affordable limit of 1–64 output blocks')
    now=int(time.time())
    body=dict(version=1,kind='work-budget',job=job or uuid.uuid4().hex,ledger=ledger,owner=packets.identity,worker=worker,
              amount=amount*max_blocks,pricing=BLOCK_PRICING,rate=amount,max_blocks=max_blocks,block_bytes=BLOCK_BYTES,
              code_hash=hp_hexdigest(code),snapshot_hash=hash_value(snapshot or {}),issued_at=now,expires_at=now+3600)
    if execution is not None:body['execution_hash']=hash_value(execution)
    return signed(body,packets.key,packets.cert,b'hole-work-budget-v1\0')


def verify_budget(budget):
    body,cert=verified(budget,b'hole-work-budget-v1\0')
    pricing={'pricing','rate','max_blocks','block_bytes'} if 'pricing' in body else set()
    if set(body)-{'execution_hash'}-pricing!={'version','kind','job','ledger','owner','worker','amount','code_hash','snapshot_hash','issued_at','expires_at'} or body['version']!=1 or body['kind']!='work-budget':raise ValueError('Invalid work budget')
    if pricing and (body['pricing']!=BLOCK_PRICING or type(body['block_bytes']) is not int or body['block_bytes'] not in (BLOCK_BYTES,LEGACY_BLOCK_BYTES) or type(body['rate']) is not int or body['rate']<=0 or type(body['max_blocks']) is not int or not 1<=body['max_blocks']<=64 or body['amount']!=body['rate']*body['max_blocks']):raise ValueError('Invalid per-block authorization')
    if 'execution_hash' in body and (not isinstance(body['execution_hash'],str) or not re.fullmatch('[a-f0-9]{128}',body['execution_hash'])):raise ValueError('Invalid execution hash')
    for name in ('ledger','owner','worker','code_hash','snapshot_hash'):
        size = 64 if name in ('owner','worker') else 128
        if not isinstance(body[name],str) or not re.fullmatch('[a-f0-9]{%d}' % size,body[name]):raise ValueError('Invalid work budget identity/hash')
    if not isinstance(body['job'],str) or not re.fullmatch('[a-f0-9]{32}',body['job']):raise ValueError('Invalid budget job ID')
    if body['owner']!=fingerprint(cert) or type(body['amount']) is not int or not 0<body['amount']<=2**63-1:raise ValueError('Invalid budget owner/amount')
    if type(body['issued_at']) is not int or type(body['expires_at']) is not int or not 0<body['expires_at']-body['issued_at']<=3600:raise ValueError('Invalid budget validity')
    from certificate_wallet import require_current
    require_current(cert,body['issued_at'])
    return body,cert


def verify_invoice(invoice,ledger=None):
    body,worker=verified(invoice,b'hole-work-invoice-v1\0')
    fields={'pricing','rate','block_count','block_root'} if 'pricing' in body else set()
    if set(body)-fields!={'version','kind','job','ledger','owner','worker','amount','budget_hash','artifact_hash','created_at'} or body['version']!=1 or body['kind']!='work-invoice':raise ValueError('Invalid work invoice')
    budget,owner=verify_budget(invoice['budget'])
    if any(body[name]!=budget[name] for name in ('job','ledger','owner','worker')):raise ValueError('Invoice exceeds or changes the client’s authorization')
    if fields:
        if (budget.get('pricing')!=BLOCK_PRICING or body['pricing']!=BLOCK_PRICING or type(body['rate']) is not int or type(body['amount']) is not int or body['rate']!=budget['rate'] or type(body['block_count']) is not int or
                not 1<=body['block_count']<=budget['max_blocks'] or body['amount']!=body['rate']*body['block_count'] or body['amount']>budget['amount']):raise ValueError('Output block charges exceed authorization')
        requests=invoice['block_requests']
        if not isinstance(requests,list) or len(requests)!=body['block_count']:raise ValueError('Missing output block token requests')
        previous=ZERO;chunks=[]
        for index,request in enumerate(requests):
            block,signer=verified(request,b'hole-output-block-request-v1\0')
            if (set(block)!={'version','kind','job','ledger','owner','worker','index','previous','hash','amount','bytes','budget_hash'} or block['version']!=1 or block['kind']!='output-block-token-request' or
                    fingerprint(signer)!=body['worker'] or any(block[k]!=body[k] for k in ('job','ledger','owner','worker','budget_hash')) or
                    type(block['index']) is not int or block['index']!=index or block['previous']!=previous or block['amount']!=body['rate']):raise ValueError('Invalid output block request binding')
            data=base64.b64decode(request['data'],validate=True)
            if not 1<=len(data)<=budget['block_bytes'] or len(data)!=block['bytes'] or index<len(requests)-1 and len(data)!=budget['block_bytes']:raise ValueError('Output blocks must be full except the final block')
            metadata={k:v for k,v in block.items() if k!='hash'}
            expected=hp_hexdigest(b'hole-output-block-v1\0'+bytes.fromhex(previous)+canonical(metadata)+data)
            if block['hash']!=expected:raise ValueError('Output block hash mismatch')
            previous=expected;chunks.append(data)
        if previous!=body['block_root']:raise ValueError('Invalid output block root')
        if len(b''.join(chunks))>1024*1024+16:raise ValueError('Output exceeds the maximum result size')
        header=invoice['artifact_header']
        if set(header)!={'nonce','aad'} or len(base64.b64decode(header['nonce'],validate=True))!=12 or header['aad']!=dict(job=body['job'],ledger=body['ledger'],budget=body['budget_hash']):raise ValueError('Invalid encrypted output header')
        artifact=dict(header,data=base64.b64encode(b''.join(chunks)).decode())
        if hash_value(artifact)!=body['artifact_hash']:raise ValueError('Output blocks do not match the result artifact')
    elif budget.get('pricing') or body['amount']!=budget['amount']:raise ValueError('Invoice changes the authorized pricing model')
    if body['worker']!=fingerprint(worker) or body['budget_hash']!=hash_value(budget):raise ValueError('Wrong invoice signer/budget')
    if not isinstance(body['artifact_hash'],str) or not re.fullmatch('[a-f0-9]{128}',body['artifact_hash']):raise ValueError('Invalid locked artifact commitment')
    if type(body['created_at']) is not int or not budget['issued_at']<=body['created_at']<=budget['expires_at']:raise ValueError('Invoice is outside authorized work window')
    if ledger is not None and body['ledger']!=ledger:raise ValueError('Invoice belongs to another private ledger')
    from certificate_wallet import require_current
    require_current(worker,body['created_at'])
    return body


class BillingStore:
    def __init__(self,packets,root=None):
        self.packets=packets;self.root=Path(root or packets.directory.parent/'billing')
        self.root.mkdir(parents=True,exist_ok=True)

    def finish(self,budget,request,result):
        from block_integrity import writer_lock
        with writer_lock(self.root):return self._finish(budget,request,result)

    def _finish(self,budget,request,result):
        terms,_=verify_budget(budget)
        if terms['owner']!=request['sender'] or terms['worker']!=self.packets.identity or terms['job']!=request['id']:raise ValueError('Work budget does not bind this request')
        if not terms['issued_at']<=time.time()<=terms['expires_at']:raise ValueError('Work budget expired')
        path=self.root/(terms['job']+'.json')
        if path.exists():
            saved=read_private(path,self.packets.key,'billing-worker')
            if saved['invoice']['body']['budget_hash']!=hash_value(terms):raise ValueError('Job already has a different authorized budget')
            return dict(locked=True,invoice=saved['invoice'],artifact=saved['artifact'])
        if terms.get('pricing')!=BLOCK_PRICING:raise ValueError('New work requires per-output-block authorization')
        clear=canonical(result)
        if len(clear)>1024*1024:raise ValueError('Billable result exceeds 1 MiB')
        key,nonce=os.urandom(32),os.urandom(12)
        aad=dict(job=terms['job'],ledger=terms['ledger'],budget=hash_value(terms))
        ciphertext=AESGCM(key).encrypt(nonce,clear,canonical(aad))
        artifact=dict(nonce=base64.b64encode(nonce).decode(),data=base64.b64encode(ciphertext).decode(),aad=aad)
        size=terms['block_bytes']
        count=(len(ciphertext)+size-1)//size
        if count>terms['max_blocks']:raise ValueError('Output exceeds the approved block limit; no invoice created')
        previous=ZERO;requests=[]
        for index in range(count):
            data=ciphertext[index*size:(index+1)*size]
            block=dict(version=1,kind='output-block-token-request',job=terms['job'],ledger=terms['ledger'],owner=terms['owner'],worker=terms['worker'],index=index,previous=previous,amount=terms['rate'],bytes=len(data),budget_hash=hash_value(terms))
            block['hash']=hp_hexdigest(b'hole-output-block-v1\0'+bytes.fromhex(previous)+canonical(block)+data)
            token=signed(block,self.packets.key,self.packets.cert,b'hole-output-block-request-v1\0');token['data']=base64.b64encode(data).decode();requests.append(token);previous=block['hash']
        body=dict(version=1,kind='work-invoice',job=terms['job'],ledger=terms['ledger'],owner=terms['owner'],worker=terms['worker'],amount=count*terms['rate'],pricing=BLOCK_PRICING,rate=terms['rate'],block_count=count,block_root=previous,
                  budget_hash=hash_value(terms),artifact_hash=hash_value(artifact),created_at=int(time.time()))
        invoice=signed(body,self.packets.key,self.packets.cert,b'hole-work-invoice-v1\0');invoice['budget']=budget
        invoice.update(block_requests=requests,artifact_header=dict(nonce=artifact['nonce'],aad=aad))
        record=dict(invoice=invoice,artifact=artifact,key=base64.b64encode(key).decode(),released=False)
        self._write(path,record)
        return dict(locked=True,invoice=invoice,artifact=artifact)

    def _write(self,path,value):
        from settlement import write_record
        write_record(path,seal(value,[self.packets.cert],'billing-worker',self.packets.key,self.packets.cert,context='billing-record'))

    def release_paid(self,ledger):
        released=0
        for path in self.root.glob('*.json'):
            record=read_private(path,self.packets.key,'billing-worker')
            if record['released']:continue
            invoice=record['invoice']
            if invoice['body']['ledger']!=ledger.network:continue
            body=verify_invoice(invoice,ledger.network)
            paid=ledger.invoice_receipt(invoice_id(invoice))
            if paid['status']!='finalized':continue
            _,owner=verify_budget(invoice['budget'])
            capsule=seal(dict(invoice=invoice_id(invoice),job=body['job'],key=record['key'],artifact_hash=body['artifact_hash']),[owner],ledger.network,
                         self.packets.key,self.packets.cert,context='paid-result-key')
            self.packets.put('result',dict(request=body['job'],unlocked=True,release=capsule),body['owner'])
            record['released']=True;self._write(path,record);released+=1
        return released


def invoices(packets):
    found={}
    for header,payload in packets.read():
        if header['kind']!='result' or not isinstance(payload,dict) or 'invoice' not in payload:continue
        try:
            invoice=payload['invoice'];body=verify_invoice(invoice)
            if body['owner']!=packets.identity or body['worker']!=header['sender'] or body['job']!=payload['request'] or hash_value(payload['artifact'])!=body['artifact_hash']:continue
            found[invoice_id(invoice)]=payload
        except Exception:continue
    return found


def unlock(packets,invoice,artifact,releases,ledger):
    body=verify_invoice(invoice,ledger.network);identifier=invoice_id(invoice)
    if ledger.invoice_receipt(identifier)['status']!='finalized':raise ValueError('This work debt has not been settled')
    if hash_value(artifact)!=body['artifact_hash']:raise ValueError('Locked result was modified')
    for release in releases:
        try:
            message,worker=open_envelope(release,packets.key)
            value=message['payload']
            if message['context']!='paid-result-key' or message['scope']!=ledger.network or fingerprint(worker)!=body['worker'] or value['invoice']!=identifier or value['job']!=body['job'] or value['artifact_hash']!=body['artifact_hash']:continue
            raw=AESGCM(base64.b64decode(value['key'],validate=True)).decrypt(base64.b64decode(artifact['nonce'],validate=True),base64.b64decode(artifact['data'],validate=True),canonical(artifact['aad']))
            return json.loads(raw)
        except Exception:continue
    raise ValueError('Payment is finalized; the worker has not delivered the result key yet')
