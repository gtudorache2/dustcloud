"""Private signed worker offers and live quote verification against admitted certificates."""
from client_debt import BLOCK_BYTES
from concurrent.futures import ThreadPoolExecutor,as_completed
import hashlib
from protocol_hash import hexdigest as hp_hexdigest
import json
from pathlib import Path
import re
import time
from urllib.parse import urlsplit

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from peer_packets import canonical,certificate,fingerprint
from private_network import PrivateRPC,open_envelope,read_private
from settlement import digest,validate_manifest,write_record


def endpoint(value):
    if not isinstance(value,str) or len(value)>2048:raise ValueError('Invalid worker API address')
    u=urlsplit(value)
    if u.scheme not in ('http','https') or not u.hostname or u.username or u.password or u.path not in ('','/') or u.query or u.fragment:raise ValueError('Use an HTTP/HTTPS API base address')
    _=u.port
    return value.rstrip('/')


def publish(packets,private,quote,api):
    now=int(time.time());offer=dict(quote,api=endpoint(api),issued_at=now,expires_at=now+65)
    scopes=[packets.config['environment']]
    if quote.get('ledger') in private.groups:scopes.append(quote['ledger'])
    files=[]
    for scope in scopes:
        inner=dict(body=dict(header=dict(version=1,kind='worker-offer'),offer=offer))
        frame=private.seal(inner,scope);raw=canonical(frame);name=hp_hexdigest(raw).upper()
        write_record(packets.directory/name,frame);files.append(name)
    # Offers are expiring discovery data, never durable monetary votes or commits.
    for path in packets.directory.iterdir():
        if not re.fullmatch('[A-F0-9]{128}',path.name) or path.name in files:continue
        try:
            message=private.open(json.loads(path.read_bytes()),context='packet');body=message['payload'].get('body',{})
            if body.get('header',{}).get('kind')=='worker-offer' and body['offer']['expires_at']<now-120:path.unlink()
        except Exception:pass
    return files


def discover(packets,raw):
    allowed={};sources={};ledger_id=raw.get('settlement',{}).get('genesis')
    for identity,member in packets.config['members'].items():
        if identity!=packets.identity and not member.get('revoked') and 'result' in member.get('permissions',[]):
            allowed[identity]=certificate(member['certificate']);sources[identity]='pinned'
    connection=raw.get('settlement')
    if connection:
        manifest=read_private(packets.cert_path.parent/connection['manifest'],packets.key)
        validate_manifest(manifest)
        if digest(manifest)!=ledger_id:raise ValueError('Trusted ledger manifest changed')
        for identity,pem in manifest.get('members',{}).items():
            if raw.get('members',{}).get(identity,{}).get('revoked'):continue
            if identity!=packets.identity and identity not in manifest['validators']:
                allowed[identity]=x509.load_pem_x509_certificate(pem.encode());sources[identity]='trusted-ledger'
        for identity in manifest['validators']:allowed.pop(identity,None)
    configured={**raw.get('managed_worker_endpoints',{}),**raw.get('ui_settings',{}).get('worker_endpoints',{})}
    candidates={identity:url for identity,url in configured.items() if identity in allowed}
    if len(allowed)==1:
        for url in raw.get('peers',[]):
            if url.startswith(('http://','https://')):candidates.setdefault(next(iter(allowed)),url)
    missing_endpoints=len(candidates)<len(allowed)
    if missing_endpoints:packets.replicate()
    for path in packets.directory.iterdir() if missing_endpoints else ():
        if not re.fullmatch('[A-F0-9]{128}',path.name):continue
        try:
            frame=json.loads(path.read_bytes());message,cert=open_envelope(frame,packets.key)
            identity=fingerprint(cert)
            if identity not in allowed or cert.public_key().public_numbers()!=allowed[identity].public_key().public_numbers():continue
            if message['context']!='packet' or message['scope'] not in (packets.config['environment'],ledger_id):continue
            body=message['payload']['body']
            if body['header'].get('kind')!='worker-offer':continue
            offer=body['offer']
            if offer['worker']!=identity or offer['environment']!=packets.config['environment'] or not time.time()<offer['expires_at']<=time.time()+90:continue
            # An explicit address may be a LAN route or local port forward;
            # a worker's advertised loopback address must not replace it.
            if identity not in configured:candidates[identity]=endpoint(offer['api'])
        except Exception:continue
    def fetch(identity,url):
        url=endpoint(url)
        quote=PrivateRPC(url,packets.key,packets.cert,allowed[identity]).call(packets.config['environment'],'/work/quote',timeout=3)
        if (quote.get('version')!=1 or quote.get('worker')!=identity or quote.get('environment')!=packets.config['environment'] or quote.get('pricing')!='output-blocks-v1' or quote.get('block_bytes')!=BLOCK_BYTES or
                quote.get('unit')!='credits/block' or type(quote.get('amount')) is not int or not 0<=quote['amount']<=2**63-1 or
                type(quote.get('valid_until')) is not int or not time.time()<quote['valid_until']<=time.time()+90):raise ValueError('Invalid worker quote')
        if quote.get('rate')!=quote['amount']:raise ValueError('Worker rate fields disagree')
        if quote['amount'] and (not ledger_id or quote.get('ledger')!=ledger_id):raise ValueError('Worker charges another or unconfigured ledger')
        if quote.get('owners') is not None and packets.identity not in quote['owners']:raise ValueError('Worker is provisioned for another database owner')
        if 'pyc-v1' not in quote.get('capabilities',[]):raise ValueError('Worker needs the bytecode project-runner update')
        if quote.get('resources',{}).get('execution_error'):raise ValueError(quote['resources']['execution_error'])
        if quote.get('busy'):raise ValueError('Worker is busy')
        return dict(resources=quote.get('resources'),worker=identity,api=url,price=quote['amount'],valid_until=quote['valid_until'],source=sources[identity],python_tag=quote['python_tag'],magic=quote['magic'],certificate=allowed[identity].public_bytes(serialization.Encoding.PEM).decode(),capabilities=quote['capabilities'])
    rows=[];unavailable=[dict(worker=identity,reason='No worker API address discovered. Add its reachable API address in Settings.') for identity in allowed if identity not in candidates]
    with ThreadPoolExecutor(max_workers=8) as pool:
        futures={pool.submit(fetch,identity,url):identity for identity,url in list(candidates.items())[:32]}
        for future in as_completed(futures):
            try:rows.append(future.result())
            except Exception as error:unavailable.append(dict(worker=futures[future],reason=str(error)[:160]))
    return dict(workers=sorted(rows,key=lambda x:(x['price'],x['worker'])),unavailable=unavailable,eligible=len(allowed),ledger=ledger_id,
                message='Fresh authenticated rates per validated 128 KiB encrypted output block from reachable idle, admitted workers.')
