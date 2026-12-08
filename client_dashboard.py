"""Local owner dashboard: databases, signed VM jobs, wallets, and network identities."""
from client_debt import BLOCK_BYTES
import argparse
import base64
from concurrent.futures import ThreadPoolExecutor
import hashlib
from protocol_hash import hexdigest as hp_hexdigest
import protocol_crypto as hpcrypto
import json
from pathlib import Path
import re
import secrets
import threading
import time
import uuid
import urllib.request
import urllib.error
from urllib.parse import urlsplit
import ipaddress

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import serialization
from certificate_wallet import Wallet, decrypt, require_current, write_atomic
from peer import save_config
from peer_api import enroll, load
from peer_dashboard import Dashboard, Handler, validate_settings
from peer_packets import Database, fingerprint
from runtime import exclusive
from network_enrollment import public_pem, verify_receipt
from peer_packets import canonical
from cryptography.hazmat.primitives import hashes

PERMISSIONS = {'database', 'block:create', 'run', 'pip', 'result', 'wallet', 'settlement','function'}


def text(value, name, maximum=4096, empty=False):
    if not isinstance(value, str) or len(value) > maximum or (not empty and not value):
        raise ValueError(f'Invalid {name}')
    return value


def reject_constant(value):
    raise ValueError('Invalid JSON number: ' + value)



def _authority_read(base, resource, maximum=131072):
    """Bounded public trust fetch. Never forwards dashboard credentials."""
    from urllib.parse import urlsplit
    import ssl
    endpoint = urlsplit(text(base, 'authority URL', 2048).rstrip('/'))
    host = endpoint.hostname
    if (endpoint.scheme != 'https' and not (endpoint.scheme == 'http' and host in ('localhost','127.0.0.1','::1'))
            or not host or endpoint.username or endpoint.password or endpoint.query or endpoint.fragment):
        raise ValueError('Trust authority requires HTTPS (HTTP only on loopback)')
    if endpoint.path not in ('', '/'):raise ValueError('Use the authority base URL without a path')
    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *args, **kwargs):raise ValueError('Trust authority redirects are not allowed')
    opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect())
    with opener.open(base.rstrip('/') + resource, timeout=5) as response:
        if response.status!=200:raise ValueError('Authority response was not successful')
        data=response.read(maximum+1)
    if len(data)>maximum:raise ValueError('Authority response too large')
    return data


def _fetch_authority(base, expected):
    pem=_authority_read(base, '/trust/authority', 16384)
    cert=x509.load_pem_x509_certificate(pem)
    if not cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca:
        raise ValueError('Not a CA certificate')
    pin=text(expected, 'pinned authority fingerprint', 128)
    if not secrets.compare_digest(fingerprint(cert).lower(),pin.lower()):
        raise ValueError('Authority certificate fingerprint does not match the trusted pin')
    require_current(cert)
    return pem,cert


def _fetch_client_certificate(directory, authority_url, ca_pin, *, key_file=None, current_identity=None, previous_identities=()):
    from trust_service import verify
    pem,ca=_fetch_authority(authority_url,ca_pin)
    envelope=json.loads(_authority_read(authority_url,'/trust/registry'))
    body=verify(envelope,ca)
    key=serialization.load_pem_private_key((key_file or directory/'client.key').read_bytes(), password=None)
    matches=[]
    revoked_matching=False
    for identity,item in body['clients'].items():
        cert=x509.load_pem_x509_certificate(item['certificate'].encode())
        if cert.public_key().public_numbers()==key.public_key().public_numbers():
            if item['revoked']:
                revoked_matching=True
                continue
            require_current(cert)
            matches.append((identity,item['certificate'],cert.not_valid_before_utc))
    if not matches:
        if revoked_matching:raise ValueError('The certificate for this client is revoked')
        raise ValueError('No active authority-issued certificate matches this private key')
    # During renewal, do not reinstall a historically used certificate.
    # The previously installed fingerprints are retained in local config.
    matches.sort(key=lambda row:(row[2],row[0]),reverse=True)
    excluded=set(previous_identities)
    fresh=[row for row in matches if row[0] not in excluded and row[0]!=current_identity]
    if fresh:
        matches=fresh
    elif current_identity:
        installed=[row for row in matches if row[0]==current_identity]
        if installed:matches=installed
        else:raise ValueError('No newly issued certificate for this identity is available')
    identity,issued,_=matches[0]
    return pem,(identity,issued)

class Client:
    def __init__(self, configs, identities):
        self.identities = Path(identities).resolve()
        self.configs = {}
        for path in configs:
            self.add(path)
        if self.identities.exists():
            for path in sorted(self.identities.glob('*/peer.json')):
                self.add(path)

    def add(self, path):
        path = Path(path).resolve()
        if not path.is_file():
            raise ValueError('Identity configuration does not exist: ' + str(path))
        identifier = hp_hexdigest(str(path).encode())[:16]
        self.configs[identifier] = path
        return identifier

    def profiles(self):
        profiles = []
        for identifier, path in list(self.configs.items()):
            try:
                config = json.loads(path.read_text(encoding='utf-8'))
                cert = x509.load_pem_x509_certificate((path.parent / config['certificate']).read_bytes())
                profiles.append(dict(id=identifier, name=path.parent.name, environment=config['environment'],
                                     identity=fingerprint(cert), expires=cert.not_valid_after_utc.isoformat(),
                                     peers=config.get('peers', []), bootstrap_peers=config.get('bootstrap_peers', config.get('peers', [])),
                                     settlement=config.get('settlement',{}),
                                     certificate=cert.public_bytes(serialization.Encoding.PEM).decode(),
                                     members=[dict(fingerprint=key, permissions=member.get('permissions', []),
                                                   revoked=bool(member.get('revoked'))) for key, member in config['members'].items()]))
            except (OSError, ValueError, KeyError) as error:
                profiles.append(dict(id=identifier, name=path.parent.name, error=str(error)))
        return profiles

    def execute(self, request):
        if not isinstance(request, dict):
            raise ValueError('Expected an action object')
        action = text(request.get('action'), 'action', 64)
        if action=='workspace.network.create' and not request.get('profile'):
            return self.automatic_network(request.get('name'))
        if action=='trust.client.create':
            from trust_service import client_keygen, atomic
            from cryptography.x509.oid import NameOID
            name=request.get('name')
            if not request.get('renew_profile') and (not isinstance(name,str) or not re.fullmatch('[a-z][a-z0-9_-]{0,47}',name)):
                raise ValueError('Use a lowercase client identity name')
            profile=request.get('renew_profile')
            configured=None
            if profile:
                if profile not in self.configs:raise ValueError('Select an installed identity for renewal')
                configured=self.configs[profile]
                directory=configured.parent
                configuration=json.loads(configured.read_text(encoding='utf-8'))
                key_path=directory/configuration['key']
                if not key_path.is_file():raise ValueError('Existing identity key was not found')
            else:
                directory=self.identities/name
                key_path=directory/'client.key'
            if not key_path.exists():
                csr_path=client_keygen(directory,name)
                message='Client identity created; CSR ready for authority upload. Private key stays local.'
            else:
                # Renewal MUST reuse the existing private key. Never replace it.
                key=serialization.load_pem_private_key(key_path.read_bytes(),password=None)
                if not isinstance(key,ec.EllipticCurvePrivateKey) or not isinstance(key.curve,ec.SECP256R1):
                    raise ValueError('Existing key must be an EC P-256 private key')
                if configured:
                    existing_cert=x509.load_pem_x509_certificate((directory/configuration['certificate']).read_bytes())
                    subject=existing_cert.subject
                else:
                    subject=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,name)])
                csr=x509.CertificateSigningRequestBuilder().subject_name(subject).sign(key,hashes.SHA256())
                csr_path=directory/'client.csr'
                atomic(csr_path,csr.public_bytes(serialization.Encoding.PEM))
                message='Renewal CSR generated using existing client.key; no new key created.'
            return dict(csr=Path(csr_path).read_text(),message=message)
        if action=='trust.authority.fetch':
            pem,cert=_fetch_authority(request.get('authority_url'),request.get('authority_pin'))
            return dict(authority=pem.decode('ascii'),fingerprint=fingerprint(cert))
        if action=='trust.client.fetch':
            from trust_service import install_client
            name=request.get('name')
            if not request.get('renew_profile') and (not isinstance(name,str) or not re.fullmatch('[a-z][a-z0-9_-]{0,47}',name)):
                raise ValueError('Invalid client identity name')
            profile=request.get('renew_profile')
            if profile:
                if profile not in self.configs:raise ValueError('Select an installed identity for renewal')
                existing=self.configs[profile]
                directory=existing.parent
            else:
                directory=self.identities/name
                existing=directory/'peer.json'
            raw_before=json.loads(existing.read_text(encoding='utf-8')) if existing.is_file() else None
            key_file=directory/raw_before['key'] if raw_before else directory/'client.key'
            previous_id=(fingerprint(x509.load_pem_x509_certificate((directory/raw_before['certificate']).read_bytes()))
                         if raw_before else None)
            authority_url=text(request.get('authority_url'),'authority URL',2048)
            authority, (identity,cert)=_fetch_client_certificate(directory,authority_url,request.get('authority_pin'),
                                                                  key_file=key_file,current_identity=previous_id,
                                                                  previous_identities=(raw_before or {}).get('certificate_history',[]))
            if existing.exists():
                # Stage a new immutable certificate and update config last. If
                # validation fails the old identity remains usable.
                from trust_service import atomic
                raw=json.loads(existing.read_text(encoding='utf-8'))
                old=x509.load_pem_x509_certificate((directory/raw['certificate']).read_bytes())
                ca=x509.load_pem_x509_certificate(authority)
                issued=x509.load_pem_x509_certificate(cert.encode())
                if issued.issuer!=ca.subject:
                    raise ValueError('Issued certificate does not match pinned authority')
                ca.public_key().verify(issued.signature,issued.tbs_certificate_bytes,
                                       ec.ECDSA(issued.signature_hash_algorithm))
                old_id=fingerprint(old)
                if old_id==identity:
                    return dict(profile=self.add(existing),identity=identity,certificate=cert,
                                message='This certificate is already installed. Approve the new CSR in the authority dashboard first.')
                raw['certificate_history']=sorted(set(raw.get('certificate_history',[]))|{old_id})
                if old_id!=identity:
                    # A renewal changes cert fingerprint, but keeps key and
                    # existing permissions (not privileges granted by a new CA).
                    current_member=raw.get('members',{}).pop(old_id,None)
                    if current_member is None:
                        raise ValueError('Current identity is absent from local membership')
                    raw['members'][identity]=dict(current_member)
                new_name='client-issued-'+identity+'.pem'
                raw['certificate']=new_name
                raw['members'][identity]['certificate']=new_name
                raw['trust_anchor']='authority.pem'
                raw['trust_registry_url']=authority_url.rstrip('/')+'/trust/registry'
                atomic(directory/new_name,cert.encode())
                atomic(directory/'authority.pem',authority)
                # Existing config is last, so interrupted downloads cannot
                # point it to a missing certificate.
                save_config(existing,raw)
                return dict(profile=self.add(existing),identity=identity,certificate=cert,
                            message='Renewed existing identity using original private key. Restart client sessions to use new certificate.')
            settings=validate_settings(dict(environment=request.get('environment'),bootstrap_peers=request.get('peers'),database_config=''))
            from trust_service import install_client
            import tempfile
            with tempfile.TemporaryDirectory(prefix='client-certificate-') as folder:
                path=Path(folder)/'issued.pem';path.write_text(cert)
                installed=install_client(directory,path,settings['environment'],settings['bootstrap_peers'],
                                         authority_pem=authority,registry_url=authority_url.rstrip('/')+'/trust/registry')
            if installed!=identity:raise ValueError('Issued certificate identity mismatch')
            return dict(profile=self.add(directory/'peer.json'),identity=identity,certificate=cert,authority=authority.decode('ascii'),
                        message='Issued certificate installed; private key remains local')
        if action=='trust.client.install':
            from trust_service import install_client
            name=request.get('name')
            if not isinstance(name,str) or not re.fullmatch('[a-z][a-z0-9_-]{0,47}',name):raise ValueError('Invalid client identity name')
            directory=self.identities/name
            cert=text(request.get('certificate'),'issued certificate',16384)
            authority=text(request.get('authority'),'authority public certificate',16384)
            registry=text(request.get('registry'),'trust registry URL',2048)
            peers=[text(request.get('peer'),'peer address',2048)]
            settings=validate_settings(dict(environment=request.get('environment'),bootstrap_peers=peers,database_config=''))
            import tempfile
            with tempfile.TemporaryDirectory(prefix='issued-client-') as temporary:
                temporary_cert=Path(temporary)/'issued.pem';temporary_cert.write_text(cert)
                identity=install_client(directory,temporary_cert,settings['environment'],peers,
                                        authority_pem=authority,registry_url=registry)
            return dict(profile=self.add(directory/'peer.json'),identity=identity,
                        message='Authority-issued client identity installed; private key stayed local')
        if action == 'network.remote-create':
            return self.remote_network(request)
        if action == 'network.create':
            name = request.get('name')
            if not isinstance(name, str) or not re.fullmatch('[a-z][a-z0-9_-]{0,47}', name):
                raise ValueError('Identity name must start with a lowercase letter and use letters, digits, _ or -')
            environment = text(request.get('environment'), 'environment', 128)
            path = self.identities / name / 'peer.json'
            enroll(path.parent, environment)
            return dict(profile=self.add(path), message='Network identity created. Its database is independent of other identities.')
        profile = request.get('profile')
        if not isinstance(profile, str) or profile not in self.configs:
            raise ValueError('Select an available identity')
        path = self.configs[profile]
        raw = json.loads(path.read_text(encoding='utf-8'))
        if action == 'network.save':
            settings = validate_settings(dict(environment=request.get('environment'), bootstrap_peers=request.get('peers'), database_config=''))
            managed = False
            for endpoint in raw.get('peers', []):
                try:
                    managed |= 'bootstrap_peers' in raw and ipaddress.ip_address(urlsplit(endpoint).hostname).is_loopback
                except ValueError:
                    pass
            raw['environment'] = settings['environment']
            raw['bootstrap_peers'] = settings['bootstrap_peers']
            # Keep the launcher's local endpoint, if one was provisioned.
            if not managed:
                raw['peers'] = settings['bootstrap_peers']
            save_config(path, raw)
            return dict(message='Network settings saved. Restart the associated peer to apply connection changes.')
        if action == 'certificate.import':
            pem = text(request.get('pem'), 'public certificate', 16384)
            if 'PRIVATE KEY' in pem:
                raise ValueError('Import only a PUBLIC certificate')
            cert = x509.load_pem_x509_certificate(pem.encode())
            if not isinstance(cert.public_key(), ec.EllipticCurvePublicKey) or not isinstance(cert.public_key().curve, ec.SECP256R1):
                raise ValueError('A P-256 certificate is required')
            require_current(cert)
            identity = fingerprint(cert)
            if request.get('fingerprint', '').lower() != identity:
                raise ValueError('Certificate does not match the expected fingerprint')
            permissions = request.get('permissions')
            if not isinstance(permissions, list) or any(p not in PERMISSIONS for p in permissions):
                raise ValueError('Invalid certificate permissions')
            own = x509.load_pem_x509_certificate((path.parent / raw['certificate']).read_bytes())
            if identity == fingerprint(own):
                raise ValueError('The owner certificate is already configured; import a member certificate')
            target = path.parent / ('member-' + identity + '.pem')
            target.write_bytes(pem.encode())
            raw['members'][identity] = dict(certificate=target.name, permissions=sorted(set(permissions)))
            save_config(path, raw)
            return dict(fingerprint=identity, message='Certificate pinned. Restart running peers/workers to reload permissions.')
        if action == 'certificate.revoke':
            identity = text(request.get('fingerprint'), 'fingerprint', 64)
            own = x509.load_pem_x509_certificate((path.parent / raw['certificate']).read_bytes())
            if identity == fingerprint(own):
                raise ValueError('Owner self-revocation is not available in this dashboard')
            if identity not in raw['members']:
                raise ValueError('Unknown member fingerprint')
            raw['members'][identity]['revoked'] = True
            save_config(path, raw)
            return dict(message='Member revoked locally. Restart running peers/workers to reload permissions.')
        config, packets = load(path)
        if getattr(self,'background_sync',None) is not None:
            packets._replicate_async=self.background_sync.request
        if action=='public.submit':
            from public_chain import signed_block,submit
            from private_network import seal
            endpoint=text(request.get('endpoint'),'public peer endpoint',2048)
            if not endpoint.startswith(('udp://','http://','https://')):raise ValueError('Enter a public peer UDP or HTTP(S) endpoint')
            content=request.get('data')
            if not isinstance(content,dict):raise ValueError('Public block input must be a JSON object')
            recipient=request.get('recipient') or packets.identity
            member=config['members'].get(recipient)
            if not member or member.get('revoked'):raise ValueError('Recipient certificate is not configured')
            cert=x509.load_pem_x509_certificate(Path(member['certificate']).read_bytes())
            encrypted=seal(content,[cert],config['environment'],packets.key,packets.cert,context='public-block')
            digest=submit(endpoint,signed_block(config['environment'],encrypted,packets.key,packets.cert))
            return dict(block=digest,message='Encrypted block request accepted by public peer. This does not establish consensus/finality.')
        if action.startswith('workspace.'):
            from client_workspace import Workspace
            return Workspace(self,path,raw,packets,profile).execute(action,request)
        if action.startswith('script.batch.'):
            from script_runs import ScriptBatch,selection,code_payload,prices_for
            if action=='script.batch.status':return ScriptBatch(path,packets).status(request.get('batch'))
            if action=='script.batch.run':return ScriptBatch(path,packets).queue(request,raw)
            if action=='script.batch.estimate':
                workers,slots=selection(request,packets);code_payload(request)
                prices,total=prices_for(request,workers,slots);prices=dict(prices);quotes={}
                endpoints=request.get('endpoints',{})
                if not isinstance(endpoints,dict):raise ValueError('Provide worker API addresses')
                for worker in workers:
                    if endpoints.get(worker):
                        quote=self.execute(dict(request,action='script.estimate',worker=worker,endpoint=endpoints[worker]))
                        prices[worker]=quote['estimated_cost'];quotes[worker]=quote['quote']
                    elif prices[worker]:raise ValueError('A paid estimate needs an API address for each paid worker')
                total=sum(prices[w]*request.get('max_blocks',16) for w in slots)
                return dict(total_runs=len(slots),estimated_cost=total,prices=prices,quotes=quotes,
                            assignments=[dict(worker=w,runs=slots.count(w),price=prices[w],subtotal=slots.count(w)*prices[w]) for w in workers],
                            message='Total for the selected repetitions. Zero-price entries request unbilled execution; paid workers will reject them. No jobs submitted.')
            raise ValueError('Unknown batch action')
        if action.startswith('debt.'):
            from client_debt import invoices,verify_invoice,invoice_id,unlock
            found=invoices(packets)
            self.settlement_action('settlement.status',{},path,raw,packets)
            from settlement import Ledger
            from private_network import read_private
            connection=raw['settlement']
            observer=Ledger(path.parent/'settlement-client',packets.directory,read_private(path.parent/connection['manifest'],packets.key),packets.key,packets.cert,voting=False)
            if action=='debt.status':
                jobs={}
                for identifier,value in found.items():
                    if value['invoice']['body']['ledger'] != observer.network: continue
                    body=verify_invoice(value['invoice'],observer.network)
                    item=dict(invoice=identifier,job=body['job'],worker=body['worker'],amount=body['amount'],paid=observer.invoice_receipt(identifier)['status']=='finalized')
                    job=(body['worker'],body['job'])
                    previous=jobs.get(job)
                    if previous is None or item['paid'] or (not previous['paid'] and identifier<previous['invoice']):jobs[job]=item
                values=list(jobs.values())
                return dict(debts=values,total_owed=sum(v['amount'] for v in values if not v['paid']),ledger=observer.network)
            identifier=text(request.get('invoice'),'invoice ID',128)
            if identifier not in found:raise ValueError('No authorized invoice with this ID was received')
            value=found[identifier];body=verify_invoice(value['invoice'],observer.network)
            if action=='debt.pay':
                payment=dict(recipient=body['worker'],amount=body['amount'],nonce=request.get('nonce'),invoice=value['invoice'])
                return self.settlement_action('settlement.transfer',payment,path,raw,packets)
            if action=='debt.result':
                releases=[payload['release'] for h,payload in packets.read() if h['kind']=='result' and isinstance(payload,dict) and 'release' in payload]
                return dict(invoice=identifier,result=unlock(packets,value['invoice'],value['artifact'],releases,observer))
            raise ValueError('Unknown debt action')
        if action.startswith('settlement.'):
            return self.settlement_action(action, request, path, raw, packets)
        if action == 'chain.audit':
            from block_integrity import audit
            from peer_health import health
            return dict(integrity=audit(packets.directory,packets.private.open_packet if packets.private else None), peer_health=health(packets.directory).summary())
        if action.startswith('database.'):
            db = Database(packets)
            operation = action.split('.', 1)[1]
            if operation == 'tables':
                return dict(tables=db.tables())
            table = text(request.get('table'), 'table', 512)
            if operation == 'import':
                from table_import import parse
                rows=parse(request.get('content'),request.get('format'))
                from block_integrity import writer_lock
                with writer_lock(packets.directory):
                    if table in db.tables():raise ValueError('Choose a new table name for this import')
                    event=packets._put('database',dict(op='import_table',table=table,rows=rows),packets.identity,replicate=False)
                packets.replicate()
                return dict(table=table,rows=len(rows),event=event)
            if operation == 'items':
                offset, limit = request.get('offset', 0), request.get('limit', 100)
                if type(offset) is not int or offset < 0 or type(limit) is not int or not 1 <= limit <= 100:
                    raise ValueError('Invalid page')
                items = db.items(table)
                return dict(items=items[offset:offset + limit], total=len(items))
            if operation == 'create_table':
                return dict(event=db.create_table(table))
            key = text(request.get('key'), 'key', 4096)
            if operation == 'get':
                missing = object()
                value = db.get(table, key, missing)
                return dict(found=value is not missing, value=None if value is missing else value)
            if operation == 'put':
                if 'value' not in request:
                    raise ValueError('A JSON value is required')
                return dict(event=db.put(table, key, request['value']))
            if operation == 'delete':
                return dict(event=db.delete(table, key))
        if action in ('script.run', 'script.estimate', 'libraries.set'):
            worker = text(request.get('worker'), 'worker fingerprint', 64)
            member = config['members'].get(worker)
            if not member or member.get('revoked') or 'result' not in member.get('permissions', []):
                raise ValueError('Import the worker public certificate with result permission first')
            if worker == packets.identity:
                raise ValueError('Select a separate worker identity')
            if action == 'libraries.set':
                packages = request.get('packages')
                if (not isinstance(packages, list) or len(packages) > 100 or
                        any(not isinstance(p, str) or not p.strip() or len(p) > 2048 or p.startswith('-') or '\n' in p or '\r' in p for p in packages)):
                    raise ValueError('Use one package requirement per line, without pip command options')
                return dict(request=packets.put('pip', dict(packages=packages), worker),
                            message='Package policy queued for future jobs; no libraries are installed on this client.')
            timeout = request.get('timeout', 60)
            if type(timeout) is not int or not 1 <= timeout <= 300:
                raise ValueError('Timeout must be 1–300 seconds')
            code_format = request.get('format', 'source')
            if code_format == 'source':
                code = text(request.get('code'), 'script source', 1024 * 1024).encode('utf-8')
            elif code_format == 'bytecode':
                code = base64.b64decode(text(request.get('code'), 'bytecode', 1400000), validate=True)
            else:
                raise ValueError('Unknown script format')
            if len(code) > 1024 * 1024:
                raise ValueError('Script exceeds 1 MiB')
            payload=dict(code=base64.b64encode(code).decode(),format=code_format,timeout=timeout)
            if action=='script.estimate':
                if code_format!='source':raise ValueError('Paid workers accept Python source only')
                if not raw.get('settlement'):raise ValueError('Connect to a private settlement ledger before estimating paid work')
                endpoint=text(request.get('endpoint'),'worker API URL',2048).rstrip('/')
                url=urlsplit(endpoint)
                if url.scheme not in ('http','https') or not url.hostname or url.username or url.password or url.path not in ('','/') or url.query or url.fragment:
                    raise ValueError('Use the worker HTTP/HTTPS API base URL')
                from private_network import PrivateRPC
                from peer_packets import certificate
                quote=PrivateRPC(endpoint,packets.key,packets.cert,certificate(member['certificate'])).call(config['environment'],'/work/quote')
                if (quote.get('version')!=1 or quote.get('worker')!=worker or quote.get('environment')!=config['environment'] or
                        quote.get('ledger')!=raw['settlement']['genesis'] or quote.get('pricing')!='output-blocks-v1' or quote.get('unit')!='credits/block' or quote.get('block_bytes')!=BLOCK_BYTES or
                        type(quote.get('amount')) is not int or not 0<quote['amount']<=2**63-1 or
                        type(quote.get('valid_until')) is not int or not time.time()<quote['valid_until']<=time.time()+90):
                    raise ValueError('Invalid, expired, or wrong-ledger worker price quote')
                snapshot=Database(packets)._state()
                return dict(quote=quote,estimated_cost=quote['amount'],price_per_block=quote['amount'],maximum_cost=quote['amount']*request.get('max_blocks',16),unit='credits/block',jobs=1,source_bytes=len(code),
                            snapshot_bytes=len(canonical(snapshot)),
                            message='Estimated cost for one output block; final cost is the validated block count times this rate, within the approved cap. No job submitted.')
            identifier=None
            if request.get('price'):
                if code_format!='source':raise ValueError('Billable jobs require source code for the isolated runner')
                if not raw.get('settlement'):raise ValueError('Connect the client to a private settlement ledger before authorizing debt')
                from client_debt import make_budget
                payload['snapshot']=Database(packets)._state()
                budget=make_budget(packets,worker,raw['settlement']['genesis'],request['price'],code,snapshot=payload['snapshot'],max_blocks=request.get('max_blocks',16))
                payload['billing']=budget;identifier=budget['body']['job']
            return dict(request=packets.put('run', payload, worker,identifier=identifier),
                        message='Job queued. A provisioned dedicated Linux VM worker must process it.')
        if action == 'results':
            records = [dict(event=h['id'], worker=h['sender'], **payload) for h, payload in packets.read()
                       if h['kind'] == 'result' and (not request.get('request') or payload.get('request') == request['request'])]
            return dict(results=records[-100:], total=len(records))
        if action.startswith('wallet.'):
            wallet = Wallet(path.parent / 'wallet.json', path.parent / raw['certificate'], path.parent / raw['key'])
            if action == 'wallet.create':
                return dict(address=wallet.create(text(request.get('label', ''), 'wallet label', 256, empty=True)))
            if action == 'wallet.show':
                return dict(address=wallet.address, **wallet.open())
            if action == 'wallet.note':
                wallet.set_note(text(request.get('name'), 'note name', 256), text(request.get('value', ''), 'note', 16384, empty=True))
                return dict(message='Encrypted wallet note saved')
            if action == 'wallet.publish':
                wallet.open()
                return dict(event=packets.put('wallet', json.loads(wallet.path.read_text()), packets.identity))
            if action == 'wallet.restore':
                backups = [p for h, p in packets.read() if h['kind'] == 'wallet' and h['sender'] == packets.identity]
                if not backups:
                    raise ValueError('No signed wallet backup found')
                decrypt(backups[-1], wallet.cert, wallet._key())
                with exclusive(str(wallet.path) + '.lock'):
                    write_atomic(wallet.path, backups[-1], create=True)
                return dict(message='Wallet restored without overwriting an existing wallet')
            if action == 'wallet.sign':
                return dict(intent=wallet.sign_transfer(request.get('network'), request.get('recipient'), request.get('amount'), request.get('nonce')),
                            message='Signed intent exported only; use the configured settlement ledger to advertise and finalize a payment.')
        raise ValueError('Unknown action')

    def settlement_action(self, action, request, path, config, packets):
        from settlement import Ledger, validate_manifest, digest, transaction_id

        def endpoint_url(value):
            endpoint = text(value, 'settlement API URL', 2048).rstrip('/')
            url = urlsplit(endpoint)
            if (url.scheme not in ('http', 'https') or not url.hostname or url.username or url.password or
                    url.path not in ('', '/') or url.query or url.fragment):
                raise ValueError('Use an HTTP/HTTPS peer API base URL')
            return endpoint

        def fetch(endpoint, route, body=None):
            from private_network import PrivateRPC, peer_certificate
            expected = request.get('peer_fingerprint') if action == 'settlement.connect' else config['settlement'].get('peer')
            expected = expected or config.get('enrollment', {}).get('peer')
            if not expected: raise ValueError('Provide the expected peer certificate fingerprint for private settlement')
            peer = peer_certificate(endpoint, expected)
            scope = request.get('genesis') if action == 'settlement.connect' else config['settlement']['genesis']
            return PrivateRPC(endpoint, packets.key, packets.cert, peer).call(scope, route, body)

        if action == 'settlement.connect':
            endpoint = endpoint_url(request.get('endpoint'))
            expected = text(request.get('genesis'), 'trusted genesis hash', 128).lower()
            if not re.fullmatch('[a-f0-9]{128}', expected): raise ValueError('Expected a 128-hex trusted genesis hash')
            response = fetch(endpoint, '/settlement/genesis')
            manifest = response['genesis']; validate_manifest(manifest)
            if digest(manifest) != expected or response['ledger'] != expected:
                raise ValueError('Settlement genesis does not match the trusted hash')
            target = path.parent / ('settlement-genesis-' + expected + '.json')
            from private_network import seal
            write_atomic(target, seal(manifest,[packets.cert],expected,packets.key,packets.cert,context='genesis'))
            config['settlement'] = dict(manifest=target.name, api=endpoint, genesis=expected,
                                      peer=request.get('peer_fingerprint') or config.get('enrollment',{}).get('peer'))
            save_config(path, config)
            return dict(ledger=expected, message='Trusted settlement ledger saved. New network enrollment alone does not mint funds.')
        connection = config.get('settlement')
        if not connection: raise ValueError('Connect this identity to a trusted settlement genesis first')
        endpoint = endpoint_url(connection['api'])
        from private_network import read_private
        manifest = read_private(path.parent / connection['manifest'], packets.key)
        if digest(manifest) != connection['genesis']: raise ValueError('Local settlement genesis was modified')
        observer = Ledger(path.parent / 'settlement-client', packets.directory, manifest, packets.key, packets.cert, voting=False)
        # Only locally verified certificates can change the displayed balance.
        for _ in range(1001):
            height = observer.status()['height']
            page = fetch(endpoint, '/settlement/certificates?after=' + str(height))
            certificates = page['certificates']
            if not isinstance(page['more'], bool): raise ValueError('Invalid settlement paging flag')
            observer.import_certificates(certificates)
            if not page['more']: break
            if not certificates: raise ValueError('Empty settlement certificate page')
        else:
            raise ValueError('Settlement history exceeds supported limit')
        if action == 'settlement.status':
            return dict(observer.status(packets.identity), message='Locally verified finalized state; the serving peer may still withhold newer certificates')
        if action == 'settlement.receipt':
            return observer.receipt(text(request.get('transaction'), 'transaction ID', 128))
        if action == 'settlement.transfer':
            nonce, amount = request.get('nonce'), request.get('amount')
            recipient = text(request.get('recipient'), 'recipient fingerprint', 64)
            if type(nonce) is not int or nonce <= 0 or type(amount) is not int or amount <= 0:
                raise ValueError('Amount and nonce must be positive integers')
            wallet = Wallet(path.parent / 'wallet.json', path.parent / config['certificate'], path.parent / config['key'])
            outbox = observer.root / ('outbox-' + packets.identity)
            outbox.mkdir(exist_ok=True)
            intent_path = outbox / (str(nonce) + '.json')
            from block_integrity import writer_lock
            with writer_lock(observer.root):
                if intent_path.exists():
                    intent = observer._read(intent_path)
                    from client_debt import invoice_id
                    if intent['body']['recipient'] != recipient or intent['body']['amount'] != amount or intent['body'].get('invoice')!=(invoice_id(request['invoice']) if request.get('invoice') else None):
                        raise ValueError('This nonce already has a different saved transfer; check its receipt before retrying')
                else:
                    intent = wallet.sign_transfer(observer.network, recipient, amount, nonce,invoice=request.get('invoice'))
                    observer._write(intent_path, intent, create=True)
            tx = transaction_id(intent)
            receipt = observer.receipt(tx)
            if receipt['status'] == 'finalized': return dict(receipt, nonce=nonce)
            observer.advertise(intent)
            result = fetch(endpoint, '/settlement/transactions', intent)
            # A peer's claim of finalization is insufficient without its certificate chain.
            return dict(transaction=tx, nonce=nonce, status='advertised', peer_response=result,
                        message='Transfer advertised; refresh finalized state or check its receipt. Do not treat this acknowledgement as payment finality.')
        raise ValueError('Unknown settlement action')

    def automatic_network(self,name,preferred=None):
        paths=list(self.configs.values())
        if preferred is not None:paths=[Path(preferred)]+[p for p in paths if p!=Path(preferred)]
        for path in paths:
            raw=json.loads(path.read_text(encoding='utf-8'))
            settings=raw.get('ui_settings',{});enrollment=raw.get('enrollment',{})
            candidates=[]
            if settings.get('issuer_api') and settings.get('issuer_peer'):candidates.append((settings['issuer_peer'],settings['issuer_api']))
            if enrollment.get('complete'):candidates.append((enrollment['peer'],enrollment['endpoint']))
            for identity,url in settings.get('worker_endpoints',{}).items():
                member=raw.get('members',{}).get(identity,{})
                if not member.get('revoked') and 'result' in member.get('permissions',[]):candidates.append((identity,url))
            for identity,url in candidates:
                member=raw.get('members',{}).get(identity,{})
                if member.get('revoked'):continue
                return self.remote_network(dict(name=name,endpoint=url,peer_fingerprint=identity))
        raise ValueError('No trusted peer is connected yet. Connect to a peer first; network certificates and settings will then be installed automatically.')

    def remote_network(self, request):
        name = request.get('name')
        if not isinstance(name, str) or not re.fullmatch('[a-z][a-z0-9_-]{0,47}', name):
            raise ValueError('Invalid local network name')
        endpoint = text(request.get('endpoint'), 'peer API URL', 2048).rstrip('/')
        url = urlsplit(endpoint)
        if (url.scheme not in ('http', 'https') or not url.hostname or url.username or url.password or
                url.path not in ('', '/') or url.query or url.fragment):
            raise ValueError('Use the peer API base URL, e.g. http://peer.example.net:8782')
        expected = text(request.get('peer_fingerprint'), 'expected peer fingerprint', 64).lower()
        if not re.fullmatch('[a-f0-9]{64}', expected):
            raise ValueError('Expected peer SHA-256 fingerprint must be 64 hexadecimal characters')
        path = self.identities / name / 'peer.json'
        if not path.exists():
            enroll(path.parent, name + '-pending')
            config = json.loads(path.read_text())
            config['enrollment'] = dict(id=uuid.uuid4().hex, endpoint=endpoint, peer=expected, complete=False)
            save_config(path, config)
        config = json.loads(path.read_text())
        enrollment = config.get('enrollment', {})
        if enrollment.get('endpoint') != endpoint or (enrollment.get('complete') and enrollment.get('peer') != expected):
            raise ValueError('This local name already belongs to another identity/enrollment; choose a new name')
        if not enrollment.get('complete') and enrollment.get('peer') != expected:
            enrollment['peer'] = expected
            save_config(path, config)
        if enrollment.get('complete'):
            return dict(profile=self.add(path), environment=config['environment'], message='This network is already enrolled')
        _, packets = load(path)
        body = dict(version=1, id=enrollment['id'], name=name, certificate=public_pem(packets.cert), timestamp=int(time.time()))
        proof = dict(body=body, signature=base64.b64encode(hpcrypto.sign(packets.key,canonical(body))).decode())
        from peer_transport import NoRedirect
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
        from private_network import PrivateRPC, peer_certificate
        peer = peer_certificate(endpoint, expected)
        receipt = PrivateRPC(endpoint, packets.key, packets.cert, peer).call('enrollment','/networks',proof)
        result, cert = verify_receipt(receipt, expected, enrollment['id'], packets.key.public_key())
        # Prove that the newly issued certificate can enter this network before
        # marking enrollment complete or switching the dashboard to it.
        ready=PrivateRPC(endpoint,packets.key,cert,peer).call(result['environment'],'/network/ready')
        if ready!=dict(environment=result['environment'],peer=expected,client=result['owner']):
            raise ValueError('Peer did not confirm the issued network credentials')
        peers = result['peers']
        if not peers:
            port = result['port']
            if type(port) is not int or not 1 <= port <= 65535 or result['transport'] not in ('udp', 'http'):
                raise ValueError('Invalid peer data endpoint')
            peers = [f'{result["transport"]}://{url.hostname}:{port}']
        settings = validate_settings(dict(environment=result['environment'], bootstrap_peers=peers, database_config=''))
        (path.parent / 'network-owner.pem').write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        (path.parent / 'network-peer.pem').write_text(result['peer_certificate'])
        from private_network import seal
        save_config(path.parent / 'network-receipt.json', seal(receipt,[cert],result['environment'],packets.key,packets.cert,context='enrollment-receipt'))
        config.update(environment=settings['environment'], certificate='network-owner.pem', peers=peers, bootstrap_peers=peers,
                      members={result['owner']: dict(certificate='network-owner.pem', permissions=sorted(PERMISSIONS))})
        config['members'][result['peer']] = dict(certificate='network-peer.pem', permissions=['relay','result'])
        config['peers']=[endpoint]
        config.setdefault('ui_settings',{}).setdefault('worker_endpoints',{})[result['peer']]=endpoint
        config.setdefault('managed_worker_endpoints',{})[result['peer']]=endpoint
        config['enrollment']['complete'] = True
        save_config(path, config)
        return dict(profile=self.add(path), environment=config['environment'], certificate=result['owner'], peers=config['peers'],connected=True,
                    message='Network created on the peer. Certificate and connection settings saved; private key stayed local.')


class ClientServer(Dashboard):
    def __init__(self, port, client):
        self.client = client
        from client_sync import BackgroundSync
        self.client.background_sync=BackgroundSync()
        self.executor = ThreadPoolExecutor(max_workers=4, thread_name_prefix='client-read')
        self.remote_executor = ThreadPoolExecutor(max_workers=2, thread_name_prefix='client-discovery')
        self.write_executor = ThreadPoolExecutor(max_workers=2, thread_name_prefix='client-write')
        self.write_locks={}
        self.tasks = {}
        self.tasks_lock = threading.Lock()
        super().__init__(port, None, None, None, None)
        self.RequestHandlerClass = ClientHandler

    def submit(self, request):
        with self.tasks_lock:
            completed = [key for key, task in self.tasks.items() if task.done()]
            for key in completed[:-50]:
                self.tasks.pop(key, None)
            identifier = uuid.uuid4().hex
            action=request.get('action','')
            reads={'workspace.projects','workspace.load','workspace.results','workspace.files','workspace.file.read','workspace.settings','workspace.wallet','database.tables','database.items','database.get','script.batch.status'}
            if action in reads:executor=self.executor;operation=self.client.execute
            elif action in {'workspace.workers','workspace.preview'}:executor=self.remote_executor;operation=self.client.execute
            else:executor=self.write_executor;operation=self._write
            if sum(not task.done() and getattr(task,'_client_lane',None) is executor for task in self.tasks.values())>=8:
                raise ValueError('Too many pending actions of this type; other controls remain available')
            future=executor.submit(operation, request);future._client_lane=executor
            self.tasks[identifier] = future
            return identifier

    def _write(self,request):
        # Serialize updates to the same owner configuration/wallet, while reads,
        # discovery, network synchronization and other owners remain independent.
        with self.tasks_lock:
            lock=self.write_locks.setdefault(request.get('profile',''),threading.RLock())
        with lock:return self.client.execute(request)

    def server_close(self):
        super().server_close()
        self.executor.shutdown(wait=True, cancel_futures=True)
        self.remote_executor.shutdown(wait=True, cancel_futures=True)
        self.write_executor.shutdown(wait=True, cancel_futures=True)


class ClientHandler(Handler):
    def do_GET(self):
        if not self._local():
            return
        if self.path.startswith('/assets/'):
            import mimetypes
            name=self.path[len('/assets/'):]
            if name not in ('editor.js','app.js','app.css','LICENSES.txt'):
                self.send_error(404);return
            target=Path(__file__).with_name('assets')/name
            if not target.is_file():self.send_error(404);return
            data=target.read_bytes();self.send_response(200)
            self.send_header('Content-Type',mimetypes.guess_type(name)[0] or 'application/octet-stream');self.send_header('Content-Length',str(len(data)))
            self.send_header('X-Content-Type-Options','nosniff');self.send_header('Cache-Control','no-cache');self.end_headers();self.wfile.write(data)
        elif self.path == '/':
            self._reply((Path(__file__).parent/'assets/dashboards/client_shell.html').read_text(encoding='utf-8'), html=True)
        elif self.path == '/api/session':
            self._reply(dict(token=self.server.token, profiles=self.server.client.profiles()))
        elif self.path.startswith('/api/tasks/'):
            with self.server.tasks_lock:
                task = self.server.tasks.get(self.path.rsplit('/', 1)[-1])
            if task is None:
                self.send_error(404)
            elif not task.done():
                self._reply(dict(status='pending'))
            else:
                try:
                    self._reply(dict(status='done', result=task.result()))
                except Exception as error:
                    self._reply(dict(status='error', error=str(error)))
        else:
            self.send_error(404)

    def do_POST(self):
        if not self._local():
            return
        if not secrets.compare_digest(self.headers.get('X-Peer-Token', '').encode(), self.server.token.encode()):
            self.send_error(403)
            return
        if self.path != '/api/action':
            self.send_error(404)
            return
        try:
            size = int(self.headers.get('Content-Length', '0'))
            if self.headers.get('Content-Type') != 'application/json' or not 0 < size <= 2 * 1024 * 1024:
                raise ValueError('Expected a JSON request no larger than 2 MiB')
            raw = self.rfile.read(size)
            if len(raw) != size:
                raise ValueError('Incomplete request')
            value = json.loads(raw, parse_constant=reject_constant)
            if not isinstance(value, dict) or not isinstance(value.get('action'), str):
                raise ValueError('Expected an action object')
            self._reply(dict(task=self.server.submit(value)), status=202)
        except (ValueError, TypeError, OSError) as error:
            self._reply(dict(error=str(error)), status=400)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--config', action='append', type=Path, help='Owner peer.json; repeat for multiple identities')
    parser.add_argument('--identities', type=Path, default=Path(__file__).parent / 'state/clients')
    parser.add_argument('--port', type=int, default=8790)
    args = parser.parse_args()
    configs = args.config or []
    default = Path(__file__).parent / 'state/alpha/peer.json'
    if not configs and default.exists():
        configs = [default]
    server = ClientServer(args.port, Client(configs, args.identities))
    print(f'Client dashboard: http://127.0.0.1:{server.server_port}/', flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == '__main__':
    main()
