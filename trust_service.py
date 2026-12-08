"""Certificate issuing authority and signed client trust registry.

The authority's signing key is local. Client keys never enter this service.
The public registry may be mirrored over untrusted HTTP: signatures are checked
against a separately pinned CA certificate and monotonically increasing epochs.
"""
import argparse
import base64
from datetime import datetime, timedelta, timezone
import json
import os
import ipaddress
from pathlib import Path
import re
import secrets
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

ALLOWED=frozenset({'database','block:create','run','pip','result','wallet','settlement','function','relay','peer:connect'})


from libraries.core.serialization import canonical
from libraries.security.identity import fingerprint


def pem(cert):
    return cert.public_bytes(serialization.Encoding.PEM).decode()




def atomic(path,content):
    from settlement import write_record
    path=Path(path)
    if isinstance(content,bytes):
        import uuid
        temporary=path.with_name('.trust-'+uuid.uuid4().hex+'.tmp')
        try:
            with open(temporary,'xb') as stream:
                os.chmod(temporary,0o600)
                stream.write(content)
                stream.flush();os.fsync(stream.fileno())
            os.replace(temporary,path)
        finally:temporary.unlink(missing_ok=True)
    else:write_record(path,content)


def load_authority(directory):
    directory=Path(directory)
    cert=x509.load_pem_x509_certificate((directory/'authority.pem').read_bytes())
    key=serialization.load_pem_private_key((directory/'authority.key').read_bytes(),password=None)
    if not isinstance(key,ec.EllipticCurvePrivateKey) or key.public_key().public_numbers()!=cert.public_key().public_numbers():
        raise ValueError('Authority certificate and key do not match')
    if not cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca:
        raise ValueError('Authority certificate must be a CA certificate')
    return cert,key


def init(directory,name='Peer Client Trust Authority'):
    directory=Path(directory)
    directory.mkdir(mode=0o700,parents=True,exist_ok=True)
    if any(directory.iterdir()):raise FileExistsError('Authority directory must be empty')
    key=ec.generate_private_key(ec.SECP256R1())
    now=datetime.now(timezone.utc)
    subject=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,name)])
    cert=(x509.CertificateBuilder().subject_name(subject).issuer_name(subject).public_key(key.public_key())
          .serial_number(x509.random_serial_number()).not_valid_before(now-timedelta(minutes=1))
          .not_valid_after(now+timedelta(days=3650))
          .add_extension(x509.BasicConstraints(ca=True,path_length=0),critical=True)
          .add_extension(x509.KeyUsage(digital_signature=True,content_commitment=False,key_encipherment=False,
                                      data_encipherment=False,key_agreement=False,key_cert_sign=True,crl_sign=True,
                                      encipher_only=False,decipher_only=False),critical=True)
          .sign(key,hashes.SHA256()))
    atomic(directory/'authority.key',key.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption()))
    atomic(directory/'authority.pem',cert.public_bytes(serialization.Encoding.PEM))
    atomic(directory/'registry.json',dict(version=1,epoch=0,authority=fingerprint(cert),clients={}))
    publish(directory)
    return fingerprint(cert)


def client_keygen(directory,name):
    directory=Path(directory);directory.mkdir(parents=True,exist_ok=True)
    if not re.fullmatch('[A-Za-z0-9_. -]{1,64}',name):raise ValueError('Invalid client name')
    key_path=directory/'client.key';csr_path=directory/'client.csr'
    if key_path.exists() or csr_path.exists():raise FileExistsError('Client identity already exists')
    key=ec.generate_private_key(ec.SECP256R1())
    csr=(x509.CertificateSigningRequestBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,name)]))
         .sign(key,hashes.SHA256()))
    atomic(key_path,key.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption()))
    atomic(csr_path,csr.public_bytes(serialization.Encoding.PEM))
    from hp_certificate import CertificateBuilder
    now=datetime.now(timezone.utc)
    hp=(CertificateBuilder().subject_name(csr.subject).issuer_name(csr.subject).public_key(key.public_key())
        .serial_number(x509.random_serial_number()).not_valid_before(now-timedelta(minutes=1))
        .not_valid_after(now+timedelta(days=365)).sign(key))
    atomic(directory/'client.hp.pem',hp.public_bytes(serialization.Encoding.PEM))
    return str(csr_path)


def install_client(directory,certificate,environment,peers=(),authority_pem=None,registry_url=None):
    """Prepare a client identity for the existing peer CLI without moving keys."""
    directory=Path(directory)
    key=serialization.load_pem_private_key((directory/'client.key').read_bytes(),None)
    cert=x509.load_pem_x509_certificate(Path(certificate).read_bytes())
    if cert.public_key().public_numbers()!=key.public_key().public_numbers():
        raise ValueError('Issued client certificate does not match local private key')
    if authority_pem:
        ca=x509.load_pem_x509_certificate(authority_pem.encode() if isinstance(authority_pem,str) else authority_pem)
        if cert.issuer!=ca.subject:raise ValueError('Client certificate was not issued by the selected authority')
        ca.public_key().verify(cert.signature,cert.tbs_certificate_bytes,ec.ECDSA(cert.signature_hash_algorithm))
    if not (directory/'client.hp.pem').is_file():raise ValueError('Missing HP application certificate')
    if (directory/'peer.json').exists():raise FileExistsError('Client config already exists')
    from peer_api import load
    atomic(directory/'client.pem',cert.public_bytes(serialization.Encoding.PEM))
    identity=fingerprint(cert)
    config=dict(environment=environment,store='packets',key='client.key',certificate='client.pem',hp_certificate='client.hp.pem',
                peers=list(peers),bootstrap_peers=list(peers),private_network=True,
                members={identity:dict(certificate='client.pem',permissions=['database','block:create','wallet','run','pip','result'])})
    if authority_pem and registry_url:
        atomic(directory/'authority.pem',authority_pem.encode() if isinstance(authority_pem,str) else authority_pem)
        config.update(trust_anchor='authority.pem',trust_registry_url=registry_url)
    atomic(directory/'peer.json',config)
    load(directory/'peer.json')
    return identity


def load_registry(directory):
    return json.loads((Path(directory)/'registry.json').read_text())


def publish(directory):
    directory=Path(directory)
    cert,key=load_authority(directory)
    registry=load_registry(directory)
    if registry['authority']!=fingerprint(cert):raise ValueError('Registry authority mismatch')
    envelope=dict(body=registry,signature=base64.b64encode(key.sign(b'peer-trust-registry-v1\0'+canonical(registry),ec.ECDSA(hashes.SHA256()))).decode())
    atomic(directory/'public-registry.json',envelope)
    return envelope


def change(directory,*,csr=None,permissions=(),revoke=None,days=365):
    directory=Path(directory);cert,key=load_authority(directory)
    registry=load_registry(directory)
    if csr is not None:
        request=x509.load_pem_x509_csr(Path(csr).read_bytes())
        if not request.is_signature_valid:raise ValueError('Invalid certificate request signature')
        if not isinstance(request.public_key(),ec.EllipticCurvePublicKey) or not isinstance(request.public_key().curve,ec.SECP256R1):
            raise ValueError('Client CSR must use P-256')
        if len(request.subject.get_attributes_for_oid(NameOID.COMMON_NAME))!=1:
            raise ValueError('Client CSR requires one common name')
        if request.extensions:raise ValueError('Client CSR extensions are not accepted')
        if not 1<=days<=365:raise ValueError('Client validity must be 1–365 days')
        permissions=set(permissions)
        if not permissions or not permissions<=ALLOWED:raise ValueError('Invalid client permissions')
        if 'block:create' in permissions and 'database' not in permissions:
            raise ValueError('block:create requires database permission')
        now=datetime.now(timezone.utc)
        issued=(x509.CertificateBuilder().subject_name(request.subject).issuer_name(cert.subject).public_key(request.public_key())
                .serial_number(x509.random_serial_number()).not_valid_before(now-timedelta(minutes=1))
                .not_valid_after(min(now+timedelta(days=days),cert.not_valid_after_utc))
                .add_extension(x509.BasicConstraints(ca=False,path_length=None),critical=True)
                .add_extension(x509.KeyUsage(digital_signature=True,content_commitment=False,key_encipherment=False,
                                            data_encipherment=False,key_agreement=True,key_cert_sign=False,crl_sign=False,
                                            encipher_only=False,decipher_only=False),critical=True)
                .sign(key,hashes.SHA256()))
        identity=fingerprint(issued)
        registry['clients'][identity]=dict(certificate=pem(issued),permissions=sorted(permissions),revoked=False)
    elif revoke is not None:
        identity=revoke.lower()
        if identity not in registry['clients']:raise ValueError('Unknown client fingerprint')
        registry['clients'][identity]['revoked']=True
    else:raise ValueError('Issue or revoke a certificate')
    registry['epoch']+=1
    atomic(directory/'registry.json',registry)
    publish(directory)
    return identity, (pem(issued) if csr is not None else None)


def verify(envelope,anchor,minimum_epoch=0):
    cert=x509.load_pem_x509_certificate(Path(anchor).read_bytes()) if isinstance(anchor,(Path,str)) else anchor
    body=envelope['body']
    if not isinstance(body,dict) or set(body)!={'version','epoch','authority','clients'} or body['version']!=1:
        raise ValueError('Invalid registry format')
    if body['authority']!=fingerprint(cert) or type(body['epoch']) is not int or body['epoch']<minimum_epoch:
        raise ValueError('Untrusted or rolled-back registry')
    cert.public_key().verify(base64.b64decode(envelope['signature'],validate=True),b'peer-trust-registry-v1\0'+canonical(body),ec.ECDSA(hashes.SHA256()))
    if len(body['clients'])>128:raise ValueError('Registry has too many clients for this peer protocol')
    for identity,entry in body['clients'].items():
        client=x509.load_pem_x509_certificate(entry['certificate'].encode())
        if identity!=fingerprint(client):raise ValueError('Client certificate fingerprint mismatch')
        if client.issuer!=cert.subject:raise ValueError('Client certificate not issued by authority')
        cert.public_key().verify(client.signature,client.tbs_certificate_bytes,ec.ECDSA(client.signature_hash_algorithm))
        # Expiration is enforced when a client uses its certificate; expired
        # entries must not prevent other revocations from propagating.
        if not set(entry['permissions'])<=ALLOWED or type(entry['revoked']) is not bool:
            raise ValueError('Invalid client authorization')
    return body


def serve(directory,host='127.0.0.1',port=8789):
    directory=Path(directory)
    admin_enabled=host in ('localhost','127.0.0.1','::1')
    token=secrets.token_urlsafe(32)
    mutation_lock=threading.RLock()
    class Handler(BaseHTTPRequestHandler):
        def _admin_allowed(self):
            from urllib.parse import urlsplit
            try:
                hostname=self.headers.get('Host','').split(':')[0]
                origin=self.headers.get('Origin')
                return (admin_enabled and ipaddress.ip_address(self.client_address[0]).is_loopback and
                        hostname in ('127.0.0.1','localhost','[::1]') and
                        (not origin or urlsplit(origin).hostname in ('127.0.0.1','localhost','::1')))
            except (ValueError,TypeError):return False
        def _send(self,code,payload,content_type='application/json'):
            self.send_response(code);self.send_header('Content-Type',content_type)
            self.send_header('Cache-Control','no-store');self.send_header('X-Frame-Options','DENY')
            self.send_header('Content-Length',str(len(payload)));self.end_headers();self.wfile.write(payload)
        def _authorized(self):
            return self._admin_allowed() and secrets.compare_digest(self.headers.get('X-Trust-Admin',''),token)
        def do_GET(self):
            if self.path=='/trust/registry':
                self._send(200,(directory/'public-registry.json').read_bytes());return
            if self.path=='/trust/authority':
                self._send(200,(directory/'authority.pem').read_bytes(),'application/x-pem-file');return
            if self.path=='/admin' and self._admin_allowed():
                html=(Path(__file__).parent/'assets/dashboards/trust_dashboard.html').read_text().replace('__ADMIN_TOKEN__',json.dumps(token))
                self._send(200,html.encode(),'text/html; charset=utf-8');return
            if self.path=='/admin/state' and self._authorized():
                body=load_registry(directory)
                clients=[]
                for identity,value in sorted(body['clients'].items()):
                    cert=x509.load_pem_x509_certificate(value['certificate'].encode())
                    name=cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value
                    clients.append(dict(identity=identity,name=name,permissions=value['permissions'],revoked=value['revoked']))
                self._send(200,canonical(dict(epoch=body['epoch'],authority=body['authority'],clients=clients)));return
            self.send_error(404)
        def do_POST(self):
            if self.path not in ('/admin/issue','/admin/revoke') or not self._authorized():
                self.send_error(403);return
            try:
                length=int(self.headers.get('Content-Length','0'))
                if not 0<length<=32768:raise ValueError('Invalid request length')
                request=json.loads(self.rfile.read(length))
                with mutation_lock:
                    if self.path=='/admin/revoke':
                        identity,_=change(directory,revoke=request['fingerprint'])
                        result=dict(fingerprint=identity,revoked=True)
                    else:
                        csr=request['csr']
                        if not isinstance(csr,str) or len(csr)>16384 or 'PRIVATE KEY' in csr:
                            raise ValueError('Only a public certificate signing request is accepted')
                        import tempfile
                        with tempfile.TemporaryDirectory(prefix='trust-csr-') as temp:
                            path=Path(temp)/'request.pem';path.write_text(csr)
                            identity,certificate=change(directory,csr=path,permissions=request['permissions'],days=request['days'])
                        result=dict(fingerprint=identity,certificate=certificate)
                self._send(200,canonical(result))
            except (ValueError,TypeError,KeyError,PermissionError) as error:
                self._send(400,canonical(dict(error=str(error)[:250])))
    server=ThreadingHTTPServer((host,port),Handler)
    if admin_enabled:print('Trust administrator dashboard: http://127.0.0.1:'+str(server.server_port)+'/admin',flush=True)
    else:print('Public read-only registry service; administrator dashboard disabled on non-loopback bind',flush=True)
    try:server.serve_forever()
    finally:server.server_close()


def main():
    parser=argparse.ArgumentParser(description='Local client certificate authority and signed trust-list publisher')
    sub=parser.add_subparsers(dest='command',required=True)
    p=sub.add_parser('init');p.add_argument('directory');p.add_argument('--name',default='Peer Client Trust Authority')
    p=sub.add_parser('client-keygen');p.add_argument('directory');p.add_argument('name')
    p=sub.add_parser('install-client');p.add_argument('directory');p.add_argument('certificate');p.add_argument('environment');p.add_argument('--peer',action='append',default=[])
    p=sub.add_parser('issue');p.add_argument('directory');p.add_argument('csr');p.add_argument('--allow',nargs='+',required=True);p.add_argument('--days',type=int,default=365);p.add_argument('--output',required=True)
    p=sub.add_parser('revoke');p.add_argument('directory');p.add_argument('fingerprint')
    p=sub.add_parser('list');p.add_argument('directory')
    p=sub.add_parser('serve');p.add_argument('directory');p.add_argument('--host',default='127.0.0.1');p.add_argument('--port',type=int,default=8789)
    args=parser.parse_args()
    if args.command=='init':print(init(args.directory,args.name))
    elif args.command=='client-keygen':print(client_keygen(args.directory,args.name))
    elif args.command=='install-client':print(install_client(args.directory,args.certificate,args.environment,args.peer))
    elif args.command=='issue':
        identity,certificate=change(args.directory,csr=args.csr,permissions=args.allow,days=args.days)
        atomic(args.output,certificate.encode());print(identity)
    elif args.command=='revoke':print(change(args.directory,revoke=args.fingerprint)[0])
    elif args.command=='list':print(json.dumps(load_registry(args.directory),indent=2))
    else:serve(args.directory,args.host,args.port)


if __name__=='__main__':main()
