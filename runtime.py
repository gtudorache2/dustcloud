"""Owner certificates, mTLS database service, and per-database Python environments."""
import argparse
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ipaddress
import json
import os
from pathlib import Path
import re
import ssl
import subprocess
import sys
import tempfile
import threading
import uuid

HERE = Path(__file__).resolve().parent
MAX_REQUEST = 1024 * 1024

def read_json(path):
    return json.loads(Path(path).read_text(encoding='utf-8'))

def save_json(path, value):
    path = Path(path)
    tmp = path.parent / ('.pending-' + uuid.uuid4().hex)
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600 if os.name != 'nt' else 0o666)
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as out:
            json.dump(value, out, allow_nan=False)
            out.flush()
            os.fsync(out.fileno())
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)

def private_dir(path):
    path = Path(path)
    path.mkdir(parents=True, exist_ok=True)
    if os.name == 'nt':
        import csv
        result = subprocess.run(['whoami', '/user', '/fo', 'csv', '/nh'], check=True,
                                capture_output=True, text=True)
        sid = next(csv.reader(result.stdout.splitlines()))[1]
        subprocess.run(['icacls', str(path), '/inheritance:r', '/grant:r',
                        f'*{sid}:(OI)(CI)F', '*S-1-5-18:(OI)(CI)F'],
                       check=True, capture_output=True)
    else:
        path.chmod(0o700)
    return path.resolve()

@contextmanager
def exclusive(path):
    # OS locks are released on process death; there are no stale lock directories.
    with open(path, 'a+b') as lock:
        if lock.tell() == 0:
            lock.write(b'0'); lock.flush()
        lock.seek(0)
        if os.name == 'nt':
            import msvcrt
            msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            import fcntl
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        try:
            yield
        finally:
            lock.seek(0)
            if os.name == 'nt':
                msvcrt.locking(lock.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                fcntl.flock(lock, fcntl.LOCK_UN)

def name_check(name):
    if not re.fullmatch(r'[a-z][a-z0-9_-]{0,47}', name):
        raise ValueError('Database names: lowercase letter followed by up to 47 letters, digits, _ or -')
    return name

def cert_tools():
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID
    return x509, hashes, serialization, ec, NameOID, ExtendedKeyUsageOID

def issue(root, common_name, role, output, server_names=()):
    x509, hashes, serialization, ec, NameOID, EKU = cert_tools()
    key = ec.generate_private_key(ec.SECP256R1())
    now = datetime.now(timezone.utc)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    builder = (x509.CertificateBuilder().subject_name(subject).public_key(key.public_key())
        .serial_number(x509.random_serial_number()).not_valid_before(now-timedelta(minutes=5))
        .not_valid_after(now+timedelta(days=365 if role != 'ca' else 3650)))
    if role == 'ca':
        issuer, signing_key = subject, key
        builder = builder.add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        builder = builder.add_extension(x509.KeyUsage(False, False, False, False, False,
                                                       True, True, None, None), critical=True)
    else:
        issuer_cert = x509.load_pem_x509_certificate((root/'ca.pem').read_bytes())
        signing_key = serialization.load_pem_private_key((root/'ca.key').read_bytes(), password=None)
        issuer = issuer_cert.subject
        builder = builder.add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        builder = builder.add_extension(x509.ExtendedKeyUsage(
            [EKU.SERVER_AUTH if role == 'server' else EKU.CLIENT_AUTH]), critical=True)
        if role == 'server':
            names = []
            for item in server_names:
                try: names.append(x509.IPAddress(ipaddress.ip_address(item)))
                except ValueError: names.append(x509.DNSName(item))
            builder = builder.add_extension(x509.SubjectAlternativeName(names), critical=False)
    builder = builder.add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
    builder = builder.add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(signing_key.public_key()), critical=False)
    cert = builder.issuer_name(issuer).sign(signing_key, hashes.SHA256())
    prefix = 'ca' if role == 'ca' else role
    key_file = output / (prefix + '.key')
    fd = os.open(key_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600 if os.name != 'nt' else 0o666)
    with os.fdopen(fd, 'wb') as stream:
        stream.write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                       serialization.NoEncryption()))
    (output / (prefix + '.pem')).write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    return cert.fingerprint(hashes.SHA256()).hex()

def initialize(root, names):
    candidate = Path(root)
    if candidate.exists() and any(candidate.iterdir()):
        raise ValueError('Initialize into a new or empty private server directory')
    root = private_dir(root)
    with exclusive(root/'admin.lock'):
        if (root/'registry.json').exists() or (root/'ca.key').exists():
            raise ValueError('Server is already initialized; existing identities are never overwritten')
        issue(root, 'Hole Punch database authority', 'ca', root)
        issue(root, 'Hole Punch database server', 'server', root, names)
        private_dir(root/'databases')
        save_json(root/'registry.json', {'version': 1, 'databases': {}})
    return root

def create(root, owners, name, endpoint, interpreter):
    name_check(name)
    root, owners = Path(root).resolve(), Path(owners).resolve()
    from urllib.parse import urlsplit
    if urlsplit(endpoint).scheme != 'https':
        raise ValueError('Endpoint must use HTTPS')
    with exclusive(root/'admin.lock'):
        registry = read_json(root/'registry.json')
        if name in registry['databases'] or (owners/name).exists():
            raise ValueError('Database or owner environment already exists')
        owner = private_dir(owners/name)
        subprocess.run([interpreter, '-I', '-m', 'venv', '--without-pip', str(owner/'.venv')], check=True, timeout=120)
        fingerprint = issue(root, 'database-owner:' + name + ':' + uuid.uuid4().hex, 'owner', owner)
        (owner/'ca.pem').write_bytes((root/'ca.pem').read_bytes())
        save_json(owner/'identity.json', {'database': name, 'endpoint': endpoint})
        save_json(owner/'environment.json', {'variables': {}, 'timeout_seconds': 60, 'packages': []})
        store_id = uuid.uuid4().hex
        registry['databases'][name] = {'store': store_id, 'fingerprint': fingerprint, 'enabled': True}
        save_json(root/'registry.json', registry)
    return owner

def revoke(root, name):
    with exclusive(root/'admin.lock'):
        registry = read_json(root/'registry.json')
        registry['databases'][name]['enabled'] = False
        save_json(root/'registry.json', registry)

def service(root, backend, host, port):
    root, backend = Path(root).resolve(), Path(backend).resolve()
    if not backend.is_file():
        raise ValueError('Compiled Pascal database executable is missing')
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(root/'server.pem', root/'server.key')
    context.load_verify_locations(cafile=str(root/'ca.pem'))
    context.verify_mode = ssl.CERT_REQUIRED
    locks = {}; guard = threading.Lock()
    class Handler(BaseHTTPRequestHandler):
        def handle(self):
            try: super().handle()
            except (ssl.SSLError, ConnectionError, TimeoutError):
                pass  # Invalid certificates and abandoned handshakes are expected rejection paths.
        def setup(self):
            super().setup()
            self.connection.settimeout(10)
        def log_message(self, fmt, *args):
            sys.stderr.write('database-api: ' + fmt % args + '\n')
        def reply(self, code, value):
            raw = json.dumps(value, allow_nan=False).encode('utf-8')
            if len(raw) > MAX_REQUEST:
                code, raw = 413, b'{"ok":false,"error":"Response too large; use smaller tables"}'
            self.send_response(code)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Content-Length', str(len(raw)))
            self.end_headers(); self.wfile.write(raw)
        def do_POST(self):
            if self.path != '/v1/database':
                return self.reply(404, {'ok': False, 'error': 'Not found'})
            try:
                if self.headers.get('Transfer-Encoding'):
                    raise ValueError('Chunked requests are not supported')
                length = int(self.headers.get('Content-Length', '-1'))
                if not 0 < length <= MAX_REQUEST:
                    return self.reply(413, {'ok': False, 'error': 'Invalid request size'})
                raw = self.rfile.read(length)
                if len(raw) != length: raise ValueError('Incomplete request')
                request = json.loads(raw)
                if not isinstance(request, dict): raise ValueError('Expected JSON object')
                name = name_check(request.get('database', ''))
                fingerprint = hashlib.sha256(self.connection.getpeercert(binary_form=True)).hexdigest()
                registry = read_json(root/'registry.json')['databases']
                entry = registry.get(name)
                if not entry or not entry['enabled'] or entry['fingerprint'] != fingerprint:
                    return self.reply(403, {'ok': False, 'error': 'Certificate does not own this database'})
                if request.get('op') not in ('tables','create_table','get','put','delete','items'):
                    raise ValueError('Unknown operation')
                for field in ('table', 'key'):
                    if field in request and not isinstance(request[field], str):
                        raise ValueError(field + ' must be a string')
                # The client can never choose a disk path, command, or another identity.
                store_id = entry['store']
                if not re.fullmatch('[a-f0-9]{32}', store_id): raise ValueError('Invalid server store ID')
                with guard: lock = locks.setdefault(store_id, threading.Lock())
                if not lock.acquire(timeout=5):
                    return self.reply(503, {'ok': False, 'error': 'Database is busy'})
                try:
                    with exclusive(root/'databases'/(store_id+'.lock')):
                        result = subprocess.run([str(backend), '--python-rpc',
                            str(root/'databases'/(store_id+'.json'))],
                            input=json.dumps(request, allow_nan=False, ensure_ascii=False)+'\n', text=True,
                            encoding='utf-8', capture_output=True, timeout=10)
                    response = json.loads(result.stdout)
                    self.reply(200 if response.get('ok') else 400, response)
                finally: lock.release()
            except (ValueError, TypeError, KeyError) as error:
                self.reply(400, {'ok': False, 'error': str(error)})
            except subprocess.TimeoutExpired:
                self.reply(504, {'ok': False, 'error': 'Database operation timed out; verify state before retrying writes'})
            except Exception as error:
                self.log_message('Request failed: %s', error)
                self.reply(503, {'ok': False, 'error': 'Database service unavailable'})
    class Server(ThreadingHTTPServer):
        daemon_threads = True
        slots = threading.BoundedSemaphore(32)
        def process_request(self, request, address):
            if not self.slots.acquire(blocking=False):
                request.close()
                return
            try: super().process_request(request, address)
            except BaseException:
                self.slots.release()
                raise
        def process_request_thread(self, request, address):
            try: super().process_request_thread(request, address)
            finally: self.slots.release()
        def get_request(self):
            # TLS handshake in handler threads prevents one stalled handshake blocking accept().
            conn, address = super().get_request()
            conn.settimeout(5)
            return context.wrap_socket(conn, server_side=True, do_handshake_on_connect=False), address
    return Server((host, port), Handler)

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    subs = parser.add_subparsers(dest='command', required=True)
    init = subs.add_parser('init'); init.add_argument('--root', required=True)
    init.add_argument('--server-name', action='append', default=['localhost','127.0.0.1'])
    new = subs.add_parser('create'); new.add_argument('name')
    new.add_argument('--root', required=True); new.add_argument('--owners', required=True)
    new.add_argument('--endpoint', default='https://localhost:8443')
    new.add_argument('--python', default=sys.executable)
    rev = subs.add_parser('revoke'); rev.add_argument('name'); rev.add_argument('--root', required=True)
    srv = subs.add_parser('serve'); srv.add_argument('--root', required=True)
    srv.add_argument('--backend', required=True); srv.add_argument('--host', default='127.0.0.1')
    srv.add_argument('--port', type=int, default=8443)
    args = parser.parse_args()
    if args.command == 'init': print(initialize(args.root, args.server_name))
    elif args.command == 'create': print(create(args.root,args.owners,args.name,args.endpoint,args.python))
    elif args.command == 'revoke': revoke(Path(args.root),args.name); print('Certificate access revoked')
    else:
        with exclusive(Path(args.root)/'service.lock'):
            server = service(args.root,args.backend,args.host,args.port)
            print('mTLS database service:', server.server_address, flush=True)
            try: server.serve_forever()
            finally: server.server_close()

if __name__ == '__main__':
    try: main()
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        sys.exit(str(error))
