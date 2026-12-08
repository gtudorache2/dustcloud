#!/usr/bin/env python3
"""Bootstrap a NEW Dustcloud public network; no settlement consensus genesis.

Usage: python bootstrap_new_network.py /absolute/new/directory [--peers 5]
Does not start services or modify an existing installation.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import secrets
import shlex
import shutil
import sys
from datetime import datetime, timezone

from peer_api import enroll
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.x509.oid import NameOID
from trust_service import init as init_ca, client_keygen, change, install_client


def write_json(path, data):
    with open(path, 'x', encoding='utf-8') as f:
        json.dump(data, f, indent=2, sort_keys=True)
        f.write('\n')


def bootstrap(destination, count=5, base_udp=8782, ca_port=8789):
    if not 1 <= count <= 10:
        raise ValueError('peer count must be between 1 and 10')
    if not (1024 <= base_udp <= 64000 and base_udp + count * 10 + 3 < 65535):
        raise ValueError('base UDP port is out of range')
    if not 1024 <= ca_port <= 65535:
        raise ValueError('authority port is out of range')
    destination = Path(destination).expanduser().resolve()
    source = Path(__file__).resolve().parent
    if destination == source or source in destination.parents or destination in source.parents:
        raise ValueError('destination must be independent of the Dustcloud source tree')
    if destination.exists():
        raise FileExistsError('Refusing to reuse existing directory: ' + str(destination))
    destination.mkdir(mode=0o700, parents=True)
    try:
        os.chmod(destination, 0o700)
        network = 'dustcloud-' + secrets.token_hex(8)
        authority = destination / 'authority'
        ca_fp = init_ca(authority, 'Dustcloud ' + network + ' CA')
        nodes = []
        for i in range(count):
            root = destination / f'peer-{i+1}'
            enroll(root, network)
            # Provision a peer communication identity from the pinned CA.
            # Never grant public peers block:create, database or worker rights.
            key=serialization.load_pem_private_key((root/'owner.key').read_bytes(),password=None)
            csr=(x509.CertificateSigningRequestBuilder()
                 .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,f'Dustcloud {i+1}')]))
                 .sign(key,hashes.SHA256()))
            (root/'peer.csr').write_bytes(csr.public_bytes(serialization.Encoding.PEM))
            identity, issued = change(authority,csr=root/'peer.csr',permissions=['peer:connect'])
            (root/'owner.pem').write_text(issued,encoding='utf-8')
            # Replace the identity-derived entry, retaining its local permissions.
            cfg_path=root/'peer.json'
            cfg=json.loads(cfg_path.read_text())
            cfg['members']={identity:dict(certificate='owner.pem',permissions=['database','block:create','run','pip','result','wallet'])}
            cfg_path.write_text(json.dumps(cfg,indent=2)+'\n')
            shutil.copyfile(authority / 'authority.pem', root / 'authority.pem')
            endpoint = f'udp://127.0.0.1:{base_udp + i*10}'
            nodes.append(dict(name=f'peer-{i+1}', identity=identity, endpoint=endpoint,
                              config=str(root / 'peer.json'), udp_port=base_udp+i*10,
                              api_port=base_udp+i*10+1, dashboard_port=base_udp+i*10+2))
        endpoints = [node['endpoint'] for node in nodes]
        registry_url = f'http://127.0.0.1:{ca_port}/trust/registry'
        for node in nodes:
            path = Path(node['config'])
            cfg = json.loads(path.read_text())
            cfg['trust_anchor'] = 'authority.pem'
            cfg['trust_registry_url'] = registry_url
            cfg['bootstrap_peers'] = [peer for peer in endpoints if peer != node['endpoint']]
            cfg['peers'] = cfg['bootstrap_peers'][:]
            path.write_text(json.dumps(cfg, indent=2) + '\n', encoding='utf-8')
        client = destination / 'client'
        client_keygen(client, 'Dustcloud bootstrap client')
        client_fp, client_pem = change(authority, csr=client/'client.csr',
                                      permissions=['database','block:create','wallet','run','pip','result'])
        (client/'client-issued.pem').write_text(client_pem, encoding='utf-8')
        install_client(client, client/'client-issued.pem', network, endpoints,
                       authority_pem=(authority/'authority.pem').read_bytes(), registry_url=registry_url)
        # Worker discovery is distinct from public UDP peer discovery. The
        # authenticated worker market needs both a pinned certificate and a
        # reachable HTTP worker API endpoint for each worker.
        client_config_path = client / 'peer.json'
        client_config = json.loads(client_config_path.read_text(encoding='utf-8'))
        worker_endpoints = {}
        for node in nodes:
            worker_id = node['identity']
            cert_name = node['name'] + '-worker.pem'
            shutil.copyfile(destination / node['name'] / 'owner.pem', client / cert_name)
            client_config['members'][worker_id] = dict(
                certificate=cert_name, permissions=['result'], revoked=False)
            worker_endpoints[worker_id] = f'http://127.0.0.1:{node["api_port"]}'
        client_config.setdefault('ui_settings', {})['worker_endpoints'] = worker_endpoints
        client_config['managed_worker_endpoints'] = worker_endpoints.copy()
        client_config_path.write_text(json.dumps(client_config, indent=2) + '\n', encoding='utf-8')
        # Each worker must recognize the authorized client as a potential job
        # owner; the client cert must never be granted worker or peer privileges.
        for node in nodes:
            root = destination / node['name']
            shutil.copyfile(client / 'client.pem', root / 'bootstrap-client.pem')
            cfg_path = root / 'peer.json'
            cfg = json.loads(cfg_path.read_text(encoding='utf-8'))
            cfg['members'][client_fp] = dict(
                certificate='bootstrap-client.pem',
                permissions=['database', 'block:create', 'wallet', 'run', 'pip', 'result'],
                revoked=False)
            cfg_path.write_text(json.dumps(cfg, indent=2) + '\n', encoding='utf-8')
        # This is a deployment fingerprint, not a quorum settlement genesis.
        manifest = dict(format='dustcloud-public-bootstrap-v1', network=network,
                        created_utc=datetime.now(timezone.utc).isoformat(),
                        authority_fingerprint=ca_fp, client_fingerprint=client_fp,
                        peer_identities={node['name']:node['identity'] for node in nodes},
                        endpoints=endpoints, settlement_genesis=None)
        canonical=json.dumps(manifest, sort_keys=True, separators=(',', ':')).encode('utf-8')
        manifest['bootstrap_sha256']=hashlib.sha256(canonical).hexdigest()
        write_json(destination/'network-bootstrap.json', manifest)
        python=shlex.quote(sys.executable)
        py_peer=shlex.quote(str(source/'peer.py'))
        py_trust=shlex.quote(str(source/'trust_service.py'))
        scripts=[]
        ca_command=f'{python} {py_trust} serve {shlex.quote(str(authority))} --host 127.0.0.1 --port {ca_port}'
        scripts.append(('start-authority.sh',ca_command))
        for node in nodes:
            command=(f'{python} {py_peer} --config {shlex.quote(node["config"])} '
                     f'--environment {shlex.quote(network)} --host 0.0.0.0 --port {node["udp_port"]} '
                     f'--api-port {node["api_port"]} --dashboard-port {node["dashboard_port"]} '
                     f'--worker')
            scripts.append((f'start-{node["name"]}.sh',command))
        for filename,command in scripts:
            script=destination/filename
            script.write_text('#!/usr/bin/env bash\nset -euo pipefail\nexec '+command+'\n', encoding='utf-8')
            script.chmod(0o700)
        readme=(
            f'New Dustcloud public network: {network}\n'
            f'Authority fingerprint: {ca_fp}\n'
            f'Client fingerprint: {client_fp}\n\n'
            'Start the authority first in its own terminal using ./start-authority.sh.\n'
            'Then run ./start-peer-1.sh through ./start-peer-'+str(count)+'.sh in separate terminals.\n'
            f'Client config: {client / "peer.json"}\n'
            'Use the client dashboard with its own configuration, not a peer config.\n'
            'The peers have separate state and databases under their individual directories.\n'
            'UDP workers bind to all interfaces (0.0.0.0) for the WSL test; HTTP APIs remain loopback-only.\n'
            'Restrict UDP ports with a firewall and adjust advertised addresses before remote deployment.\n'
            'Client worker APIs and public worker certificates are already registered in client/peer.json.\n'
            'Do not copy the authority private key onto peers or publish this directory.\n\n'
            'IMPORTANT: This bootstraps a public replication network, NOT a consensus settlement genesis.\n'
            'The optional Dustcloud settlement subsystem requires at least 11 distinct validators.\n'
        )
        (destination/'README_START.txt').write_text(readme, encoding='utf-8')
        return manifest
    except BaseException:
        # Never delete a partial initialization automatically: keys may have been issued.
        print('Bootstrap failed; inspect the partial NEW directory: '+str(destination), file=sys.stderr)
        raise


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('destination', help='Path to a brand-new, nonexistent directory')
    parser.add_argument('--peers', type=int, default=5)
    parser.add_argument('--udp-port', type=int, default=8782)
    parser.add_argument('--authority-port', type=int, default=8789)
    args=parser.parse_args()
    manifest=bootstrap(args.destination, args.peers, args.udp_port, args.authority_port)
    print('Created network:',manifest['network'])
    print('Bootstrap manifest checksum:',manifest['bootstrap_sha256'])
    print('Open README_START.txt in the destination directory for startup instructions.')


if __name__=='__main__':main()
