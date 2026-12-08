"""Periodically fetch and apply pinned, signed certificate permissions."""
import json
from pathlib import Path
import urllib.request

from cryptography import x509
from trust_service import verify


def refresh(packets,config_path):
    config=packets.config
    url=config.get('trust_registry_url')
    anchor=config.get('trust_anchor')
    if not url and not anchor:return False
    if not url or not anchor:raise ValueError('Both trust_registry_url and trust_anchor are required')
    if not url.startswith(('http://','https://')):raise ValueError('Invalid trust registry URL')
    from urllib.parse import urlsplit
    parsed=urlsplit(url)
    if parsed.username or parsed.password or parsed.fragment or parsed.query or parsed.path not in ('/trust/registry','/public-registry.json'):
        raise ValueError('Invalid trust registry endpoint')
    base=Path(config_path).resolve().parent
    pinned=Path(anchor)
    if not pinned.is_absolute():pinned=base/pinned
    state=base/'trust-registry-state.json'
    minimum=json.loads(state.read_text())['epoch'] if state.exists() else 0
    opener=urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(url,timeout=4) as response:
        raw=response.read(1024*1024+1)
    if len(raw)>1024*1024:raise ValueError('Trust registry exceeds 1 MiB')
    body=verify(json.loads(raw),pinned,minimum)
    if body['epoch']==minimum and state.exists() and hasattr(packets,'_trust_managed'):return False
    # Adopt matching bootstrap pins only after verifying the signed registry.
    # Registry permissions and revocations then supersede those local copies.
    current=set(getattr(packets,'_trust_managed',set()))
    own=packets.identity
    additions={}
    for identity,client in body['clients'].items():
        if identity==own:continue
        if identity in config['members'] and identity not in current:
            from peer_packets import fingerprint
            local=x509.load_pem_x509_certificate((base/config['members'][identity]['certificate']).read_bytes())
            if fingerprint(local)!=identity:
                raise ValueError('Trust identity conflicts with a locally configured member: '+identity)
        cert=x509.load_pem_x509_certificate(client['certificate'].encode())
        filename='trusted-client-'+identity+'.pem'
        # CA issuance alone does not admit clients to private traffic. Preserve
        # admission explicitly provisioned by bootstrap/local configuration,
        # including on later refreshes; registry revocation still wins.
        local_member=config['members'].get(identity)
        private_admitted=local_member is not None and not local_member.get('trust_client',False)
        additions[identity]=dict(certificate=str(base/filename),permissions=client['permissions'],revoked=client['revoked'],
                                 trust_client=('peer:connect' not in client['permissions'] and not private_admitted))
    from trust_service import atomic
    for identity,client in body['clients'].items():
        if identity in additions:
            atomic(base/('trusted-client-'+identity+'.pem'),client['certificate'].encode())
    from private_network import register,from_packets
    next_members={k:v for k,v in config['members'].items() if k not in current}
    next_members.update(additions)
    if len(next_members)>128:raise ValueError('Trusted clients exceed the peer certificate-recipient limit (128)')
    # Persist epoch only after the verified membership changes are ready.
    config['members']=next_members
    packets._trust_managed=set(additions)
    packets.private=from_packets(packets)
    packets.private.public_network=config['environment']
    packets.private.public_members=lambda:packets.config['members']
    register(packets.directory,packets.private)
    atomic(state,dict(epoch=body['epoch'],authority=body['authority']))
    return True
