"""Permissioned rotating-committee settlement with durable, single-vote slots.

Safety-first prototype: no view changes, validator reconfiguration, or private
amount proofs. An unavailable/equivocating leader can halt its slot.
"""
import argparse
import base64
import hashlib
from protocol_hash import hexdigest as hp_hexdigest, digest as hp_digest, HEX_SIZE as HASH_HEX_SIZE
import json
import os
from pathlib import Path
import re
import secrets
import time

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
import protocol_crypto as hpcrypto
from block_integrity import writer_lock
from certificate_wallet import verify_transfer, MAX_AMOUNT
from peer_packets import canonical, fingerprint, certificate

COMMITTEE = 10
QUORUM = 7
LIMIT = 10000


def write_record(path, value, create=False):
    """Flush signing decisions before publication, including rename metadata."""
    path = Path(path)
    temporary = path.parent / ('.settlement-' + secrets.token_hex(16) + '.tmp')
    try:
        descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(descriptor, 'wb') as stream:
            stream.write(canonical(value)); stream.flush(); os.fsync(stream.fileno())
        if os.name == 'nt':
            import ctypes
            from ctypes import wintypes
            kernel = ctypes.WinDLL('kernel32', use_last_error=True)
            move = kernel.MoveFileExW
            move.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD]
            move.restype = wintypes.BOOL
            if not move(str(temporary), str(path), 0x8 | (0 if create else 0x1)):
                raise ctypes.WinError(ctypes.get_last_error())
        else:
            if create: os.link(temporary, path)
            else: os.replace(temporary, path)
            descriptor = os.open(path.parent, os.O_RDONLY | getattr(os, 'O_DIRECTORY', 0))
            try: os.fsync(descriptor)
            finally: os.close(descriptor)
    finally:
        temporary.unlink(missing_ok=True)


class SafetyViolation(ValueError):
    pass


def hex64(value):
    return isinstance(value, str) and re.fullmatch('[a-f0-9]{64}', value) is not None

def hexhash(value):
    return isinstance(value, str) and re.fullmatch('[a-f0-9]{128}', value) is not None


def digest(value, domain=b''):
    return hp_hexdigest(domain + canonical(value))


def transaction_id(transfer):
    return digest(transfer['body'], b'hole-settlement-transaction-v1\0')


def proposal_id(proposal):
    return digest(proposal['body'], b'hole-settlement-proposal-v1\0')


def sign(body, key, domain):
    return base64.b64encode(hpcrypto.sign(key, domain + canonical(body))).decode()


def verify(body, signature, cert, domain):
    hpcrypto.verify(cert.public_key(), base64.b64decode(signature, validate=True), domain + canonical(body))


def validate_manifest(manifest):
    if not isinstance(manifest, dict) or set(manifest) not in ({'format', 'network', 'seed', 'validators', 'allocations'}, {'format', 'network', 'seed', 'validators', 'allocations', 'members'}):
        raise ValueError('Invalid settlement genesis fields')
    if manifest['format'] != 'hole-settlement-genesis-v1' or not isinstance(manifest['network'], str) or not 1 <= len(manifest['network']) <= 128 or not hex64(manifest['seed']):
        raise ValueError('Invalid settlement genesis metadata')
    roster = manifest['validators']
    if not isinstance(roster, dict) or not 11 <= len(roster) <= 128:
        raise ValueError('Settlement needs 11–128 explicitly pinned validators so its ten-peer committee can rotate')
    keys, certs = set(), {}
    for identity, pem in roster.items():
        if not hex64(identity) or not isinstance(pem, str) or len(pem) > 16384 or 'PRIVATE KEY' in pem:
            raise ValueError('Invalid validator public certificate')
        cert = x509.load_pem_x509_certificate(pem.encode())
        key = cert.public_key()
        if not isinstance(key, ec.EllipticCurvePublicKey) or not isinstance(key.curve, ec.SECP256R1) or fingerprint(cert) != identity:
            raise ValueError('Validator fingerprint/key mismatch')
        numbers = key.public_numbers()
        if (numbers.x, numbers.y) in keys:
            raise ValueError('Validator slots must use distinct public keys')
        keys.add((numbers.x, numbers.y)); certs[identity] = cert
    allocations = manifest['allocations']
    if not isinstance(allocations, dict) or len(allocations) > 10000:
        raise ValueError('Invalid genesis allocations')
    if any(not hex64(owner) or type(amount) is not int or not 0 <= amount <= MAX_AMOUNT for owner, amount in allocations.items()) or sum(allocations.values()) > MAX_AMOUNT:
        raise ValueError('Invalid genesis supply')
    if set(allocations) & set(roster):
        raise ValueError('Validator keys must be separate from spending accounts')
    for identity, value in manifest.get('members', {}).items():
        member = x509.load_pem_x509_certificate(value.encode())
        if fingerprint(member) != identity or not isinstance(member.public_key(), ec.EllipticCurvePublicKey) or not isinstance(member.public_key().curve, ec.SECP256R1):
            raise ValueError('Invalid private-network member certificate')
    return certs


class Ledger:
    def __init__(self, root, packet_store, manifest, key=None, cert=None, voting=True, members=None):
        self.manifest = manifest
        self.certs = validate_manifest(manifest)
        self.network = digest(manifest)
        self.root = Path(root) / self.network
        self.packet_store = Path(packet_store)
        for path in (self.root, self.root / 'commits', self.root / 'votes', self.root / 'proposals', self.packet_store):
            path.mkdir(parents=True, exist_ok=True)
        self.key, self.cert = key, cert
        self.identity = fingerprint(cert) if cert is not None else None
        if key is not None and cert is not None and key.public_key().public_numbers() != cert.public_key().public_numbers():
            raise ValueError('Settlement signing key/certificate mismatch')
        self.voting = voting and self.identity in self.certs and key is not None
        # Schedule is fixed by trusted genesis, not client-selected or transaction-grindable.
        self.order = sorted(self.certs, key=lambda identity: hp_digest(bytes.fromhex(manifest['seed']) + bytes.fromhex(identity)))
        self.last_error = ''
        if key is None or cert is None:
            raise ValueError('A client or peer certificate/key is required for a private ledger')
        from private_network import PrivateContext
        self.private = PrivateContext(key, cert)
        readers = list(self.certs.values()) + [x509.load_pem_x509_certificate(value.encode()) for value in manifest.get('members', {}).values()] + list(members or [])
        self.private.add(self.network, readers)

    def _write(self, path, value, create=False):
        envelope = self.private.seal(value, self.network, context='ledger-file', recipients=[self.cert])
        write_record(path, envelope, create)

    def _read(self, path):
        return self.private.open(json.loads(Path(path).read_text()), context='ledger-file')['payload']

    def committee(self, height):
        if type(height) is not int or height < 1:
            raise ValueError('Invalid settlement height')
        start = (height - 1) % len(self.order)
        return [self.order[(start + i) % len(self.order)] for i in range(COMMITTEE)]

    def initial(self):
        return dict(height=0, head=self.network, timestamp=0,
                    balances=dict(self.manifest['allocations']), nonces={})

    def transition(self, state, transfer, at):
        body = verify_transfer(transfer, self.network, now=at)
        sender, recipient, amount = body['sender'], body['recipient'], body['amount']
        if sender in self.certs or recipient in self.certs:
            raise ValueError('Validator keys cannot be spending accounts; use a separate wallet identity')
        if body['nonce'] != state['nonces'].get(sender, 0) + 1:
            raise ValueError('Transaction nonce is already spent or not the next nonce')
        if state['balances'].get(sender, 0) < amount:
            raise ValueError('Insufficient finalized balance')
        balances, nonces = dict(state['balances']), dict(state['nonces'])
        balances[sender] = balances.get(sender, 0) - amount
        balances[recipient] = balances.get(recipient, 0) + amount
        nonces[sender] = body['nonce']
        updated=dict(balances=balances, nonces=nonces)
        if 'paid_invoices' in state or 'invoice' in body:
            paid=dict(state.get('paid_invoices',{}));jobs=dict(state.get('paid_jobs',{}))
            if 'invoice' in body:
                from client_debt import verify_invoice
                invoice=verify_invoice(transfer['invoice'],self.network)
                job=digest([invoice['owner'],invoice['worker'],invoice['job']])
                if body['invoice'] in paid or job in jobs:raise ValueError('This job debt has already been settled')
                paid[body['invoice']]=transaction_id(transfer);jobs[job]=body['invoice']
            updated.update(paid_invoices=paid,paid_jobs=jobs)
        return updated

    def validate_proposal(self, proposal, state, live=False):
        if not isinstance(proposal, dict) or set(proposal) != {'kind', 'body', 'transfer', 'signature'} or proposal['kind'] != 'proposal':
            raise ValueError('Invalid proposal schema')
        body = proposal['body']
        if set(body) != {'version', 'network', 'height', 'parent', 'timestamp', 'transaction', 'state_root', 'leader'}:
            raise ValueError('Invalid proposal fields')
        if (body['version'] != 1 or body['network'] != self.network or type(body['height']) is not int or
                body['height'] != state['height'] + 1 or body['height'] > LIMIT or body['parent'] != state['head']):
            raise ValueError('Proposal does not extend the finalized parent')
        if type(body['timestamp']) is not int or body['timestamp'] < state['timestamp']:
            raise ValueError('Invalid proposal timestamp')
        if live and not time.time() - 300 <= body['timestamp'] <= time.time() + 30:
            raise ValueError('Proposal is outside the live voting window')
        if live:
            verify_transfer(proposal['transfer'], self.network, now=int(time.time()))
        committee = self.committee(body['height'])
        if body['leader'] != committee[0]:
            raise ValueError('Proposal not from this slot’s designated leader')
        verify(body, proposal['signature'], self.certs[body['leader']], b'hole-settlement-proposal-v1\0')
        if transaction_id(proposal['transfer']) != body['transaction']:
            raise ValueError('Proposal transaction hash mismatch')
        updated = self.transition(state, proposal['transfer'], body['timestamp'])
        if digest(updated) != body['state_root']:
            raise ValueError('Proposal state root mismatch')
        return dict(updated, height=body['height'], head=proposal_id(proposal), timestamp=body['timestamp'])

    def validate_vote(self, vote, proposal):
        if not isinstance(vote, dict) or set(vote) != {'kind', 'body', 'signature'} or vote['kind'] != 'vote':
            raise ValueError('Invalid vote schema')
        body = vote['body']; height = proposal['body']['height']
        if (set(body) != {'version', 'network', 'height', 'proposal', 'validator'} or body['version'] != 1 or
                body['network'] != self.network or type(body['height']) is not int or body['height'] != height or
                body['proposal'] != proposal_id(proposal) or body['validator'] not in self.committee(height)):
            raise ValueError('Vote does not match this proposal/committee')
        verify(body, vote['signature'], self.certs[body['validator']], b'hole-settlement-vote-v1\0')
        return body['validator']

    def validate_certificate(self, receipt, state):
        if not isinstance(receipt, dict) or set(receipt) != {'kind', 'proposal', 'votes'} or receipt['kind'] != 'certificate':
            raise ValueError('Invalid finalization certificate schema')
        updated = self.validate_proposal(receipt['proposal'], state)
        votes = receipt['votes']
        if not isinstance(votes, list) or not QUORUM <= len(votes) <= COMMITTEE:
            raise ValueError('Finalization requires seven distinct committee signatures')
        identities = [self.validate_vote(vote, receipt['proposal']) for vote in votes]
        if len(set(identities)) != len(identities):
            raise ValueError('Duplicate validator signatures do not count toward quorum')
        return updated

    def _view(self):
        if (self.root / 'halt.json').exists():
            raise SafetyViolation('Conflicting valid certificates were detected; settlement is halted')
        state = self.initial(); history, snapshots = [], [state]
        files = sorted((self.root / 'commits').glob('*.json'))
        if len(files) > LIMIT:
            raise SafetyViolation('Settlement history limit exceeded')
        for number, path in enumerate(files, 1):
            if path.name != f'{number:010d}.json':
                raise SafetyViolation('Finalized history has a gap or unexpected file')
            receipt = self._read(path)
            state = self.validate_certificate(receipt, state)
            history.append(receipt); snapshots.append(state)
        # Durable checkpoint prevents a missing tail from quietly becoming an older balance.
        checkpoint = self.root / 'checkpoint.json'
        if checkpoint.exists():
            last = self._read(checkpoint)
            if last['height'] > state['height'] or (last['height'] == state['height'] and last['head'] != state['head']):
                raise SafetyViolation('Finalized checkpoint is missing or contradicts local history')
        return state, history, snapshots

    def _objects(self):
        objects = {}
        for path in self.packet_store.iterdir():
            if not re.fullmatch('[A-F0-9]{128}', path.name):
                continue
            try:
                with path.open('rb') as stream: raw = stream.read(6 * 1024 * 1024 + 1)
                if len(raw) > 6 * 1024 * 1024 or hp_hexdigest(raw).upper() != path.name:
                    continue
                message = self.private.open(json.loads(raw), context='packet')
                if message['scope'] != self.network: continue
                obj = message['payload']
                if obj['kind'] in ('transaction', 'proposal', 'vote', 'certificate'):
                    objects[digest(obj)] = obj
            except (ValueError, OSError, KeyError, TypeError):
                continue
        return list(objects.values())

    def _publish(self, obj):
        identifier = digest(obj)
        cache = self.root / 'advertisements'
        cache.mkdir(exist_ok=True)
        saved = cache / (identifier + '.json')
        if saved.exists():
            packet = json.loads(saved.read_text())
            if digest(self.private.open_packet(packet)) != identifier: raise ValueError('Advertisement cache was modified')
        else:
            packet = self.private.seal(obj, self.network)
            write_record(saved, packet, create=True)
        raw = canonical(packet)
        if len(raw) > 6 * 1024 * 1024:
            raise ValueError('Private settlement advertisement too large')
        path = self.packet_store / hp_hexdigest(raw).upper()
        if not path.exists():
            if sum(p.stat().st_size for p in self.packet_store.iterdir() if p.is_file()) + len(raw) > 256 * 1024 * 1024:
                raise ValueError('Packet storage quota exceeded')
            write_record(path, packet)
        return identifier

    def advertise(self, transfer):
        with writer_lock(self.root):
            state, history, _ = self._view()
            tx = transaction_id(transfer)
            if any(receipt['proposal']['body']['transaction'] == tx for receipt in history):
                return dict(transaction=tx, status='finalized')
            self.transition(state, transfer, int(time.time()))
            self._publish(dict(kind='transaction', transfer=transfer))
            return dict(transaction=tx, status='advertised', message='Broadcast queued; payment is not finalized until a quorum certificate is verified')

    def _commit(self, receipt, state):
        updated = self.validate_certificate(receipt, state)
        self._write(self.root / 'commits' / f'{updated["height"]:010d}.json', receipt, create=True)
        self._write(self.root / 'checkpoint.json', dict(height=updated['height'], head=updated['head']))
        self._publish(receipt)
        return updated

    def tick(self):
        with writer_lock(self.root):
            state, history, snapshots = self._view()
            objects = self._objects()
            certificates = [obj for obj in objects if obj.get('kind') == 'certificate']
            # A valid conflicting certificate is evidence of assumption/key failure.
            for receipt in certificates:
                try:
                    height = receipt['proposal']['body']['height']
                    if type(height) is int and 1 <= height <= state['height']:
                        other = self.validate_certificate(receipt, snapshots[height - 1])
                        if other['head'] != snapshots[height]['head']:
                            self._write(self.root / 'halt.json', dict(first=history[height - 1], second=receipt))
                            raise SafetyViolation('Two valid conflicting quorum certificates; refusing to choose a branch')
                except SafetyViolation:
                    raise
                except Exception:
                    continue
            while state['height'] < LIMIT:
                candidates = []
                for receipt in certificates:
                    try:
                        updated = self.validate_certificate(receipt, state)
                        candidates.append((receipt, updated))
                    except Exception:
                        continue
                if not candidates:
                    break
                if len({updated['head'] for _, updated in candidates}) > 1:
                    self._write(self.root / 'halt.json', dict(certificates=[c for c, _ in candidates]))
                    raise SafetyViolation('Conflicting quorum certificates; settlement halted')
                receipt, _ = candidates[0]
                state = self._commit(receipt, state)
            if not self.voting or state['height'] >= LIMIT:
                return self._status(state)
            height = state['height'] + 1
            committee = self.committee(height)
            if self.identity not in committee:
                return self._status(state)
            # One leader per slot; durable proposal prevents restart equivocation.
            proposal_path = self.root / 'proposals' / f'{height:010d}.json'
            if self.identity == committee[0]:
                if proposal_path.exists():
                    proposal = self._read(proposal_path); self.validate_proposal(proposal, state)
                    self._publish(proposal)
                    objects.append(proposal)
                else:
                    pending = []
                    for obj in objects:
                        if obj.get('kind') != 'transaction': continue
                        try:
                            updated = self.transition(state, obj['transfer'], int(time.time()))
                            pending.append((transaction_id(obj['transfer']), obj['transfer'], updated))
                        except Exception:
                            continue
                    if pending:
                        tx, transfer, updated = min(pending, key=lambda item: item[0])
                        body = dict(version=1, network=self.network, height=height, parent=state['head'],
                                    timestamp=max(int(time.time()), state['timestamp']), transaction=tx,
                                    state_root=digest(updated), leader=self.identity)
                        proposal = dict(kind='proposal', body=body, transfer=transfer,
                                        signature=sign(body, self.key, b'hole-settlement-proposal-v1\0'))
                        self._write(proposal_path, proposal, create=True)
                        self._publish(proposal); objects.append(proposal)
            proposals, live_proposals = {}, set()
            for obj in objects:
                if obj.get('kind') != 'proposal': continue
                try:
                    self.validate_proposal(obj, state)
                    proposals[proposal_id(obj)] = obj
                    try:
                        self.validate_proposal(obj, state, live=True)
                        live_proposals.add(proposal_id(obj))
                    except Exception:
                        pass
                except Exception:
                    continue
            vote_path = self.root / 'votes' / f'{height:010d}.json'
            if vote_path.exists():
                vote = self._read(vote_path)
                self._publish(vote); objects.append(vote)
            elif len(proposals) == 1 and next(iter(proposals)) in live_proposals:
                proposal = next(iter(proposals.values()))
                # Advertise the transaction before advertising an approval of it.
                self._publish(dict(kind='transaction', transfer=proposal['transfer']))
                body = dict(version=1, network=self.network, height=height,
                            proposal=proposal_id(proposal), validator=self.identity)
                vote = dict(kind='vote', body=body, signature=sign(body, self.key, b'hole-settlement-vote-v1\0'))
                self._write(vote_path, vote, create=True)
                self._publish(vote); objects.append(vote)
            for proposal in proposals.values():
                votes = {}
                for obj in objects:
                    if obj.get('kind') != 'vote': continue
                    try: votes[self.validate_vote(obj, proposal)] = obj
                    except Exception: continue
                if len(votes) >= QUORUM:
                    receipt = dict(kind='certificate', proposal=proposal, votes=[votes[k] for k in sorted(votes)])
                    state = self._commit(receipt, state)
                    break
            return self._status(state)

    def _status(self, state):
        committee = self.committee(state['height'] + 1)
        return dict(network=self.manifest['network'], ledger=self.network, height=state['height'], head=state['head'],
                    timestamp=state['timestamp'], committee=committee, leader=committee[0], quorum=QUORUM,
                    validator=self.voting, total_supply=sum(self.manifest['allocations'].values()),
                    mode='permissioned-single-vote-slots', automatic_leader_failover=False)

    def status(self, owner=None):
        with writer_lock(self.root):
            state, _, _ = self._view()
            result = self._status(state)
            if owner is not None:
                if not hex64(owner): raise ValueError('Invalid account fingerprint')
                result['account'] = dict(owner=owner, balance=state['balances'].get(owner, 0), next_nonce=state['nonces'].get(owner, 0) + 1)
            return result

    def certificates(self, after=0):
        if type(after) is not int or after < 0: raise ValueError('Invalid certificate cursor')
        with writer_lock(self.root):
            _, history, _ = self._view()
            return dict(certificates=history[after:after + 10], more=len(history) > after + 10)

    def receipt(self, transaction):
        if not hexhash(transaction): raise ValueError('Invalid transaction ID')
        with writer_lock(self.root):
            _, history, _ = self._view()
            for receipt in history:
                if receipt['proposal']['body']['transaction'] == transaction:
                    return dict(status='finalized', transaction=transaction, certificate=receipt)
            return dict(status='not_finalized', transaction=transaction)

    def invoice_receipt(self, invoice):
        if not hexhash(invoice):raise ValueError('Invalid invoice ID')
        with writer_lock(self.root):
            _,history,_=self._view()
            for receipt in history:
                if receipt['proposal']['transfer']['body'].get('invoice')==invoice:
                    return dict(status='finalized',invoice=invoice,transaction=receipt['proposal']['body']['transaction'],certificate=receipt)
            return dict(status='not_finalized',invoice=invoice)

    def import_certificates(self, certificates):
        if not isinstance(certificates, list) or len(certificates) > 10:
            raise ValueError('Expected at most ten certificates per page')
        with writer_lock(self.root):
            state, _, _ = self._view()
            for receipt in certificates:
                state = self._commit(receipt, state)
            return self._status(state)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--network', required=True)
    parser.add_argument('--validator', action='append', type=Path, required=True)
    parser.add_argument('--allocation', action='append', default=[], help='OWNER_FINGERPRINT=INTEGER_UNITS')
    parser.add_argument('--member', action='append', type=Path, default=[], help='Authorized private client/worker public certificate')
    parser.add_argument('--seed', default=None)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    validators = {}
    for path in args.validator:
        cert = certificate(path)
        validators[fingerprint(cert)] = cert.public_bytes(serialization.Encoding.PEM).decode()
    allocations = {}
    for item in args.allocation:
        owner, amount = item.split('=', 1)
        if owner in allocations: parser.error('Duplicate genesis allocation')
        allocations[owner] = int(amount)
    manifest = dict(format='hole-settlement-genesis-v1', network=args.network, seed=args.seed or secrets.token_hex(32),
                    validators=validators, allocations=allocations,
                    members={fingerprint(certificate(path)): path.read_text() for path in args.member})
    validate_manifest(manifest)
    from private_network import seal
    readers = list(validate_manifest(manifest).values()) + [certificate(path) for path in args.member]
    write_record(args.output, seal(manifest,readers,digest(manifest),context='genesis'), create=True)
    print(json.dumps(dict(genesis=digest(manifest), output=str(args.output)), indent=2))


if __name__ == '__main__':
    main()
