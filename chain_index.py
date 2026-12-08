"""Incremental neighboring-link checks and metadata-only block index.

Full ancestry audits belong to a separate periodic scrub, never to download.
The index is a *cache*, not an authorization or settlement consensus source.
"""
import json
import sqlite3
from contextlib import contextmanager
from pathlib import Path
from threading import RLock

from block_integrity import validate_packet, canonical, MalformedData
from protocol_hash import hexdigest
from libraries.storage.coordination import read_slot, write_slot


class ChainIndex:
    def __init__(self, directory):
        self.path = Path(directory) / '.chain-index.sqlite3'
        self.lock = RLock()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as db:
            db.execute('''CREATE TABLE IF NOT EXISTS blocks (
                hash TEXT PRIMARY KEY, channel TEXT NOT NULL, sequence INTEGER NOT NULL,
                previous TEXT NOT NULL, filename TEXT, verified INTEGER NOT NULL DEFAULT 0)''')
            db.execute('CREATE INDEX IF NOT EXISTS chain_step ON blocks(channel, sequence)')

    @contextmanager
    def _connect(self):
        db = sqlite3.connect(self.path, timeout=5)
        try:
            with db:
                yield db
        finally:
            db.close()

    @staticmethod
    def _entry(block, filename=None, verified=False):
        return (block['hash'], json.dumps(block['channel'], separators=(',', ':')),
                block['sequence'], block['previous'], filename, int(verified))

    def add(self, block, filename=None, verified=True):
        """Check immediate neighbors and persist metadata; never traverse ancestry."""
        item = self._entry(block, filename, verified)
        with self.lock, write_slot(resource=self.path), self._connect() as db:
            older = db.execute('SELECT hash FROM blocks WHERE channel=? AND sequence=?',
                               (item[1], item[2] - 1)).fetchall()
            newer = db.execute('SELECT previous FROM blocks WHERE channel=? AND sequence=?',
                               (item[1], item[2] + 1)).fetchall()
            siblings = db.execute('SELECT hash FROM blocks WHERE channel=? AND sequence=?',
                                  (item[1], item[2])).fetchall()
            if older and any(row[0] != item[3] for row in older):
                raise MalformedData('Downloaded block contradicts its local predecessor')
            if newer and any(row[0] != item[0] for row in newer):
                raise MalformedData('Downloaded block contradicts its local successor')
            if siblings and any(row[0] != item[0] for row in siblings):
                raise MalformedData('Conflicting block at the same chain height')
            db.execute('''INSERT INTO blocks(hash,channel,sequence,previous,filename,verified)
                VALUES(?,?,?,?,?,?) ON CONFLICT(hash) DO UPDATE SET
                filename=COALESCE(excluded.filename,blocks.filename),
                verified=MAX(blocks.verified,excluded.verified)''', item)

    def accept(self, raw, filename, opener=None):
        """Verify one packet and its available neighbors, without scanning the store."""
        block = validate_packet(raw, filename)
        if block is None and opener is not None:
            packet = json.loads(raw)
            if packet.get('body', {}).get('header', {}).get('version') == 3:
                block = validate_packet(canonical(opener(packet)))
        if block is not None:
            self.add(block, filename, verified=True)
        return block

    def metadata(self):
        with self.lock, read_slot(resource=self.path), self._connect() as db:
            return [dict(hash=row[0], channel=json.loads(row[1]), sequence=row[2],
                         previous=row[3], verified=bool(row[4])) for row in
                    db.execute('SELECT hash,channel,sequence,previous,verified FROM blocks')]

    def gaps(self):
        """Missing local predecessors; not proof of global unavailability."""
        with self.lock, read_slot(resource=self.path), self._connect() as db:
            rows = db.execute('''SELECT b.hash,b.previous FROM blocks b LEFT JOIN blocks p
                ON b.previous=p.hash WHERE b.sequence>1 AND p.hash IS NULL''').fetchall()
            return [dict(hash=hash_, missing=previous) for hash_, previous in rows]

    def rebuild(self, verified_blocks):
        """Refresh from a completed full periodic audit; preserve metadata-only entries."""
        with self.lock, write_slot(resource=self.path), self._connect() as db:
            for block in verified_blocks:
                item = self._entry(block, None, True)
                db.execute('''INSERT INTO blocks(hash,channel,sequence,previous,filename,verified)
                    VALUES(?,?,?,?,?,?) ON CONFLICT(hash) DO UPDATE SET verified=1''', item)
