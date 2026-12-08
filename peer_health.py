"""Local persistent quarantine, based only on directly observed invalid responses."""
import hashlib
from protocol_hash import hexdigest as hp_hexdigest
import json
from pathlib import Path
import threading
import time

_instances = {}
_lock = threading.Lock()


class PeerHealth:
    def __init__(self, directory):
        self.path = Path(directory) / '.peer-health.json'
        self.lock = threading.RLock()
        self.records = json.loads(self.path.read_text()) if self.path.exists() else {}

    def blocked(self, endpoint):
        with self.lock:
            return self.records.get(endpoint, {}).get('until', 0) > time.time()

    def strike(self, endpoint, evidence):
        digest = hp_hexdigest(str(evidence).encode())
        with self.lock:
            now = time.time()
            if endpoint not in self.records and len(self.records) >= 256:
                oldest = min(self.records, key=lambda key: self.records[key].get('seen', 0))
                del self.records[oldest]
            record = self.records.setdefault(endpoint, {})
            incidents = [item for item in record.get('incidents', []) if now - item['at'] < 300]
            incidents.append(dict(at=now, evidence=digest))
            record.update(incidents=incidents[-16:], seen=now)
            if len(incidents) >= 3:
                record['until'] = now + 900
            from peer import save_config
            save_config(self.path, self.records)

    def summary(self):
        with self.lock:
            return [dict(endpoint=endpoint, strikes=len(record.get('incidents', [])),
                         quarantined_until=record.get('until', 0)) for endpoint, record in self.records.items()]


def health(directory):
    key = str(Path(directory).resolve())
    with _lock:
        if key not in _instances:
            _instances[key] = PeerHealth(directory)
        return _instances[key]
