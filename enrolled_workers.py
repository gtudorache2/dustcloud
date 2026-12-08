"""Isolated worker queues for networks enrolled by this peer's authority."""
from client_debt import BLOCK_BYTES
from worker_resources import offer as resource_offer
import importlib.util
import sys
import threading
import time

from peer_packets import Packets


class EnrolledWorkers:
    def __init__(self,authority,stopped,ledger=None,slots=2):
        self.authority=authority;self.stopped=stopped;self.ledger=ledger
        self.lock=threading.Lock();self.nodes={};self.threads=[];self.slots=threading.BoundedSemaphore(slots)

    def get(self,scope):
        with self.lock:
            if scope in self.nodes:return self.nodes[scope]
            record=next((r['receipt']['body'] for r in self.authority.records.values() if r['receipt']['body']['environment']==scope),None)
            if record is None:raise PermissionError('This peer has not enrolled that private network')
            parent=self.authority.packets
            root=parent.cert_path.parent/'network-workers'/record['id'];root.mkdir(parents=True,exist_ok=True)
            cert=root/'client.pem';cert.write_text(record['certificate'],encoding='utf-8')
            config=dict(environment=scope,peers=[],private_network=True,snapshot_worker=True,
                        key=str((parent.cert_path.parent/parent.config['key']).resolve()),certificate=str(parent.cert_path),
                        members={parent.identity:dict(certificate=str(parent.cert_path),permissions=['result','function']),
                                 record['owner']:dict(certificate=str(cert),permissions=['run','pip','function'])})
            if parent.config.get('billing_price') is not None:config['billing_price']=parent.config['billing_price']
            from worker_resources import settings
            config.update(settings(parent.config))
            node=Packets(root/'packets',config,config['key'],parent.cert_path)
            node.config['_execution_slots']=self.slots
            from peer_api import poll
            thread=threading.Thread(target=poll,args=(node,),kwargs=dict(stop_event=self.stopped,settlement_ledger=self.ledger),name='network-worker-'+record['id'][:8],daemon=True)
            self.nodes[scope]=node;self.threads.append(thread);thread.start()
            return node

    def quote(self,scope):
        node=self.get(scope);config=node.config
        return dict(version=1,worker=node.identity,environment=scope,ledger=self.ledger.network if self.ledger else None,
                    resources=resource_offer(config),pricing='output-blocks-v1',amount=config.get('billing_price',0),rate=config.get('billing_price',0),block_bytes=BLOCK_BYTES,unit='credits/block',
                    owners=[identity for identity,member in config['members'].items() if 'run' in member['permissions']],valid_until=int(time.time())+60,
                    source_only=False,python_tag=sys.implementation.cache_tag,magic=importlib.util.MAGIC_NUMBER.hex(),busy=bool(config.get('_job_running')),
                    capabilities=['projects-v1','pyc-v1','trace-v1','dbfs','peer_threads','snapshot-v1'])
