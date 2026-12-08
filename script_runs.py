"""Durable, client-authorized whole-script repetitions across a selected worker set."""
import base64
import json
from pathlib import Path
import re
import uuid

from peer_packets import canonical,Database,fingerprint
from private_network import open_envelope
from settlement import digest,write_record
from block_integrity import writer_lock


def selection(request,packets):
    workers=request.get('workers');runs=request.get('runs')
    if not isinstance(workers,list) or not 1<=len(workers)<=16 or len(set(workers))!=len(workers):raise ValueError('Select 1–16 distinct workers')
    if type(runs) is not int or not 1<=runs<=128:raise ValueError('Total runs must be 1–128')
    for worker in workers:
        member=packets.config['members'].get(worker)
        if worker==packets.identity or not member or member.get('revoked') or 'result' not in member.get('permissions',[]):raise ValueError('Every worker must be pinned with result permission')
    return workers,[workers[i%len(workers)] for i in range(runs)]


def code_payload(request):
    timeout=request.get('timeout',60)
    if type(timeout) is not int or not 1<=timeout<=300:raise ValueError('Timeout must be 1–300 seconds')
    kind=request.get('format','source');value=request.get('code')
    if not isinstance(value,str):raise ValueError('Provide script source or base64 bytecode')
    if kind=='source':code=value.encode()
    elif kind=='bytecode':code=base64.b64decode(value,validate=True)
    else:raise ValueError('Unknown script format')
    if not 0<len(code)<=1024*1024:raise ValueError('Script must contain 1 byte to 1 MiB')
    payload=dict(code=base64.b64encode(code).decode(),format=kind,timeout=timeout)
    for key in ('files','compiled','entry','source_root','python_tag','magic','debug','packages'):
        if key in request:payload[key]=request[key]
    if 'files' in payload:
        from project_runner import validate_project
        validate_project(payload['files'],payload.get('entry'))
        if kind!='source' or payload['files'][payload['entry']].encode()!=code:raise ValueError('Project entry differs from submitted code')
    if 'compiled' in payload:
        from project_compile import validate_compiled
        validate_compiled(payload['compiled'],payload.get('entry'),payload.get('magic'))
        if kind!='bytecode' or base64.b64decode(payload['compiled'][payload['entry']],validate=True)!=code:raise ValueError('Compiled entry differs from submitted bytecode')
    return code,payload


def prices_for(request,workers,slots):
    prices=request.get('prices',{})
    if not isinstance(prices,dict) or set(prices)!=set(workers):raise ValueError('Provide an approved per-run price for each selected worker (0 for unbilled)')
    if any(type(v) is not int or not 0<=v<=2**63-1 for v in prices.values()):raise ValueError('Approved prices must be nonnegative integers')
    max_blocks=request.get('max_blocks',16)
    if type(max_blocks) is not int or not 1<=max_blocks<=64:raise ValueError('Approve 1–64 output blocks per run')
    total=sum(prices[w]*max_blocks for w in slots)
    if total>2**63-1:raise ValueError('Total approved cost is too large')
    return prices,total


class ScriptBatch:
    def __init__(self,path,packets):
        self.root=Path(path).parent/'script-batches';self.root.mkdir(exist_ok=True)
        self.packets=packets
    def read(self,path):
        message,cert=open_envelope(json.loads(path.read_text()),self.packets.key)
        if fingerprint(cert)!=self.packets.identity or message['context']!='script-batch' or message['scope']!=self.packets.config['environment']:raise ValueError('Invalid batch owner or environment')
        return message['payload']
    def write(self,path,value,create=False):
        write_record(path,self.packets.private.seal(value,self.packets.config['environment'],context='script-batch',recipients=[self.packets.cert]),create=create)
    def path(self,identifier):
        if not isinstance(identifier,str) or not re.fullmatch('[a-f0-9]{32}',identifier):raise ValueError('Expected a 32-character batch ID')
        return self.root/(identifier+'.json')
    def queue(self,request,raw):
        if self.packets.private is None:raise ValueError('Script batches require private packets')
        workers,slots=selection(request,self.packets);code,payload=code_payload(request);prices,total=prices_for(request,workers,slots)
        identifier=request.get('batch');path=self.path(identifier)
        terms=dict(workers=workers,slots=slots,payload=payload,prices=prices,max_blocks=request.get('max_blocks',16),ledger=raw.get('settlement',{}).get('genesis'))
        if total and (payload['format']!='source' and 'compiled' not in payload or not terms['ledger']):raise ValueError('Paid batches require an authorized project and a private ledger')
        with writer_lock(self.root):
            if path.exists():
                plan=self.read(path)
                if plan['terms']!=digest(terms):raise ValueError('Batch ID already belongs to different script, workers, prices or run count')
            else:
                snapshot=Database(self.packets)._state()
                entries=[]
                from client_debt import make_budget
                for index,worker in enumerate(slots):
                    job=uuid.uuid5(uuid.UUID(identifier),str(index)).hex
                    value=dict(run_context=dict(batch=identifier,index=index,total=len(slots),worker=worker,request=job))
                    if prices[worker]:
                        from project_runner import execution_fields
                        value['billing']=make_budget(self.packets,worker,terms['ledger'],prices[worker],code,job=job,snapshot=snapshot,execution=execution_fields(payload) if 'files' in payload or 'compiled' in payload else None,max_blocks=terms['max_blocks'])
                    entries.append(dict(request=job,worker=worker,index=index,price=prices[worker],payload=value))
                plan=dict(batch=identifier,terms=digest(terms),total_approved=total,payload=payload,snapshot=snapshot,entries=entries,published=[])
                # Durable before publication; retries retain the same job IDs and signed budgets.
                self.write(path,plan,create=True)
            error=None
            for entry in plan['entries']:
                if entry['request'] in plan['published']:continue
                value=dict(plan['payload'],**entry['payload'])
                if plan['snapshot'] is not None:value['snapshot']=plan['snapshot']
                try:self.packets._put('run',value,entry['worker'],replicate=False,identifier=entry['request'])
                except Exception as failure:error=str(failure);break
                plan['published'].append(entry['request']);self.write(path,plan)
        self.packets.replicate()
        return dict(batch=identifier,total_runs=len(slots),queued=len(plan['published']),total_approved=plan['total_approved'],error=error,
                    status='queued' if error is None else 'partially_queued',
                    requests=[{k:e[k] for k in ('request','worker','index','price')} for e in plan['entries']],
                    message='Independent runs queued across selected workers. Each worker executes its script queue sequentially; different workers can run simultaneously.')
    def status(self,identifier,refresh=True):
        plan=self.read(self.path(identifier));results={}
        for header,value in self.packets.read(replicate=False,kinds={'result'}):
            if header['kind']=='result' and isinstance(value,dict) and not value.get('function_result'):
                key=(value.get('request'),header['sender'])
                if not value.get('unlocked') or key not in results:results[key]=value
        runs=[]
        for entry in plan['entries']:
            result=results.get((entry['request'],entry['worker']))
            runs.append(dict(request=entry['request'],worker=entry['worker'],index=entry['index'],status='result_received' if result is not None else 'waiting' if entry['request'] in plan['published'] else 'not_queued',result=result))
        if refresh and any(r['result'] is None for r in runs):
            self.packets.replicate()
            if not getattr(self.packets,'_replicate_async',None):return self.status(identifier,refresh=False)
        return dict(batch=identifier,runs=runs,total=len(runs),received=sum(r['result'] is not None for r in runs))
