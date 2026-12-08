"""No SSH: signed packet API for pip configuration, execution, and results."""
import argparse
import base64
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import time
from peer_packets import Packets, Database
from peer_transport import sync

HERE=Path(__file__).resolve().parent

def load(path):
    path=Path(path).resolve()
    config=json.loads(path.read_text())
    # Resolve administrator-selected paths only, never paths from a received job.
    for member in config['members'].values():
        member['certificate']=str((path.parent/member['certificate']).resolve())
    if 'database_config' in config:
        config['database_config']=str((path.parent/config['database_config']).resolve())
    if 'settlement_manifest' in config:
        config['settlement_manifest']=str((path.parent/config['settlement_manifest']).resolve())
    return config, Packets((path.parent/config['store']).resolve(),config,
                          path.parent/config['key'],path.parent/config['certificate'])

def replicate(packets):
    for peer in packets.config.get('peers',[]):
        try: sync(packets.directory,[peer])
        except Exception as error: print('Peer unavailable: '+str(error),file=sys.stderr)

def run_job(packets, request, payload):
    from remote_functions import Broker
    timeout=payload.get('timeout',60)
    if type(timeout) is not int or not 1<=timeout<=300:raise ValueError('Timeout must be 1–300 seconds')
    # The supervisor performs the VM/unprivileged-account check before any pip or script execution.
    snapshot_worker=packets.config.get('snapshot_worker',False)
    if packets.config.get('billing_price') is None and not snapshot_worker:
        if not packets.config.get('database_config'):
            raise ValueError('Worker database_config is missing; provision the owner identity inside the Linux VM and set its peer.json path')
        database_config, database_packets=load(packets.config['database_config'])
        if database_packets.identity != request['sender'] or database_config['environment'] != packets.config['environment']:
            raise ValueError('Job owner does not match the provisioned database identity')
    job=dict(payload)
    job.setdefault('run_context',dict(request=request.get('id'),worker=packets.identity,index=0,total=1,batch=None))
    if not isinstance(job['run_context'],dict):raise ValueError('Invalid run context')
    if job.get('format') not in ('source','bytecode'): raise ValueError('Invalid code format')
    code=base64.b64decode(job['code'],validate=True)
    if len(code)>1024*1024: raise ValueError('Code exceeds 1 MiB')
    from project_runner import validate_project,execution_fields
    if 'compiled' in job:
        import importlib.util
        from project_compile import validate_compiled
        validate_compiled(job['compiled'],job.get('entry'),importlib.util.MAGIC_NUMBER.hex())
        if job.get('python_tag')!=sys.implementation.cache_tag or job.get('magic')!=importlib.util.MAGIC_NUMBER.hex() or base64.b64decode(job['compiled'][job['entry']],validate=True)!=code:raise ValueError('Compiled project does not match this Python interpreter')
    if 'files' in job:
        validate_project(job['files'],job.get('entry'))
        if job['format']!='source' or job['files'][job['entry']].encode()!=code:raise ValueError('Project entry does not match the signed script')
    if packets.config.get('billing_price') is not None:
        from client_debt import verify_budget,BillingStore,hash_value
        from private_network import read_private
        from settlement import digest
        budget=job.get('billing')
        if budget is None:raise ValueError('This worker requires a signed client work budget')
        terms,_=verify_budget(budget)
        if any(k in job for k in ('files','compiled','entry','debug')) and terms.get('execution_hash')!=hash_value(execution_fields(job)):
            raise ValueError('Project files, debug options or dependencies differ from the authorized budget')
        manifest=read_private(packets.config['settlement_manifest'],packets.key)
        if (terms['job']!=request['id'] or terms['owner']!=request['sender'] or terms['worker']!=packets.identity or
                terms.get('pricing')!='output-blocks-v1' or terms.get('rate')!=packets.config['billing_price'] or terms['ledger']!=digest(manifest) or
                terms['code_hash']!=__import__('protocol_hash').hexdigest(code) or
                terms['snapshot_hash']!=hash_value(job.get('snapshot'))):raise ValueError('Worker price, ledger, job, script, or input differs from the authorized budget')
        if not terms['issued_at']<=time.time()<=terms['expires_at']:raise ValueError('Work budget expired')
        if job['format']!='source' and 'compiled' not in job:raise ValueError('Paid bytecode needs a version-matched compiled project')
        from billed_executor import run
        if packets.config.get('database_config'):raise ValueError('Billable workers must not hold an owner database identity; jobs carry encrypted snapshots')
        if not isinstance(job.get('snapshot'),dict):raise ValueError('Billable jobs require an authorized database snapshot')
        with Broker(packets,request['id'],timeout) as broker:
            result=run(code,job['snapshot'],job.get('packages',[]),job.get('timeout',60),
                       [packets.cert_path.parent/packets.config['key']],thread_broker=broker.descriptor(),run_context=job.get('run_context',{}),files=job.get('files'),entry=job.get('entry'),debug=job.get('debug'),compiled=job.get('compiled'),source_root=job.get('source_root'),network=packets.config['environment'],allow_failure=True,memory_limit_mb=packets.config.get('memory_limit_mb',768),resource_config=packets.config)
        result['snapshot_result']=True
        return BillingStore(packets).finish(budget,request,result)
    if snapshot_worker:
        if not isinstance(job.get('snapshot'),dict):raise ValueError('This worker needs an encrypted client database snapshot')
        from billed_executor import run
        with Broker(packets,request['id'],timeout) as broker:
            result=run(code,job['snapshot'],job.get('packages',[]),timeout,
                       [packets.cert_path.parent/packets.config['key']],thread_broker=broker.descriptor(),run_context=job['run_context'],
                       files=job.get('files'),entry=job.get('entry'),debug=job.get('debug'),compiled=job.get('compiled'),source_root=job.get('source_root'),
                       network=packets.config['environment'],allow_failure=True,memory_limit_mb=packets.config.get('memory_limit_mb',768),resource_config=packets.config)
        result['snapshot_result']=True
        return result
    # The supervisor holds owner credentials; all user code runs in a keyless sandbox.
    from billed_executor import run
    compiled=job.get('compiled');entry=job.get('entry')
    if job['format']=='bytecode' and compiled is None:compiled={'main.pyc':job['code']};entry='main.pyc'
    with Broker(packets,request['id'],timeout) as broker:
        result=run(code,Database(database_packets)._state(),job.get('packages',[]),timeout,
                   [packets.cert_path.parent/packets.config['key'],database_packets.cert_path.parent/database_config['key']],
                   thread_broker=broker.descriptor(),run_context=job['run_context'],files=job.get('files'),entry=entry,debug=job.get('debug'),compiled=compiled,source_root=job.get('source_root'),allow_failure=True,network=packets.config['environment'],memory_limit_mb=packets.config.get('memory_limit_mb',768),resource_config=packets.config)
    database=Database(database_packets)
    for op in result.get('operations',[]):
        if not isinstance(op,dict) or op.get('op') not in ('create_table','put','delete') or not isinstance(op.get('table'),str):raise ValueError('Invalid staged database operation')
        if op['op']!='create_table' and not isinstance(op.get('key'),str):raise ValueError('Invalid staged database key')
    for op in result.pop('operations',[]):
        if op['op']=='create_table':database.create_table(op['table'])
        elif op['op']=='put':database.put(op['table'],op['key'],op['value'])
        else:database.delete(op['table'],op['key'])
    return result

def poll(packets, once=False, stop_event=None, settlement_ledger=None):
    if stop_event is not None and stop_event.is_set(): return
    if packets.config.get('billing_price') is not None:
        if type(packets.config['billing_price']) is not int or not 0<packets.config['billing_price']<=2**63-1:raise ValueError('Invalid billing price')
        if settlement_ledger is None:raise ValueError('Billable workers require a verified settlement ledger')
        if packets.config.get('database_config'):raise ValueError('Billable workers must not hold client private keys')
        from peer_vm import verify_vm
        verify_vm()
    ledger=packets.directory/('worker-'+packets.identity+'.json')
    def stored(path):
        if packets.private:
            from private_network import read_private
            return read_private(path,packets.key,packets.config['environment'])
        return json.loads(path.read_text())
    def save(path,value):
        from settlement import write_record
        if packets.private:value=packets.private.seal(value,packets.config['environment'],context='worker-state',recipients=[packets.cert])
        write_record(path,value)
    completed=stored(ledger) if ledger.exists() else {}
    # Only the dispatcher owns this journal. Worker threads update it under
    # one lock, so concurrent completions cannot overwrite each other.
    journal_lock=threading.Lock()
    active=set()
    capacity=threading.BoundedSemaphore(2)
    from client_sync import BackgroundSync
    background=BackgroundSync(slots=1)
    packets._replicate_async=background.request
    interrupted={job for job,state in completed.items() if state=='started'}
    def process(header,payload):
        identifier=header['id']
        try:
            if header['kind']=='pip':
                packages=payload['packages']
                if not isinstance(packages,list) or any(not isinstance(p,str) or p.startswith('-') or '\n' in p or '\r' in p for p in packages):raise ValueError('Invalid packages')
                policy=packets.directory/('packages-'+header['sender']+'.json')
                save(policy,packages)
                result=dict(configured=True,packages=packages)
            else:
                policy=packets.directory/('packages-'+header['sender']+'.json')
                payload=dict(payload,packages=payload.get('packages',stored(policy) if policy.exists() else []))
                slots=packets.config.get('_execution_slots')
                if slots is None:result=run_job(packets,header,payload)
                else:
                    with slots:result=run_job(packets,header,payload)
        except Exception as error:result=dict(error=str(error))
        try:
            packets.put('result',dict(request=identifier,**result),header['sender'])
        except Exception as error:
            print('Worker result delivery failed:',str(error)[:200],file=sys.stderr,flush=True)
        finally:
            with journal_lock:
                completed[identifier]='finished'
                try:save(ledger,completed)
                finally:
                    active.discard(identifier)
                    packets.config['_job_running']=bool(active)
                    if not once:capacity.release()
            if not once:background.request(packets)
    while True:
        if stop_event is not None and stop_event.is_set(): return
        if once:replicate(packets)
        else:background.request(packets)
        if settlement_ledger is not None and packets.config.get('billing_price') is not None:
            from client_debt import BillingStore
            settlement_ledger.tick();BillingStore(packets).release_paid(settlement_ledger)
        for header,payload in packets.read(replicate=False,kinds={'run','pip'}):
            if header['id'] in interrupted and header['kind']=='run':
                packets.put('result',dict(request=header['id'],error='Worker restarted before completing this job. Submit a new run.'),header['sender'])
                completed[header['id']]='finished'
                save(ledger,completed)
                interrupted.remove(header['id'])
            if stop_event is not None and stop_event.is_set(): return
            if header['kind'] not in ('run','pip') or header['id'] in completed: continue
            if not once and not capacity.acquire(blocking=False):continue
            # Persist before executing: crash/ambiguous completion never repeats side effects.
            with journal_lock:
                completed[header['id']]='started'
                try:save(ledger,completed)
                except BaseException:
                    completed.pop(header['id'],None)
                    if not once:capacity.release()
                    raise
                active.add(header['id'])
                packets.config['_job_running']=True
            # Policy updates are quick and ordered before later run requests.
            if once or header['kind']=='pip':
                process(header,payload)
                if once:replicate(packets)
            else:
                try:
                    threading.Thread(target=process,args=(header,payload),name='peer-job-'+header['id'][:8],daemon=True).start()
                except BaseException:
                    with journal_lock:
                        active.discard(header['id'])
                        packets.config['_job_running']=bool(active)
                        completed.pop(header['id'],None)
                        save(ledger,completed)
                        capacity.release()
                    raise
        if once: return
        if stop_event is not None: stop_event.wait(2)
        else: time.sleep(2)

def enroll(directory, environment):
    from datetime import datetime, timedelta, timezone
    from cryptography import x509
    from cryptography.x509.oid import NameOID
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from peer_packets import fingerprint
    from runtime import private_dir
    directory=Path(directory)
    if directory.exists() and any(directory.iterdir()): raise ValueError('Use a new identity directory')
    directory=private_dir(directory)
    key=ec.generate_private_key(ec.SECP256R1())
    name=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,environment)])
    now=datetime.now(timezone.utc)
    cert=(x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
          .serial_number(x509.random_serial_number()).not_valid_before(now-timedelta(minutes=1))
          .not_valid_after(now+timedelta(days=365)).sign(key,hashes.SHA256()))
    (directory/'owner.key').write_bytes(key.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption()))
    (directory/'owner.pem').write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    # A separate HPHash-signed application certificate; X.509 remains the TLS transport identity.
    from hp_certificate import CertificateBuilder as HPCertificateBuilder
    hp_cert=(HPCertificateBuilder().subject_name(name).issuer_name(name)
             .public_key(key.public_key()).serial_number(x509.random_serial_number())
             .not_valid_before(now-timedelta(minutes=1)).not_valid_after(now+timedelta(days=365))
             .sign(key))
    (directory/'owner.hp.pem').write_bytes(hp_cert.public_bytes(serialization.Encoding.PEM))
    identity=fingerprint(cert)
    config=dict(environment=environment,store='packets',key='owner.key',certificate='owner.pem',hp_certificate='owner.hp.pem',peers=[],
                members={identity:dict(certificate='owner.pem',permissions=['database','block:create','run','pip','result','wallet'])})
    (directory/'peer.json').write_text(json.dumps(config,indent=2))
    return identity

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--config')
    sub=parser.add_subparsers(dest='command',required=True)
    from certificate_wallet import add_commands
    add_commands(sub)
    init=sub.add_parser('enroll'); init.add_argument('directory'); init.add_argument('environment')
    run=sub.add_parser('run'); run.add_argument('worker'); run.add_argument('script'); run.add_argument('--timeout',type=int,default=60)
    run.add_argument('--price',type=int,help='Approve this rate per validated output block')
    run.add_argument('--max-blocks',type=int,default=16,help='Maximum approved output blocks for paid execution')
    pip=sub.add_parser('pip'); pip.add_argument('worker'); pip.add_argument('packages',nargs='*')
    worker=sub.add_parser('worker'); worker.add_argument('--once',action='store_true')
    sub.add_parser('results'); sub.add_parser('sync')
    sub.add_parser('audit')
    validate=sub.add_parser('validate'); validate.add_argument('peer'); validate.add_argument('block')
    validate.add_argument('--certificate', required=True, help='Trusted public certificate of the validating peer')
    settlement=sub.add_parser('settlement'); settlement.add_argument('operation', choices=['status','advertise','receipt','tick'])
    settlement.add_argument('value', nargs='?'); settlement.add_argument('--manifest')
    args=parser.parse_args()
    if args.command=='enroll': print(enroll(args.directory,args.environment)); return
    if not args.config: parser.error('--config is required')
    config,packets=load(args.config)
    base=Path(args.config).resolve().parent
    config['_key']=str((base/config['key']).resolve()); config['_cert']=str((base/config['certificate']).resolve())
    if args.command=='wallet':
        from certificate_wallet import command
        command(args,packets)
    elif args.command=='settlement':
        from settlement import Ledger
        manifest=args.manifest or config.get('settlement_manifest')
        if not manifest: raise ValueError('Configure a trusted settlement_manifest or pass --manifest')
        from private_network import read_private
        ledger=Ledger(base/'settlement',packets.directory,read_private(base/manifest,packets.key),packets.key,packets.cert)
        if args.operation=='status': result=ledger.status(packets.identity)
        elif args.operation=='tick': result=ledger.tick()
        elif args.operation=='receipt': result=ledger.receipt(args.value)
        else: result=ledger.advertise(json.loads(Path(args.value).read_text()))
        replicate(packets)
        print(json.dumps(result,indent=2))
    elif args.command=='audit':
        from block_integrity import audit
        print(json.dumps(audit(packets.directory,packets.private.open_packet if packets.private else None),indent=2))
    elif args.command=='validate':
        from block_integrity import ask_validation
        from peer_packets import certificate
        print(json.dumps(ask_validation(args.peer,args.block,certificate(args.certificate),packets.directory,packets.private,config['environment']),indent=2))
    elif args.command=='worker':
        ledger=None
        if config.get('billing_price') is not None:
            from settlement import Ledger
            from private_network import read_private
            manifest=read_private(config['settlement_manifest'],packets.key)
            ledger=Ledger(base/'settlement',packets.directory,manifest,packets.key,packets.cert,voting=False)
            if packets.identity in ledger.certs:raise ValueError('Use a worker identity separate from validator keys')
        poll(packets,args.once,settlement_ledger=ledger)
    elif args.command=='sync': replicate(packets)
    elif args.command=='results':
        replicate(packets)
        for h,p in packets.read():
            if h['kind']=='result': print(json.dumps(p))
    elif args.command=='pip':
        print(packets.put('pip',dict(packages=args.packages),args.worker)); replicate(packets)
    else:
        path=Path(args.script)
        code=path.read_bytes();payload=dict(code=base64.b64encode(code).decode(),
              format='bytecode' if path.suffix=='.pyc' else 'source',timeout=args.timeout)
        identifier=None
        if args.price is not None:
            from client_debt import make_budget
            from private_network import read_private
            from settlement import digest
            if path.suffix=='.pyc':raise ValueError('Billable jobs require Python source')
            manifest=read_private(config['settlement_manifest'],packets.key)
            payload['snapshot']=Database(packets)._state()
            payload['billing']=make_budget(packets,args.worker,digest(manifest),args.price,code,snapshot=payload['snapshot'],max_blocks=args.max_blocks)
            identifier=payload['billing']['body']['job']
        print(packets.put('run',payload,args.worker,identifier=identifier))
        replicate(packets)
if __name__=='__main__': main()
