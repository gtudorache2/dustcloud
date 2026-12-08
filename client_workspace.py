"""Encrypted project files and a small script-first client workflow."""
import json
from pathlib import Path
import re
import time
import uuid

from peer_packets import fingerprint
from private_network import open_envelope
from settlement import digest,write_record
from project_runner import validate_project
from script_runs import ScriptBatch
from certificate_wallet import Wallet

DEFAULT_FILES={'main.py':"from helpers import greeting\nfrom pathlib import Path\n\nmessage = greeting('world')\nPath('output').mkdir(exist_ok=True)\nPath('output/hello.txt').write_text(message)\nprint(message)\n",'helpers.py':"def greeting(name):\n    return f'Hello, {name}!'\n"}


class Workspace:
    def __init__(self,client,path,raw,packets,profile):
        self.client=client;self.path=Path(path);self.raw=raw;self.packets=packets;self.profile=profile
        self.root=self.path.parent/'workspace';self.root.mkdir(exist_ok=True)
    def filename(self,identifier,kind='project'):
        if not isinstance(identifier,str) or not re.fullmatch('[a-f0-9]{32}',identifier):raise ValueError('Invalid workspace identifier')
        return self.root/(kind+'-'+identifier+'.json')
    def read(self,path):
        message,cert=open_envelope(json.loads(path.read_text()),self.packets.key)
        if fingerprint(cert)!=self.packets.identity or message['scope']!=self.raw['environment'] or message['context']!='workspace':raise ValueError('Workspace owner or network mismatch')
        return message['payload']
    def write(self,path,value):write_record(path,self.packets.private.seal(value,self.raw['environment'],context='workspace',recipients=[self.packets.cert]))
    def apply_snapshot_result(self,item):
        result=item['result']
        if not result or item.get('locked') or result.get('locked') or result.get('snapshot_result') is not True:return
        operations=result.get('operations',[])
        if not isinstance(operations,list) or len(operations)>4096:raise ValueError('Invalid worker database operations')
        for op in operations:
            if not isinstance(op,dict) or op.get('op') not in ('create_table','put','delete') or not isinstance(op.get('table'),str):raise ValueError('Invalid worker database operation')
            if op['op']!='create_table' and not isinstance(op.get('key'),str):raise ValueError('Invalid worker database key')
            if op['op']=='put' and 'value' not in op:raise ValueError('Missing worker database value')
        from block_integrity import writer_lock
        journal=self.filename(item['request'],'applied')
        commitment=digest(dict(worker=item['worker'],operations=operations))
        with writer_lock(self.packets.directory):
            if journal.exists():
                if self.read(journal)['digest']!=commitment:raise ValueError('Worker changed an already applied result')
                return
            existing={header['id'] for header,_ in self.packets.read(replicate=False) if header['kind']=='database'}
            for index,op in enumerate(operations):
                identifier=uuid.uuid5(uuid.UUID(item['request']),'database-operation-'+str(index)).hex
                if identifier not in existing:self.packets._put('database',op,self.packets.identity,identifier=identifier,replicate=False)
            self.write(journal,dict(digest=commitment))
        if operations:self.packets.replicate()
    def revision(self,project):
        names=project.get('_managed',list(project['files']))
        return digest(dict(name=project['name'],files={name:project['files'][name] for name in names if name in project['files']},entry=project['entry'],requirements=project['requirements']))
    def project(self,identifier):
        value=self.read(self.filename(identifier));managed=value['files'] if isinstance(value['files'],list) else list(value['files'])
        prefix='/projects/'+identifier+'/'
        names=[key[len(prefix):] for key,row in self.fs().db.items(self.fs().table) if key.startswith(prefix) and isinstance(row,dict) and row.get('kind')=='file']
        files={};assets=[]
        for name in names:
            try:data=self.fs().read('/projects/'+identifier+'/'+name)
            except FileNotFoundError:continue
            if len(data)>256*1024:
                assets.append(dict(name=name,size=len(data)));continue
            try:
                files[name]=data.decode('utf-8')
            except UnicodeDecodeError:assets.append(dict(name=name,size=len(data)))
        value=dict(value,files=files,assets=assets,_managed=managed)
        if 'requirements.txt' in files:
            requirements=[line.strip() for line in files['requirements.txt'].splitlines() if line.strip() and not line.lstrip().startswith('#')]
            if len(requirements)>16 or any(len(line)>256 or line.startswith('-') for line in requirements):raise ValueError('Use up to sixteen pip requirements of at most 256 characters')
            value['requirements']=requirements
        return dict(value,revision=self.revision(value))
    def fs(self):
        if not hasattr(self,'_fs'):
            import copy
            from peer_packets import Packets,Database
            from dbfs import FileSystem
            config=copy.deepcopy(self.packets.config);config['peers']=[]
            local=Packets(self.packets.directory,config,self.packets.cert_path.parent/config['key'],self.packets.cert_path)
            database=Database(local);state=database._state()
            class Cached:
                def get(self,table,key,default=None):return state.get(table,{}).get(key,default)
                def items(self,table):return list(state.get(table,{}).items())
                def put(self,table,key,value):database.put(table,key,value);state.setdefault(table,{})[key]=value
                def delete(self,table,key):database.delete(table,key);state.get(table,{}).pop(key,None)
            self._fs=FileSystem(Cached())
        return self._fs
    def settings(self):
        value={**dict(timeout=60,parallel_workers=4,max_blocks=16,discovery_interval=15,required_memory_limit_mb=768,required_cpu_cores=1,required_scratch_limit_mb=16,worker_endpoints={}),**self.raw.get('ui_settings',{})}
        enrollment=self.raw.get('enrollment',{});settlement=self.raw.get('settlement',{})
        value.setdefault('issuer_api',enrollment.get('endpoint',settlement.get('api','')))
        value.setdefault('issuer_peer',enrollment.get('peer',settlement.get('peer','')))
        if not value.get('issuer_api') and not value.get('issuer_peer'):
            for identity,url in value['worker_endpoints'].items():
                member=self.raw.get('members',{}).get(identity,{})
                if identity!=self.packets.identity and not member.get('revoked') and 'result' in member.get('permissions',[]):
                    value['issuer_api']=url;value['issuer_peer']=identity;break
        return dict(settings=value,network=self.raw['environment'],identity=self.packets.identity,peers=self.raw.get('bootstrap_peers',self.raw.get('peers',[])),settlement=settlement,
                    members=[dict(fingerprint=k,permissions=v.get('permissions',[]),revoked=bool(v.get('revoked'))) for k,v in self.raw['members'].items()])
    def execute(self,action,request):
        if action=='workspace.files':
            from dbfs import Path as DBPath
            fs=self.fs();path=DBPath(request.get('path','/'),_fs=fs)
            if not path.is_dir():raise NotADirectoryError(str(path))
            entries=[]
            for child in path.iterdir():
                row=fs.entry(child);entries.append(dict(name=child.name,path=str(child),kind=row['kind'],size=row.get('size',0)))
            return dict(path=str(path),parent=str(path.parent),entries=sorted(entries,key=lambda e:(e['kind']!='directory',e['name'])))
        if action=='workspace.file.read':
            fs=self.fs();data=fs.read(request['path'])
            if b'\0' in data:return dict(path=fs.normalize(request['path']),binary=True,size=len(data))
            try:return dict(path=fs.normalize(request['path']),text=data.decode('utf-8'),size=len(data),revision=digest(data.hex()))
            except UnicodeDecodeError:return dict(path=fs.normalize(request['path']),binary=True,size=len(data))
        if action=='workspace.file.save':
            fs=self.fs();path=fs.normalize(request['path']);data=fs.read(path)
            if digest(data.hex())!=request.get('revision'):raise ValueError('File changed in another run or window; reopen it before saving')
            text=request.get('text')
            if not isinstance(text,str) or len(text.encode('utf-8'))>512*1024:raise ValueError('Text file exceeds 512 KiB')
            fs.save(path,'file',text.encode('utf-8'))
            return dict(path=path,revision=digest(text.encode('utf-8').hex()))
        if action in ('workspace.archive.upload','workspace.archive.extract'):
            import base64
            from zip_upload import unpack,preflight
            from dbfs import Path as DBPath
            fs=self.fs()
            if action.endswith('.extract'):
                source=DBPath(request['path'],_fs=fs);data=source.read_bytes();root=DBPath(request.get('target',str(source.parent)),_fs=fs)
            else:data=base64.b64decode(request['data'],validate=True);root=DBPath(request.get('path','/'),_fs=fs)
            directories,files=unpack(data)
            preflight(fs,root,directories,files)
            for name,content in files:
                target=root/name
                if target.exists() and target.is_dir():raise IsADirectoryError(str(target))
            root.mkdir(parents=True,exist_ok=True)
            for name in directories:(root/name).mkdir(parents=True,exist_ok=True)
            for name,content in files:
                target=root/name;target.parent.mkdir(parents=True,exist_ok=True);target.write_bytes(content)
            return dict(path=str(root),files=len(files),directories=len(directories))
        if action=='workspace.projects':
            projects=[]
            for path in self.root.glob('project-*.json'):
                value=self.read(path);projects.append(dict(id=value['id'],name=value['name'],entry=value['entry']))
            return dict(projects=sorted(projects,key=lambda p:p['name'].lower()))
        if action=='workspace.load':return self.project(request['project'])
        if action=='workspace.save':
            identifier=request.get('project') or uuid.uuid4().hex;path=self.filename(identifier)
            project_name=request.get('name','Untitled')
            if not isinstance(project_name,str) or not 1<=len(project_name)<=80:raise ValueError('Use a project name of 1–80 characters')
            files=request.get('files',DEFAULT_FILES);entry=request.get('entry','main.py');validate_project(files,entry)
            requirements=[line.strip() for line in files['requirements.txt'].splitlines() if line.strip() and not line.lstrip().startswith('#')] if 'requirements.txt' in files else request.get('requirements',[])
            if not isinstance(requirements,list) or len(requirements)>16 or any(not isinstance(p,str) or not p or len(p)>256 or p.startswith('-') or '\n' in p or '\r' in p for p in requirements):raise ValueError('Use up to sixteen pip requirements')
            existing=self.project(identifier) if path.exists() else {}
            if existing and request.get('revision')!=self.revision(existing):raise ValueError('Project changed in another window. Reload before saving.')
            from dbfs import Path as DBPath
            root=DBPath('/projects/'+identifier,_fs=self.fs());root.mkdir(parents=True,exist_ok=True)
            for name,content in files.items():
                target=root/name;target.parent.mkdir(parents=True,exist_ok=True)
                if not target.exists() or target.read_text()!=content:target.write_text(content)
            names=list(files)+[item['name'] for item in existing.get('assets',[])]
            value=dict(id=identifier,name=project_name,files=names,entry=entry,requirements=requirements,last_batch=existing.get('last_batch'))
            self.write(path,value);return self.project(identifier)
        if action=='workspace.delete_file':
            from dbfs import Path as DBPath
            project=self.project(request['project']);name=request.get('file')
            if not isinstance(name,str) or name.startswith('/') or '..' in name.split('/'):raise ValueError('Invalid database project file')
            meta=self.read(self.filename(project['id']))
            if name==meta['entry']:
                other=[n for n in project['files'] if n!=name and n.endswith('.py')]
                if not other:raise ValueError('Keep at least one Python entry file')
                meta['entry']=other[0]
            (DBPath('/projects/'+project['id'],_fs=self.fs())/name).unlink()
            meta['files']=[n for n in meta['files'] if n!=name];self.write(self.filename(project['id']),meta)
            return self.project(project['id'])
        if action=='workspace.upload':
            import base64
            from dbfs import Path as DBPath
            project=self.project(request['project']);files=request.get('files')
            if not isinstance(files,list) or not 1<=len(files)<=64:raise ValueError('Upload 1–64 files')
            from zip_upload import unpack,preflight
            expanded=[];directories=[]
            for file in files:
                if file['path'].lower().endswith('.zip'):
                    dirs,items=unpack(base64.b64decode(file['data'],validate=True));directories.extend(dirs)
                    expanded.extend(dict(path=name,data=base64.b64encode(content).decode()) for name,content in items)
                else:expanded.append(file)
            if len(expanded)>64:raise ValueError('Upload exceeds 64 extracted files')
            directories=sorted(set(directories))
            if len(expanded)+len(directories)>128:raise ValueError('Upload exceeds 128 extracted entries')
            files=expanded
            validated=[];total=0;root=DBPath('/projects/'+project['id'],_fs=self.fs());seen=set()
            for file in files:
                name=file['path'];target=root/name
                if name in seen:raise ValueError('Duplicate upload path')
                seen.add(name)
                if name.startswith('/') or any(part in ('..','.') for part in name.split('/')):raise ValueError('Use relative upload paths inside the database project')
                if not str(target).startswith(str(root)+'/'):raise ValueError('Upload stays within the database project folder')
                data=base64.b64decode(file['data'],validate=True);total+=len(data)
                if len(data)>512*1024 or total>1024*1024:raise ValueError('Upload is limited to 1 MiB total and 512 KiB per file')
                validated.append((name,target,data))
            meta=self.read(self.filename(project['id']));names=list(meta['files'])
            preflight(self.fs(),root,directories,[(name,data) for name,_,data in validated])
            for name in directories:(root/name).mkdir(parents=True,exist_ok=True)
            for name,target,data in validated:
                target.parent.mkdir(parents=True,exist_ok=True);target.write_bytes(data)
                if name not in names:names.append(name)
            meta['files']=names;self.write(self.filename(project['id']),meta)
            return self.project(project['id'])
        if action=='workspace.settings':return self.settings()
        if action=='workspace.settings.save':
            value=request.get('settings')
            allowed={'timeout','parallel_workers','max_blocks','discovery_interval','worker_endpoints','issuer_api','issuer_peer','required_memory_limit_mb','required_cpu_cores','required_scratch_limit_mb'}
            if not isinstance(value,dict) or set(value)-allowed:raise ValueError('Unknown setting')
            value={**self.settings()['settings'],**value}
            if type(value['timeout']) is not int or not 1<=value['timeout']<=300:raise ValueError('Timeout must be 1–300 seconds')
            if type(value['parallel_workers']) is not int or not 1<=value['parallel_workers']<=16:raise ValueError('Use 1–16 parallel workers')
            if type(value['discovery_interval']) is not int or not 5<=value['discovery_interval']<=3600:raise ValueError('Discovery interval must be 5–3600 seconds')
            if type(value['max_blocks']) is not int or not 1<=value['max_blocks']<=64:raise ValueError('Approve 1–64 output blocks per run')
            from worker_resources import requirements
            requirements([],value)
            endpoints=value['worker_endpoints']
            from worker_market import endpoint
            if not isinstance(endpoints,dict) or len(endpoints)>32:raise ValueError('Use at most 32 worker addresses')
            for identity,url in endpoints.items():
                if not re.fullmatch('[a-f0-9]{64}',identity):raise ValueError('Invalid worker fingerprint')
                endpoint(url)
            if value.get('issuer_api'):endpoint(value['issuer_api'])
            if value.get('issuer_peer') and not re.fullmatch('[a-f0-9]{64}',value['issuer_peer']):raise ValueError('Invalid issuer fingerprint')
            self.raw['ui_settings']=value
            from peer import save_config
            save_config(self.path,self.raw);return self.settings()
        if action=='workspace.workers':
            from worker_market import discover
            value=discover(self.packets,self.raw)
            for item in value['workers']:item.pop('certificate',None)
            return value
        if action=='workspace.preview':
            from worker_market import discover
            project=self.project(request['project']);runs=request.get('runs',1)
            if type(runs) is not int or not 1<=runs<=128:raise ValueError('Run count must be 1–128')
            market=discover(self.packets,self.raw)
            from worker_resources import requirements,check
            needed=requirements(project['requirements'],self.settings()['settings'])
            rejected=[w['worker'][:12]+': '+check(w.get('resources'),needed) for w in market['workers'] if check(w.get('resources'),needed)]
            workers=[w for w in market['workers'] if not check(w.get('resources'),needed)]
            if rejected and not workers:raise ValueError('No worker meets this project’s requirements. '+'; '.join(rejected))
            if not workers:raise ValueError('No idle authorized project workers are reachable. Check Settings → Workers and the worker API address.')
            from project_compile import compile_for
            compiled=None;failure=None
            for worker in workers:
                try:
                    compiled=compile_for(project['files'],project['entry'],'/projects/'+project['id'],worker['python_tag'],worker['magic']);selected=worker;break
                except ValueError as error:failure=error
            if compiled is None:raise failure
            workers=[w for w in workers if w['python_tag']==selected['python_tag'] and w['magic']==selected['magic']][:min(runs,self.settings()['settings']['parallel_workers'])]
            identifier=uuid.uuid4().hex
            debug=request.get('debug',False)
            if type(debug) is not bool:raise ValueError('Invalid debug mode')
            breakpoints=request.get('breakpoints',{})
            if not isinstance(breakpoints,dict) or any(name not in project['files'] or not isinstance(lines,list) or len(lines)>100 or any(type(n) is not int or n<1 for n in lines) for name,lines in breakpoints.items()):raise ValueError('Invalid breakpoints')
            prices={w['worker']:w['price'] for w in workers}
            terms=dict(batch=identifier,workers=list(prices),runs=runs,prices=prices,**compiled,code=compiled['compiled'][compiled['entry']],format='bytecode',
                       packages=project['requirements'],max_blocks=self.settings()['settings']['max_blocks'],timeout=self.settings()['settings']['timeout'],debug=dict(enabled=debug,breakpoints=breakpoints))
            estimate=sum(prices[terms['workers'][i%len(workers)]] for i in range(runs))
            total=estimate*terms['max_blocks']
            if total>2**53-1:raise ValueError('This spending cap exceeds the browser’s exact integer range')
            plan=dict(id=identifier,project=project['id'],revision=project['revision'],expires=min(w['valid_until'] for w in workers),workers=workers,total=total,terms=terms)
            self.write(self.filename(identifier,'plan'),plan)
            return dict(plan=identifier,total=total,estimate=estimate,max_blocks=terms['max_blocks'],runs=runs,workers=[{k:w[k] for k in ('worker','price','source')} for w in workers],expires=plan['expires'],
                        message='Cheapest verified rates per output block selected. Total is a spending cap; only actual validated output blocks create token requests.')
        if action=='workspace.run':
            plan=self.read(self.filename(request['plan'],'plan'))
            if type(request.get('approved_total')) is not int or request.get('approved_total')!=plan['total']:raise ValueError('Approve the displayed total before running')
            project=self.project(plan['project'])
            if project['revision']!=plan['revision']:raise ValueError('Project changed. Estimate again before running.')
            batch_path=self.path.parent/'script-batches'/(plan['id']+'.json')
            if time.time()>plan['expires'] and not batch_path.exists():raise ValueError('Worker quote expired. Estimate again.')
            from worker_market import discover
            from worker_resources import requirements,check
            live={w['worker']:w for w in discover(self.packets,self.raw)['workers']}
            for selected in plan['workers']:
                current=live.get(selected['worker'])
                if current is None:raise ValueError('Selected worker is unavailable. Estimate again.')
                reason=check(current.get('resources'),requirements(project['requirements'],self.settings()['settings']))
                if reason:raise ValueError(reason)
                if any(current[k]!=selected[k] for k in ('price','python_tag','magic')):raise ValueError('Worker changed. Estimate again.')
            from peer import save_config
            from peer_api import load
            def deliver_job(identity,raw):
                import base64
                from private_network import PrivateRPC
                from peer_packets import certificate
                selected=next(w for w in plan['workers'] if w['worker']==identity)
                cert=certificate(packets.config['members'][identity]['certificate'])
                PrivateRPC(selected['api'],self.packets.key,self.packets.cert,cert).call(
                    self.raw['environment'],'/packets/put',dict(data=base64.b64encode(raw).decode()),timeout=10)
            for worker in plan['workers']:
                identity=worker['worker']
                if identity not in self.raw['members']:
                    if worker['source']!='trusted-ledger':raise ValueError('Worker is not authorized')
                    target=self.path.parent/('ledger-worker-'+identity+'.pem');target.write_text(worker['certificate'])
                    self.raw['members'][identity]=dict(certificate=target.name,permissions=['result'])
                elif self.raw['members'][identity].get('revoked'):raise ValueError('Selected worker was revoked')
                # The authenticated quote endpoint also carries encrypted jobs
                # and results; discovery alone does not deliver the packets.
                peers=self.raw.setdefault('peers',[])
                if worker['api'] not in peers:peers.insert(0,worker['api'])
            save_config(self.path,self.raw);_,packets=load(self.path)
            packets._deliver_job=deliver_job
            if getattr(self.packets,'_replicate_async',None) is not None:packets._replicate_async=self.packets._replicate_async
            value=ScriptBatch(self.path,packets).queue(plan['terms'],self.raw)
            meta=self.read(self.filename(project['id']));meta['last_batch']=plan['id'];self.write(self.filename(project['id']),meta)
            return dict(value,project=project['id'])
        if action=='workspace.results':
            project=self.read(self.filename(request['project']))
            if not project.get('last_batch'):return dict(runs=[],received=0,total=0)
            value=ScriptBatch(self.path,self.packets).status(project['last_batch'])
            selected=request.get('selected')
            if not any(item['request']==selected for item in value['runs']):selected=next((item['request'] for item in value['runs'] if item['result']),value['runs'][0]['request'] if value['runs'] else None)
            observer=None;releases=[]
            if any(item['request']==selected and item['result'] and item['result'].get('locked') for item in value['runs']) and self.raw.get('settlement'):
                try:
                    self.client.execute(dict(action='settlement.status',profile=self.profile))
                    from settlement import Ledger
                    from private_network import read_private
                    connection=self.raw['settlement']
                    observer=Ledger(self.path.parent/'settlement-client',self.packets.directory,read_private(self.path.parent/connection['manifest'],self.packets.key),self.packets.key,self.packets.cert,voting=False)
                    releases=[p['release'] for h,p in self.packets.read() if h['kind']=='result' and isinstance(p,dict) and 'release' in p]
                except Exception:pass
            for item in value['runs']:
                result=item['result']
                if result and result.get('locked'):item['locked']=True
                if result and result.get('locked') and self.raw.get('settlement'):
                    from client_debt import invoice_id
                    item['invoice']=invoice_id(result['invoice'])
                    if item['request']!=selected:
                        item['locked']=True;continue
                    try:
                        if observer is None:raise ValueError('Settlement unavailable')
                        from client_debt import unlock
                        item['result']=unlock(self.packets,result['invoice'],result['artifact'],releases,observer);item['locked']=False
                    except Exception:item['locked']=True
            for item in value['runs']:
                self.apply_snapshot_result(item)
                if item['request']!=selected and item['result']:
                    result=item['result'];item['result']={k:result[k] for k in ('exit_code','error','locked') if k in result};item['result']['summary']=True
            value['selected']=selected
            return value
        if action=='workspace.wallet':
            wallet=Wallet(self.path.parent/'wallet.json',self.path.parent/self.raw['certificate'],self.path.parent/self.raw['key'])
            if not wallet.path.exists():wallet.create('Network wallet')
            if not self.raw.get('settlement'):return dict(address=wallet.address,balance=None,connected=False)
            value=self.client.execute(dict(action='settlement.status',profile=self.profile))
            return dict(address=wallet.address,connected=True,balance_text=str(value['account']['balance']),**value['account'])
        if action in ('workspace.transfer','workspace.pay'):
            status=self.client.execute(dict(action='settlement.status',profile=self.profile))
            nonce=status['account']['next_nonce']
            if action=='workspace.transfer':return self.client.execute(dict(action='settlement.transfer',profile=self.profile,recipient=request.get('recipient'),amount=request.get('amount'),nonce=nonce))
            return self.client.execute(dict(action='debt.pay',profile=self.profile,invoice=request.get('invoice'),nonce=nonce))
        if action=='workspace.network.create':
            return self.client.automatic_network(request.get('name'),self.path)
        raise ValueError('Unknown workspace action')
