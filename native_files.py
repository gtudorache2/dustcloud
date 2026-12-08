"""Bounded native-library output collection inside a keyless guest namespace."""
import hashlib
from protocol_hash import hexdigest as hp_hexdigest
import os
import stat

import dbfs

MAX_TOTAL=512*1024
MAX_FILES=64


class NativeFiles:
    def __init__(self,db,root,work='/work'):
        self.fs=dbfs.FileSystem(db);self.root=self.fs.normalize(root);self.work=work
        self.baseline={}

    def seed(self):
        prefix=self.root.rstrip('/')+'/'
        for key,row in self.fs.db.items(self.fs.table):
            if not isinstance(key,str) or not key.startswith(prefix):continue
            relative=key[len(prefix):]
            if not relative or any(part in ('','.','..') for part in relative.split('/')):continue
            target=os.path.join(self.work,relative)
            if row.get('kind')=='directory':os.makedirs(target,exist_ok=True)
            elif row.get('kind')=='file':
                data=self.fs.read(key);os.makedirs(os.path.dirname(target),exist_ok=True)
                with open(target,'wb') as stream:stream.write(data)
                self.baseline[key]=hp_hexdigest(data)

    def collect(self):
        files=[];directories=[];total=0
        for folder,dirs,names in os.walk(self.work,followlinks=False):
            dirs[:]=sorted(name for name in dirs if not os.path.islink(os.path.join(folder,name)))
            relative=os.path.relpath(folder,self.work)
            if relative!='.':directories.append(self.root.rstrip('/')+'/'+relative)
            if len(directories)>256:raise ValueError('Native output exceeds 256 directories')
            for name in sorted(names):
                native=os.path.join(folder,name);info=os.lstat(native)
                if not stat.S_ISREG(info.st_mode) or info.st_nlink!=1:continue
                if info.st_size>dbfs.MAX_FILE:raise ValueError('Native output file exceeds 512 KiB: '+name)
                descriptor=os.open(native,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
                try:
                    if not stat.S_ISREG(os.fstat(descriptor).st_mode):continue
                    chunks=[];size=0
                    while True:
                        chunk=os.read(descriptor,min(65536,dbfs.MAX_FILE+1-size))
                        if not chunk:break
                        chunks.append(chunk);size+=len(chunk)
                        if size>dbfs.MAX_FILE:raise ValueError('Native output file grew beyond 512 KiB')
                    data=b''.join(chunks)
                finally:os.close(descriptor)
                target=self.root.rstrip('/')+'/'+os.path.relpath(native,self.work)
                checksum=hp_hexdigest(data)
                if self.baseline.get(target)==checksum:continue
                try:current=self.fs.entry(target).get('hphash512')
                except FileNotFoundError:current=None
                if current==checksum:continue
                if current is not None and current!=self.baseline.get(target):raise ValueError('Native and database writes conflict: '+target)
                total+=len(data);files.append((target,data))
                if total>MAX_TOTAL or len(files)>MAX_FILES:raise ValueError('Native output exceeds 512 KiB total or 64 files')
        # Validate every file before staging any collected output.
        required=set(directories+[self.root])
        for target,_ in files:
            parent=dbfs.Path(target,_fs=self.fs).parent
            while str(parent)!='/':required.add(str(parent));parent=parent.parent
        for directory in required:
            try:
                if self.fs.entry(directory)['kind']!='directory':raise NotADirectoryError(directory)
            except FileNotFoundError:pass
        for target,_ in files:
            try:
                if self.fs.entry(target)['kind']!='file':raise IsADirectoryError(target)
            except FileNotFoundError:pass
        root=dbfs.Path(self.root,_fs=self.fs);root.mkdir(parents=True,exist_ok=True)
        for directory in sorted(directories,key=lambda value:(value.count('/'),value)):
            dbfs.Path(directory,_fs=self.fs).mkdir(parents=True,exist_ok=True)
        for target,data in files:
            path=dbfs.Path(target,_fs=self.fs);path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(data)
        return dict(root=self.root,files=[path for path,_ in files],bytes=total)
