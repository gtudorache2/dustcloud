"""Optional FUSE projection of DBFS staged records (experimental Linux backend).

The daemon receives its snapshot and writes its operation journal through
anonymous memory file descriptors. No plaintext staging database is written to
host disk. This module imports fusepy only when the mount is started.
"""
import base64
import errno
import json
import os
import posixpath
import stat
import sys
import threading
import time
from pathlib import Path

import dbfs

MAX_JOURNAL = 32 * 1024 * 1024


class StagingDB:
    def __init__(self, snapshot, journal=None):
        self.state = snapshot
        self.journal = journal
        self.lock = threading.RLock()

    def _record(self, value):
        if self.journal is not None:
            raw = json.dumps(value, separators=(',', ':'), allow_nan=False).encode() + b'\n'
            if os.lseek(self.journal, 0, os.SEEK_END) + len(raw) > MAX_JOURNAL:
                raise OSError(errno.ENOSPC, 'FUSE DBFS staging limit exceeded')
            offset=0
            while offset<len(raw):offset+=os.write(self.journal,raw[offset:])

    def get(self, table, key, default=None):
        with self.lock:return self.state.get(table, {}).get(key, default)

    def items(self, table):
        with self.lock:return list(self.state.get(table, {}).items())

    def put(self, table, key, value):
        with self.lock:
            self._record(dict(op='put',table=table,key=key,value=value))
            self.state.setdefault(table, {})[key] = value

    def delete(self, table, key):
        with self.lock:
            self._record(dict(op='delete',table=table,key=key))
            self.state.setdefault(table, {}).pop(key, None)


class DBFSOperations:
    """fusepy Operations-compatible methods, independently unit-testable."""
    def __init__(self, snapshot, root, journal=None):
        self.db=StagingDB(snapshot,journal)
        self.fs=dbfs.FileSystem(self.db)
        self.root=self.fs.normalize(root)
        self.lock=threading.RLock()
        # A new virtual project root may not exist in the input snapshot.
        parts=self.root.strip('/').split('/') if self.root!='/' else []
        current=''
        for part in parts:
            current+='/'+part
            if self.db.get('files',current) is None:
                self.db.put('files',current,dict(format='dbfs-v1',kind='directory',created_ns=0,modified_ns=0))

    def _path(self,path):
        if not isinstance(path,str) or not path.startswith('/'):
            raise OSError(errno.EINVAL,'Invalid FUSE path')
        relative=path.lstrip('/')
        if relative in ('','.'):return self.root
        if any(part in ('','.','..') for part in relative.split('/')):
            raise OSError(errno.EPERM,'Unsafe FUSE path')
        return self.fs.normalize(self.root.rstrip('/')+'/'+relative)

    def _raise(self,error):
        if isinstance(error, OSError):raise error
        raise OSError(errno.EIO,str(error)) from error

    def getattr(self,path,fh=None):
        with self.lock:
            name=self._path(path)
            entry=self.fs.entry(name)
            directory=entry['kind']=='directory'
            size=0 if directory else len(self.fs.read(name))
            timestamp=entry.get('modified_ns',0)/1e9
            return dict(st_mode=(stat.S_IFDIR|0o700) if directory else (stat.S_IFREG|0o600),
                        st_nlink=2 if directory else 1,st_size=size,st_uid=os.getuid(),st_gid=os.getgid(),
                        st_atime=timestamp,st_mtime=timestamp,st_ctime=timestamp)

    def readdir(self,path,fh):
        with self.lock:return ['.','..',*self.fs.listdir(self._path(path))]

    def open(self,path,flags):
        with self.lock:
            name=self._path(path)
            if self.fs.entry(name)['kind']!='file':raise IsADirectoryError(name)
            if flags & os.O_TRUNC:self.fs.save(name,'file',b'')
            return 0

    def create(self,path,mode,fi=None):
        with self.lock:self.fs.save(self._path(path),'file',b'',exclusive=True)
        return 0

    def read(self,path,size,offset,fh):
        with self.lock:return self.fs.read(self._path(path))[offset:offset+size]

    def write(self,path,data,offset,fh):
        with self.lock:
            name=self._path(path)
            before=self.fs.read(name)
            end=offset+len(data)
            if end>dbfs.MAX_FILE:raise OSError(errno.EFBIG,'DBFS file limit exceeded')
            result=before.ljust(end,b'\0')
            result=result[:offset]+bytes(data)+result[end:]
            self.fs.save(name,'file',result)
            return len(data)

    def truncate(self,path,length,fh=None):
        with self.lock:
            name=self._path(path)
            raw=self.fs.read(name)
            if length>dbfs.MAX_FILE:raise OSError(errno.EFBIG,'DBFS file limit exceeded')
            self.fs.save(name,'file',raw[:length].ljust(length,b'\0'))

    def unlink(self,path):
        with self.lock:
            name=self._path(path)
            if self.fs.entry(name)['kind']!='file':raise IsADirectoryError(name)
            self.db.delete('files',name)

    def mkdir(self,path,mode):
        with self.lock:self.fs.save(self._path(path),'directory',exclusive=True)

    def rmdir(self,path):
        with self.lock:
            name=self._path(path)
            if self.fs.listdir(name):raise OSError(errno.ENOTEMPTY,'Directory not empty')
            self.db.delete('files',name)

    def rename(self,old,new):
        with self.lock:
            source=self._path(old);target=self._path(new)
            if target==source:return
            entries=sorted([(key,value) for key,value in self.db.items('files') if key==source or key.startswith(source+'/')],
                           key=lambda item:len(item[0]))
            if not entries:raise FileNotFoundError(source)
            if target.startswith(source+'/'):raise OSError(errno.EINVAL,'Recursive rename')
            if self.db.get('files',target) is not None:
                if self.fs.entry(target)['kind']=='directory' and self.fs.listdir(target):
                    raise OSError(errno.ENOTEMPTY,'Destination not empty')
                self.db.delete('files',target)
            if self.fs.entry(posixpath.dirname(target))['kind']!='directory':raise NotADirectoryError(target)
            for key,value in entries:self.db.put('files',target+key[len(source):],value)
            for key,_ in reversed(entries):self.db.delete('files',key)

    def flush(self,path,fh):return 0
    def fsync(self,path,fdatasync,fh):return 0
    def release(self,path,fh):return 0
    def chmod(self,path,mode):return 0
    def chown(self,path,uid,gid):return 0
    def utimens(self,path,times=None):return 0
    def statfs(self,path):return dict(f_bsize=4096,f_frsize=4096,f_blocks=8192,f_bfree=8192,f_bavail=8192,f_files=10000,f_ffree=10000)


def daemon(mountpoint,snapshot_fd,journal_fd,root):
    from fuse import FUSE
    os.lseek(snapshot_fd,0,os.SEEK_SET)
    chunks=[]
    while True:
        part=os.read(snapshot_fd,65536)
        if not part:break
        chunks.append(part)
    operations=DBFSOperations(json.loads(b''.join(chunks)),root,journal_fd)
    FUSE(operations,mountpoint,foreground=True,nothreads=False,allow_other=False)


if __name__=='__main__':
    if len(sys.argv)!=5:raise SystemExit('Usage: fuse_dbfs.py MOUNT SNAPSHOT_FD JOURNAL_FD ROOT')
    daemon(sys.argv[1],int(sys.argv[2]),int(sys.argv[3]),sys.argv[4])
