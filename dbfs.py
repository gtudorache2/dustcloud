"""A small pathlib/open-compatible filesystem stored in an encrypted database table.

Import explicitly (``from dbfs import Path, open``); local Python file I/O is not patched.
"""
import base64
import builtins
import errno
import hashlib
from protocol_hash import hexdigest as hp_hexdigest
import io
import os
import posixpath
import stat as modes
import time
from pathlib import PurePosixPath

_default=None
MAX_FILE=512*1024


class FileSystem:
    def __init__(self,db,table='files'):
        if not isinstance(table,str) or not table:raise ValueError('Use a database table name')
        self.db=db;self.table=table;self.cwd='/'
    def normalize(self,path):
        value=os.fspath(path)
        if not isinstance(value,str) or '\0' in value or '\\' in value:raise ValueError('Use a POSIX database path')
        parts=[] if value.startswith('/') else self.cwd.strip('/').split('/') if self.cwd!='/' else []
        for part in value.split('/'):
            if part in ('','.'):continue
            if part=='..':
                if not parts:raise ValueError('Path escapes database filesystem root')
                parts.pop()
            else:parts.append(part)
        result='/'+ '/'.join(parts)
        if len(result)>1024:raise ValueError('Database path is too long')
        return result
    def entry(self,path):
        path=self.normalize(path)
        if path=='/':return dict(kind='directory',created_ns=0,modified_ns=0)
        value=self.db.get(self.table,path)
        if value is None:raise FileNotFoundError(errno.ENOENT,'Database file not found',path)
        if not isinstance(value,dict) or value.get('format')!='dbfs-v1' or value.get('kind') not in ('file','directory'):raise OSError(errno.EIO,'Malformed database filesystem entry',path)
        return value
    def save(self,path,kind,data=None,exclusive=False):
        path=self.normalize(path)
        if path=='/':raise IsADirectoryError(path)
        parent=posixpath.dirname(path)
        if self.entry(parent)['kind']!='directory':raise NotADirectoryError(parent)
        try:old=self.entry(path)
        except FileNotFoundError:old=None
        if exclusive and old is not None:raise FileExistsError(path)
        if old and old['kind']=='directory' and kind=='file':raise IsADirectoryError(path)
        now=time.time_ns();record=dict(format='dbfs-v1',kind=kind,created_ns=old['created_ns'] if old else now,modified_ns=now)
        if kind=='file':
            if len(data)>MAX_FILE:raise OSError(errno.EFBIG,'Database files are limited to 512 KiB',path)
            record.update(data=base64.b64encode(data).decode(),hphash512=hp_hexdigest(data))
        self.db.put(self.table,path,record)
    def read(self,path):
        value=self.entry(path)
        if value['kind']!='file':raise IsADirectoryError(self.normalize(path))
        try:data=base64.b64decode(value['data'],validate=True)
        except Exception:raise OSError(errno.EIO,'Malformed database file') from None
        if len(data)>MAX_FILE or hp_hexdigest(data)!=value.get('hphash512'):raise OSError(errno.EIO,'Database file checksum mismatch')
        return data
    def listdir(self,path='.'):
        path=self.normalize(path)
        if self.entry(path)['kind']!='directory':raise NotADirectoryError(path)
        prefix=path.rstrip('/')+'/'
        return sorted(key[len(prefix):] for key,_ in self.db.items(self.table) if isinstance(key,str) and key.startswith(prefix) and '/' not in key[len(prefix):] and key!=path)
    def open(self,file,mode='r',buffering=-1,encoding=None,errors=None,newline=None):
        if not isinstance(mode,str) or not mode or any(c not in 'rwaxbt+' for c in mode) or sum(mode.count(c) for c in 'rwax')!=1 or mode.count('+')>1 or mode.count('b')>1 or mode.count('t')>1 or ('b' in mode and 't' in mode):raise ValueError('Invalid file mode')
        if buffering==0 and 'b' not in mode:raise ValueError('Unbuffered text I/O is unsupported')
        if 'b' in mode and (encoding is not None or errors is not None or newline is not None):raise ValueError('Binary mode does not take encoding, errors or newline')
        path=self.normalize(file);operation=next(c for c in 'rwax' if c in mode)
        try:initial=self.read(path);exists=True
        except FileNotFoundError:initial=b'';exists=False
        if operation=='r' and not exists:raise FileNotFoundError(path)
        if operation=='x' and exists:raise FileExistsError(path)
        if operation in 'wx':initial=b''
        writable=operation!='r' or '+' in mode
        # Validate the parent before returning a handle, like normal open().
        if writable and self.entry(posixpath.dirname(path))['kind']!='directory':raise NotADirectoryError(path)
        raw=_Buffer(initial,self,path,mode,writable)
        if operation=='a':raw.seek(0,io.SEEK_END)
        return raw if 'b' in mode else io.TextIOWrapper(raw,encoding=encoding or 'utf-8',errors=errors,newline=newline)


class _Buffer(io.BytesIO):
    def __init__(self,data,fs,path,mode,writable):
        super().__init__(data);self.fs=fs;self.name=path;self.mode=mode;self._write=writable;self._read=mode[0]=='r' or '+' in mode;self.dirty=mode[0] in 'wx' or mode[0]=='a' and not data
    def readable(self):return self._read
    def writable(self):return self._write
    def read(self,*args):
        if not self._read:raise io.UnsupportedOperation('not readable')
        return super().read(*args)
    def readinto(self,*args):
        if not self._read:raise io.UnsupportedOperation('not readable')
        return super().readinto(*args)
    def readline(self,*args):
        if not self._read:raise io.UnsupportedOperation('not readable')
        return super().readline(*args)
    def write(self,data):
        if not self._write:raise io.UnsupportedOperation('not writable')
        if 'a' in self.mode:self.seek(0,io.SEEK_END)
        if max(len(self.getvalue()),self.tell()+len(data))>MAX_FILE:raise OSError(errno.EFBIG,'Database file exceeds 512 KiB')
        self.dirty=True;return super().write(data)
    def truncate(self,size=None):
        if not self._write:raise io.UnsupportedOperation('not writable')
        if (self.tell() if size is None else size)>MAX_FILE:raise OSError(errno.EFBIG,'Database file exceeds 512 KiB')
        self.dirty=True;return super().truncate(size)
    def flush(self):
        if not self.closed and self.dirty:
            self.fs.save(self.name,'file',self.getvalue(),exclusive='x' in self.mode)
            self.dirty=False;self.mode=self.mode.replace('x','w')
        return super().flush()
    def close(self):
        if not self.closed:
            try:self.flush()
            finally:super().close()


def mount(db,table='files'):
    global _default
    _default=FileSystem(db,table);return _default


def filesystem():
    if _default is None:raise RuntimeError('No database is bound; call dbfs.mount(db) outside a worker script')
    return _default


def open(file,mode='r',buffering=-1,encoding=None,errors=None,newline=None):return filesystem().open(file,mode,buffering,encoding,errors,newline)
def listdir(path='.'):return filesystem().listdir(path)
def getcwd():return filesystem().cwd
def chdir(path):
    fs=filesystem();path=fs.normalize(path)
    if fs.entry(path)['kind']!='directory':raise NotADirectoryError(path)
    fs.cwd=path


class Path:
    @classmethod
    def cwd(cls):return cls(filesystem().cwd)
    @classmethod
    def home(cls):return cls('/')
    def __init__(self,*parts,_fs=None):
        self._fs=_fs or (parts[0]._fs if parts and isinstance(parts[0],Path) else filesystem())
        self._path=self._fs.normalize(posixpath.join(*(os.fspath(p) for p in parts)) if parts else '.')
    def __fspath__(self):return self._path
    def __str__(self):return self._path
    def __repr__(self):return 'dbfs.Path('+repr(self._path)+')'
    def __truediv__(self,part):return Path(self._path,part,_fs=self._fs)
    def __eq__(self,other):return isinstance(other,Path) and self._fs is other._fs and self._path==other._path
    def __hash__(self):return hash((id(self._fs),self._path))
    @property
    def name(self):return PurePosixPath(self._path).name
    @property
    def stem(self):return PurePosixPath(self._path).stem
    @property
    def suffix(self):return PurePosixPath(self._path).suffix
    @property
    def suffixes(self):return PurePosixPath(self._path).suffixes
    @property
    def parent(self):return Path(posixpath.dirname(self._path),_fs=self._fs)
    @property
    def parts(self):return PurePosixPath(self._path).parts
    def resolve(self):return self
    absolute=resolve
    def joinpath(self,*parts):return Path(self._path,*parts,_fs=self._fs)
    def with_name(self,name):return Path(str(PurePosixPath(self._path).with_name(name)),_fs=self._fs)
    def with_suffix(self,suffix):return Path(str(PurePosixPath(self._path).with_suffix(suffix)),_fs=self._fs)
    def exists(self):
        try:self._fs.entry(self);return True
        except FileNotFoundError:return False
    def is_file(self):return self.exists() and self._fs.entry(self)['kind']=='file'
    def is_dir(self):return self.exists() and self._fs.entry(self)['kind']=='directory'
    def open(self,*args,**kwargs):return self._fs.open(self,*args,**kwargs)
    def read_bytes(self):return self._fs.read(self)
    def read_text(self,encoding=None,errors=None):return self.read_bytes().decode(encoding or 'utf-8',errors or 'strict')
    def write_bytes(self,data):
        if not isinstance(data,(bytes,bytearray,memoryview)):raise TypeError('Expected bytes')
        data=bytes(data);self._fs.save(self,'file',data);return len(data)
    def write_text(self,data,encoding=None,errors=None,newline=None):
        if not isinstance(data,str):raise TypeError('Expected text')
        with self.open('w',encoding=encoding,errors=errors,newline=newline) as stream:return stream.write(data)
    def mkdir(self,mode=0o777,parents=False,exist_ok=False):
        if self.exists():
            if exist_ok and self.is_dir():return
            raise FileExistsError(str(self))
        if parents and not self.parent.exists():self.parent.mkdir(parents=True,exist_ok=True)
        self._fs.save(self,'directory',exclusive=True)
    def iterdir(self):return iter([self/name for name in self._fs.listdir(self)])
    def glob(self,pattern):
        if not isinstance(pattern,str) or pattern.startswith('/') or '..' in pattern.split('/'):raise ValueError('Use a relative glob')
        prefix=self._path.rstrip('/')+'/'
        for key,_ in self._fs.db.items(self._fs.table):
            relative=key[len(prefix):]
            if key.startswith(prefix) and ('/' in pattern or '/' not in relative) and PurePosixPath(relative).match(pattern):yield Path(key,_fs=self._fs)
    def rglob(self,pattern):
        yield from self.glob(pattern)
        if not pattern.startswith('**/'):yield from self.glob('**/'+pattern)
    def unlink(self,missing_ok=False):
        if not self.exists():
            if missing_ok:return
            raise FileNotFoundError(str(self))
        if self.is_dir():raise IsADirectoryError(str(self))
        self._fs.db.delete(self._fs.table,self._path)
    def rmdir(self):
        if self._path=='/' or self._fs.listdir(self):raise OSError(errno.ENOTEMPTY,'Directory not empty',str(self))
        self._fs.db.delete(self._fs.table,self._path)
    def rename(self,target):
        target=Path(target,_fs=self._fs)
        if self.is_dir():raise io.UnsupportedOperation('Directory rename is not atomic in an event database')
        target.write_bytes(self.read_bytes());self.unlink();return target
    replace=rename
    def touch(self,mode=0o666,exist_ok=True):
        if self.exists() and not exist_ok:raise FileExistsError(str(self))
        self._fs.save(self,'file',self.read_bytes() if self.exists() else b'')
    def stat(self):
        entry=self._fs.entry(self);size=len(self.read_bytes()) if entry['kind']=='file' else 0
        return os.stat_result(((modes.S_IFDIR|0o700) if entry['kind']=='directory' else (modes.S_IFREG|0o600),0,0,1,0,0,size,entry['modified_ns']/1e9,entry['modified_ns']/1e9,entry['created_ns']/1e9))
