"""Parent-side lifecycle for the optional fail-closed DBFS FUSE backend."""
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import time

from fuse_dbfs import MAX_JOURNAL


class FUSESession:
    def __init__(self, work, snapshot, root):
        self.mount = Path(work) / 'dbfs-fuse'
        self.snapshot = snapshot
        self.root = root
        self.process = None
        self.fds = []

    @staticmethod
    def available():
        return (os.path.exists('/dev/fuse') and shutil.which('fusermount3') is not None and
                hasattr(os,'memfd_create') and importlib.util.find_spec('fuse') is not None)

    def __enter__(self):
        if not self.available():
            raise RuntimeError('FUSE DBFS requires /dev/fuse, fusermount3 and a compatible fusepy binding')
        self.mount.mkdir(mode=0o700)
        snapshot_fd=os.memfd_create('dbfs-snapshot',0)
        journal_fd=os.memfd_create('dbfs-journal',0)
        self.fds=[snapshot_fd,journal_fd]
        try:
            payload=json.dumps(self.snapshot,allow_nan=False,separators=(',',':')).encode()
            if len(payload)>4*1024*1024:raise ValueError('DBFS FUSE snapshot too large')
            os.write(snapshot_fd,payload)
            self.process=subprocess.Popen([sys.executable,str(Path(__file__).with_name('fuse_dbfs.py')),
                                           str(self.mount),str(snapshot_fd),str(journal_fd),self.root],
                                          pass_fds=self.fds,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,
                                          stderr=subprocess.PIPE,env=dict(PATH=os.defpath,HOME='/tmp',LANG='C.UTF-8'))
            deadline=time.monotonic()+10
            while time.monotonic()<deadline:
                if os.path.ismount(self.mount):return self
                if self.process.poll() is not None:
                    raise RuntimeError('FUSE mount exited before becoming ready')
                time.sleep(.05)
            raise TimeoutError('Timed out waiting for DBFS FUSE mount')
        except BaseException:
            self.close()
            raise

    def operations(self):
        if not self.fds:raise RuntimeError('FUSE session already closed')
        journal=self.fds[1]
        length=os.lseek(journal,0,os.SEEK_END)
        if length>MAX_JOURNAL:raise ValueError('FUSE operation journal exceeds limit')
        os.lseek(journal,0,os.SEEK_SET)
        data=bytearray()
        while len(data)<length:
            block=os.read(journal,min(65536,length-len(data)))
            if not block:break
            data.extend(block)
        return [json.loads(line) for line in data.splitlines() if line]

    def close(self):
        if self.process is not None:
            if os.path.ismount(self.mount):
                subprocess.run(['fusermount3','-u',str(self.mount)],timeout=5,
                               stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            try:self.process.wait(timeout=2)
            except subprocess.TimeoutExpired:
                self.process.terminate()
                try:self.process.wait(timeout=2)
                except subprocess.TimeoutExpired:self.process.kill();self.process.wait()
            if self.process.stderr:self.process.stderr.close()
            self.process=None
        for fd in self.fds:os.close(fd)
        self.fds=[]

    def __exit__(self,*_):self.close()
