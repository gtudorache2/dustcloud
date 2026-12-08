"""Operator-controlled limits shared by scripts and distributed functions."""
import os
from pathlib import Path
import re
import shutil
import sys
import tempfile
import importlib.util

def gpu_devices():
    paths=[Path('/dev/dxg'),*sorted(Path('/dev/dri').glob('renderD*'))]
    return [str(p) for p in paths if re.fullmatch(r'/dev/(dxg|dri/renderD[0-9]+)',str(p))
            and not p.is_symlink() and p.is_char_device() and os.access(p,os.R_OK|os.W_OK)]
DEFAULTS=dict(memory_limit_mb=768,cpu_cores=0,scratch_limit_mb=16,
              file_limit_mb=32,install_file_limit_mb=4096,gpu_mode='disabled')
RANGES=dict(memory_limit_mb=(256,16384),cpu_cores=(0,1024),
            scratch_limit_mb=(1,4096),file_limit_mb=(1,4096),
            install_file_limit_mb=(1024,16384))


def settings(config):
    value={key:config.get(key,default) for key,default in DEFAULTS.items()}
    for key,(low,high) in RANGES.items():
        if type(value[key]) is not int or not low<=value[key]<=high:
            raise ValueError(key+' must be an integer from '+str(low)+' to '+str(high))
    if value['gpu_mode']!='disabled' and value['gpu_mode'] not in gpu_devices():
        raise ValueError('Selected GPU device is unavailable or not accessible by this worker')
    return value


def offer(config):
    value=settings(config)
    cpus=len(os.sched_getaffinity(0)) if hasattr(os,'sched_getaffinity') else (os.cpu_count() or 1)
    value['cpu_cores']=min(value['cpu_cores'] or cpus,cpus)
    value['free_disk_mb']=shutil.disk_usage(tempfile.gettempdir()).free//1024**2
    value['pip_available']=importlib.util.find_spec('pip') is not None
    value['execution_error']=''
    if sys.platform!='linux' or not hasattr(os,'memfd_create') or not shutil.which('bwrap'):
        value['execution_error']='Worker needs Linux Python with memfd support and bubblewrap'
    elif not str(Path(sys.base_prefix).resolve()).startswith('/usr/') and str(Path(sys.base_prefix).resolve())!='/usr':
        value['execution_error']='Start the worker with the system Python worker environment, not Anaconda'
    else:
        try:
            from guest_policy import require_support
            require_support()
        except RuntimeError as error:value['execution_error']=str(error)
    if config.get('filesystem_backend')=='fuse':
        from fuse_worker import FUSESession
        if not FUSESession.available():
            value['execution_error']='Required DBFS FUSE filesystem is unavailable (/dev/fuse, fusermount3, fusepy)'
        else:
            from guest_policy import landlock_abi
            if not landlock_abi():value['execution_error']='Required Landlock kernel support is unavailable'
    return value


def requirements(packages,overrides=None):
    tensorflow=any(re.match(r'tensorflow(?:[-_.]cpu)?(?:[<>=!~\[]|$)',p,re.I) for p in packages)
    needed=dict(memory_limit_mb=8192 if tensorflow else 768,
                install_file_limit_mb=4096 if tensorflow else 1024,
                free_disk_mb=4096 if tensorflow else (512 if packages else 64),
                cpu_cores=1,scratch_limit_mb=16,pip_available=bool(packages))
    for field in ('memory_limit_mb','cpu_cores','scratch_limit_mb'):
        minimum=(overrides or {}).get('required_'+field,needed[field])
        if type(minimum) is not int or minimum<1:raise ValueError('Invalid required '+field)
        needed[field]=max(needed[field],minimum)
    return needed


def check(resources,needed):
    if not isinstance(resources,dict):return 'Worker needs an update to advertise available resources'
    if resources.get('execution_error'):return resources['execution_error']
    for field,minimum in needed.items():
        actual=resources.get(field)
        if field=='pip_available':
            if minimum and actual is not True:return 'Worker Python needs pip installed'
        elif type(actual) is not int or actual<minimum:
            return field+': requires '+str(minimum)+', worker offers '+str(actual)
    return ''
