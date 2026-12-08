"""Irreversible process-launch restrictions applied inside user-code guests."""
import ctypes
import errno
import os
import subprocess


def landlock_abi():
    if os.uname().machine.lower() not in ('x86_64','amd64','aarch64','arm64'):
        return 0
    libc=ctypes.CDLL(None,use_errno=True)
    result=libc.syscall(444,ctypes.c_void_p(),ctypes.c_size_t(0),ctypes.c_uint32(1))
    return result if result>=1 else 0


def restrict_filesystem_writes(required=False):
    """Landlock deny-by-default write policy for the isolated guest.

    Bubblewrap already excludes host writes. Landlock is an independent
    kernel-enforced layer and only grants writes beneath /work, /tmp and the
    sandbox's synthetic /dev.
    """
    libc=ctypes.CDLL(None,use_errno=True)
    syscall=libc.syscall
    syscall.restype=ctypes.c_long
    abi=landlock_abi()
    if not abi:
        if required:raise RuntimeError('Landlock is unavailable in this kernel')
        return False
    rights=sum(1<<bit for bit in (1,4,5,6,7,8,9,10,11,12))
    if abi>=2:rights |= 1<<13
    if abi>=3:rights |= 1<<14

    class Ruleset(ctypes.Structure):
        _fields_=[('handled_access_fs',ctypes.c_uint64)]
    class PathRule(ctypes.Structure):
        _fields_=[('allowed_access',ctypes.c_uint64),('parent_fd',ctypes.c_int)]

    rules=Ruleset(rights)
    rules_fd=syscall(444,ctypes.byref(rules),ctypes.sizeof(rules),ctypes.c_uint32(0))
    if rules_fd<0:raise OSError(ctypes.get_errno(),'Landlock ruleset creation failed')
    try:
        for path in ('/work','/tmp','/dev'):
            descriptor=os.open(path,os.O_PATH|os.O_CLOEXEC)
            try:
                entry=PathRule(rights,descriptor)
                if syscall(445,rules_fd,ctypes.c_uint32(1),ctypes.byref(entry),ctypes.c_uint32(0))<0:
                    raise OSError(ctypes.get_errno(),'Landlock write rule failed')
            finally:os.close(descriptor)
        if libc.prctl(38,1,0,0,0)<0:
            raise OSError(ctypes.get_errno(),'No-new-privileges failed')
        if syscall(446,rules_fd,ctypes.c_uint32(0))<0:
            raise OSError(ctypes.get_errno(),'Landlock enforcement failed')
    finally:os.close(rules_fd)
    return True


def require_support():
    if os.uname().machine.lower() not in ('x86_64','amd64','aarch64','arm64'):
        raise RuntimeError('Guest process policy requires a supported x86-64 or ARM64 Linux worker')
    try:return ctypes.CDLL('libseccomp.so.2',use_errno=True)
    except OSError as error:raise RuntimeError('Install libseccomp2 on this worker to enforce guest process restrictions') from error


def install(lock_affinity=False):
    # The supervisor/installer remains outside this filter. Threads are allowed;
    # fork-like clone calls and executable replacement are denied by the kernel.
    library=require_support()
    restrict_filesystem_writes(required=os.environ.get('PEER_REQUIRE_LANDLOCK')=='1')
    library.seccomp_init.argtypes=[ctypes.c_uint32];library.seccomp_init.restype=ctypes.c_void_p
    library.seccomp_syscall_resolve_name.argtypes=[ctypes.c_char_p];library.seccomp_syscall_resolve_name.restype=ctypes.c_int
    library.seccomp_rule_add.argtypes=[ctypes.c_void_p,ctypes.c_uint32,ctypes.c_int,ctypes.c_uint]
    library.seccomp_load.argtypes=[ctypes.c_void_p]
    library.seccomp_release.argtypes=[ctypes.c_void_p]
    class Comparison(ctypes.Structure):
        _fields_=[('arg',ctypes.c_uint),('op',ctypes.c_uint),('a',ctypes.c_uint64),('b',ctypes.c_uint64)]
    library.seccomp_rule_add_array.argtypes=[ctypes.c_void_p,ctypes.c_uint32,ctypes.c_int,ctypes.c_uint,ctypes.POINTER(Comparison)]
    context=library.seccomp_init(0x7fff0000)
    if not context:raise RuntimeError('Unable to initialize guest process restrictions')
    try:
        for name in ('execve','execveat','fork','vfork','clone3')+(('sched_setaffinity',) if lock_affinity else ()):
            number=library.seccomp_syscall_resolve_name(name.encode())
            if number<0:
                if name in ('execve','execveat','clone3','sched_setaffinity'):raise RuntimeError('Upgrade libseccomp to support '+name)
                continue
            action=0x00050000|(errno.ENOSYS if name=='clone3' else errno.EPERM)
            if library.seccomp_rule_add(context,action,number,0):raise RuntimeError('Unable to restrict '+name)
        clone=library.seccomp_syscall_resolve_name(b'clone')
        comparison=Comparison(0,7,0x10000,0)  # flags & CLONE_THREAD == 0
        if clone<0 or library.seccomp_rule_add_array(context,0x00050000|errno.EPERM,clone,1,ctypes.byref(comparison)):
            raise RuntimeError('Unable to restrict process creation')
        if library.seccomp_load(context):raise RuntimeError('Unable to enforce guest process restrictions')
    finally:library.seccomp_release(context)
    def denied(*args,**kwargs):raise PermissionError('Shell commands and child processes are disabled in worker scripts')
    for name in dir(os):
        if name in ('system','popen','fork','forkpty','startfile','posix_spawn','posix_spawnp') or name.startswith(('exec','spawn')):
            if callable(getattr(os,name,None)):setattr(os,name,denied)
    for name in ('Popen','run','call','check_call','check_output','getoutput','getstatusoutput'):
        setattr(subprocess,name,denied)
