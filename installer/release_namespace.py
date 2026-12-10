"""Private system-manager-launched backend only. No API accepts a PID, FD, namespace path or claimed identity."""
import fcntl
import os
from pathlib import Path
import re
import socket
import struct
import subprocess
import array
import select
import threading
import time

from . import release_observer as obs

_UNIT='kam-trade-backend.service'
_FRAGMENT=Path('/etc/systemd/system')/_UNIT
_NS_GET_NSTYPE=0xb703
_CGROUP=0x02000000
_PID=0x20000000
# Linux UAPI include/uapi/linux/nsfs.h (v6.18); supported target must actually match.
_INIT_CGROUP=0xeffffffb
_INIT_PID=0xeffffffc
_pinned=None
_measurement=threading.RLock()


def captured():return _pinned is not None


def require(ok):
    if not ok:raise ValueError('unverified system-manager namespace provenance')


def same_initial_namespace(fd):
    # Reject foreign PID views and child cgroup namespaces even if their mount reports '/'.
    for name,kind,ino in [('pid',_PID,_INIT_PID),('cgroup',_CGROUP,_INIT_CGROUP)]:
        own=os.open('/proc/thread-self/ns/'+name,os.O_RDONLY|os.O_CLOEXEC)
        try:
            require(fcntl.ioctl(own,_NS_GET_NSTYPE)==kind)
            if os.fstat(own).st_ino!=ino:raise ValueError('noninitial '+name+' namespace')
            if name=='cgroup':
                require(fcntl.ioctl(fd,_NS_GET_NSTYPE)==kind and os.path.samestat(os.fstat(own),os.fstat(fd)))
                require(fcntl.fcntl(fd,fcntl.F_GETFL)&os.O_ACCMODE==os.O_RDONLY)
        finally:os.close(own)


def manager():
    # Requires the real system manager's socket in the initial PID namespace. No environment bus address.
    with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as sock:
        sock.settimeout(2);sock.connect('/run/systemd/private');pid,uid,_=struct.unpack('3i',sock.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12));require((pid,uid)==(1,0))
    keys='LoadState ActiveState MainPID ControlGroup FragmentPath DropInPaths NeedDaemonReload InvocationID StandardInput'.split()
    out=subprocess.check_output(['/usr/bin/systemctl','--system','show','--all',*['--property='+k for k in keys],_UNIT],env={'LC_ALL':'C','PATH':'/usr/bin:/bin'},stdin=subprocess.DEVNULL,timeout=5,text=True)
    rows=dict(line.split('=',1) for line in out.splitlines());cg='/system.slice/'+_UNIT
    require(rows['LoadState']=='loaded' and rows['ActiveState']=='active')
    if rows['MainPID']!=str(os.getpid()):raise ValueError('not backend MainPID')
    require(rows['ControlGroup']==cg and Path('/proc/self/cgroup').read_text().splitlines()==['0::'+cg]);require(rows['FragmentPath']==str(_FRAGMENT) and rows['DropInPaths']=='' and rows['NeedDaemonReload']=='no' and rows['StandardInput']=='file');require(re.fullmatch('[0-9a-f]{32}',rows['InvocationID']) and rows['InvocationID']==os.getenv('INVOCATION_ID'))
    return (os.getpid(),rows['InvocationID'],Path('/proc/sys/kernel/random/boot_id').read_text())


def backend_fragment(dest):
    from release_manage import unit_bodies,current
    body=unit_bodies(dest,['backend'],{'backend':('system',_UNIT)})['backend']
    require(current(_FRAGMENT)==body and body.splitlines().count('StandardInput=file:/proc/1/ns/cgroup')==1)


def capture():
    global _pinned
    dest=Path(__file__).resolve().parents[2];backend_fragment(dest)
    require(_pinned is None);same_initial_namespace(0);binding=manager();fd=fcntl.fcntl(0,fcntl.F_DUPFD_CLOEXEC,3)
    try:
        with open('/dev/null','rb') as devnull:os.dup2(devnull.fileno(),0,inheritable=False)
    except BaseException:os.close(fd);raise
    try: listener=obs.listener(dest)
    except BaseException:os.close(fd);raise
    _pinned=(fd,binding,listener)
    # Refuse before creating a backend token, data socket or admin endpoint.
    try:verify()
    except BaseException:_pinned=None;os.close(fd);raise


def frontend_unit(role,pid,group):
    from plugins.trade.backend_admin import MIGRATED
    from release_manage import current,unitpath,unit_bodies
    u=MIGRATED[role];dest=Path(__file__).resolve().parents[2];path=unitpath(u)
    require(current(path)==unit_bodies(dest,[role],MIGRATED)[role])
    keys='LoadState ActiveState UnitFileState FragmentPath DropInPaths NeedDaemonReload MainPID ControlGroup InvocationID'.split()
    user=u[0]=='user';env={'LC_ALL':'C','PATH':'/usr/bin:/bin',**({'XDG_RUNTIME_DIR':'/run/user/0'} if user else {})}
    out=subprocess.check_output(['/usr/bin/systemctl','--user' if user else '--system','show','--all',*['--property='+k for k in keys],u[1]],text=True,timeout=4,env=env,stdin=subprocess.DEVNULL)
    row=dict(line.split('=',1) for line in out.splitlines());cg=row['ControlGroup'];inv=obs.invocation(row['InvocationID'])
    require(Path(cg).is_absolute() and Path(cg).name==u[1] and group.splitlines()==['0::'+cg]);require(row==dict(LoadState='loaded',ActiveState='active',UnitFileState='enabled',FragmentPath=str(path),DropInPaths='',NeedDaemonReload='no',MainPID=str(pid),ControlGroup=cg,InvocationID=inv));return inv


def verify():
    if _pinned is None:raise ValueError('missing system-manager namespace provenance')
    fd,binding,listener=_pinned;dest=Path(__file__).resolve().parents[2]
    with _measurement:
        same_initial_namespace(fd);backend_fragment(dest);require(manager()==binding and obs.listener(dest)==listener)
        # A process already running at the start of this measurement cannot supply freshness.
        # The preceding one-shot may still be exiting after its ACK. Never reuse it.
        until=time.monotonic()+3
        while True:
            row=obs.show(obs.SERVICE)
            if obs.idle(row):break
            require(obs.owned(obs.SERVICE,row) and row['ActiveState'] in ('active','deactivating') and time.monotonic()<until)
            time.sleep(.025)
        with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as conn:
            conn.settimeout(5);conn.setsockopt(socket.SOL_SOCKET,socket.SO_PASSCRED,1)
            conn.setsockopt(socket.SOL_SOCKET,getattr(socket,'SO_PASSPIDFD',76),1)
            conn.connect(str(obs.PATH));require(struct.unpack('3i',conn.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))[:2]==(1,0))
            nonce=os.urandom(32);conn.sendall(nonce)
            data,control,flags,_=conn.recvmsg(32,256,socket.MSG_CMSG_CLOEXEC|socket.MSG_WAITALL)
            with observation(data,control,flags,nonce) as (pid,nsfd,pidfd):
                live=select.poll();live.register(pidfd,select.POLLIN)
                require(not live.poll(0) and re.search(r'^Pid:\s+'+str(pid)+r'$',Path('/proc/self/fdinfo/'+str(pidfd)).read_text(),re.M))
                invocation=obs.sender(pid,row['InvocationID']);same_initial_namespace(nsfd)
                backend_fragment(dest);require(obs.listener(dest)==listener and manager()==binding)
                require(obs.sender(pid,row['InvocationID'])==invocation and not live.poll(0));conn.sendall(b'Y')


from contextlib import contextmanager

@contextmanager
def current_tree_view():
    # The one-shot helper itself creates and removes a cgroup. Finish that
    # activation before walking the full tree, with no intervening request
    # from this backend. Never skip a vanished directory or accept partial IO.
    with _measurement:
        verify()
        end=time.monotonic()+3
        while True:
            row=obs.show(obs.SERVICE)
            require(obs.owned(obs.SERVICE,row) and row['Result']=='success')
            if obs.idle(row):
                try:Path('/sys/fs/cgroup/system.slice',obs.SERVICE).stat()
                except FileNotFoundError:break
            require(time.monotonic()<end);time.sleep(.025)
        yield


@contextmanager
def observation(data,control,flags,nonce):
    fds=[];pids=[];creds=[];valid=True
    try:
        # Collect all delivered descriptors before rejecting malformed ancillary data.
        for level,kind,raw in control:
            if level==socket.SOL_SOCKET and kind in (socket.SCM_RIGHTS,4):  # Linux SCM_PIDFD
                a=array.array('i');n=len(raw)//a.itemsize*a.itemsize;a.frombytes(raw[:n]);valid &= n==len(raw)
                (fds if kind==socket.SCM_RIGHTS else pids).extend(a)
            elif level==socket.SOL_SOCKET and kind==socket.SCM_CREDENTIALS and len(raw)==12:creds.append(struct.unpack('3i',raw))
            else:valid=False
        require(valid and not flags&(socket.MSG_TRUNC|socket.MSG_CTRUNC) and data==nonce and len(fds)==len(pids)==len(creds)==1)
        pid,uid,gid=creds[0];require(pid>1 and (uid,gid)==(65534,65534));yield pid,fds[0],pids[0]
    finally:
        for fd in fds+pids:os.close(fd)
