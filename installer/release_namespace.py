"""Private system-manager-launched backend only. No API accepts a PID, FD, namespace path or claimed identity."""
import fcntl
import os
from pathlib import Path
import re
import socket
import struct
import subprocess
import select
from contextlib import contextmanager

_UNIT='kam-trade-backend.service'
_FRAGMENT=Path('/etc/systemd/system')/_UNIT
_NS_GET_NSTYPE=0xb703
_CGROUP=0x02000000
_PID=0x20000000
# Linux 6.12 include/linux/proc_ns.h: reserved initial nsfs inode numbers.
_INIT_CGROUP=0xeffffffb
_INIT_PID=0xeffffffc
_pinned=None


def captured():return _pinned is not None


def require(ok):
    if not ok:raise ValueError('unverified system-manager namespace provenance')


def initial_namespaces():
    # Reject foreign PID views and child cgroup namespaces even if their mount reports '/'.
    for name,kind,ino in [('pid',_PID,_INIT_PID),('cgroup',_CGROUP,_INIT_CGROUP)]:
        own=os.open('/proc/thread-self/ns/'+name,os.O_RDONLY|os.O_CLOEXEC)
        try:
            require(fcntl.ioctl(own,_NS_GET_NSTYPE)==kind)
            if os.fstat(own).st_ino!=ino:raise ValueError('noninitial '+name+' namespace')
        finally:os.close(own)


@contextmanager
def manager_peer():
    # Requires the real system manager's socket in the initial PID namespace. No environment bus address.
    with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as sock:
        sock.settimeout(2);sock.connect('/run/systemd/private');pid,uid,_=struct.unpack('3i',sock.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12));require((pid,uid)==(1,0))
        fd=sock.getsockopt(socket.SOL_SOCKET,getattr(socket,'SO_PEERPIDFD',77))
        try:
            poll=select.poll();poll.register(fd,select.POLLIN);require(not poll.poll(0))
            yield
            require(not poll.poll(0))
        finally:os.close(fd)


def manager():
    keys='LoadState ActiveState MainPID ControlGroup FragmentPath DropInPaths NeedDaemonReload InvocationID StandardInput'.split()
    out=subprocess.check_output(['/usr/bin/systemctl','--system','show','--all',*['--property='+k for k in keys],_UNIT],env={'LC_ALL':'C','PATH':'/usr/bin:/bin'},stdin=subprocess.DEVNULL,timeout=5,text=True)
    rows=dict(line.split('=',1) for line in out.splitlines());cg='/system.slice/'+_UNIT
    require(rows['LoadState']=='loaded' and rows['ActiveState']=='active')
    if rows['MainPID']!=str(os.getpid()):raise ValueError('not backend MainPID')
    require(rows['ControlGroup']==cg and Path('/proc/self/cgroup').read_text().splitlines()==['0::'+cg]);require(rows['FragmentPath']==str(_FRAGMENT) and rows['DropInPaths']=='' and rows['NeedDaemonReload']=='no' and rows['StandardInput']=='null');require(re.fullmatch('[0-9a-f]{32}',rows['InvocationID']) and rows['InvocationID']!='0'*32 and rows['InvocationID']==os.getenv('INVOCATION_ID'))
    return (os.getpid(),rows['InvocationID'],Path('/proc/sys/kernel/random/boot_id').read_text())


def backend_fragment(dest):
    from release_manage import unit_bodies,current
    body=unit_bodies(dest,['backend'],{'backend':('system',_UNIT)})['backend']
    require(current(_FRAGMENT)==body)


def capture():
    global _pinned
    require(_pinned is None)
    _pinned=current_binding()


def current_binding():
    initial_namespaces()
    with manager_peer():
        backend_fragment(Path(__file__).resolve().parents[2])
        return manager()


def verify():
    require(_pinned is not None and current_binding()==_pinned)


def frontend_unit(role,pid,group):
    from plugins.trade.backend_admin import MIGRATED
    from release_manage import current,unitpath,unit_bodies
    u=MIGRATED[role];dest=Path(__file__).resolve().parents[2];path=unitpath(u)
    require(current(path)==unit_bodies(dest,[role],MIGRATED)[role])
    keys='LoadState ActiveState UnitFileState FragmentPath DropInPaths NeedDaemonReload MainPID ControlGroup InvocationID'.split()
    user=u[0]=='user';env={'LC_ALL':'C','PATH':'/usr/bin:/bin',**({'XDG_RUNTIME_DIR':'/run/user/0'} if user else {})}
    out=subprocess.check_output(['/usr/bin/systemctl','--user' if user else '--system','show','--all',*['--property='+k for k in keys],u[1]],text=True,timeout=4,env=env,stdin=subprocess.DEVNULL)
    row=dict(line.split('=',1) for line in out.splitlines());cg=row['ControlGroup'];inv=row['InvocationID'];require(re.fullmatch('[0-9a-f]{32}',inv) and inv!='0'*32)
    require(Path(cg).is_absolute() and Path(cg).name==u[1] and group.splitlines()==['0::'+cg]);require(row==dict(LoadState='loaded',ActiveState='active',UnitFileState='enabled',FragmentPath=str(path),DropInPaths='',NeedDaemonReload='no',MainPID=str(pid),ControlGroup=cg,InvocationID=inv));return inv
