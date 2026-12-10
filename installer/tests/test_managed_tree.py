"""Managed authority boundaries, with synthetic manager and hierarchy, no services."""
from contextlib import nullcontext
import os
from pathlib import Path
import socket
import struct
import sys
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

sys.path.insert(0,str(Path(__file__).resolve().parents[2]))
from installer import release_namespace as ns
from plugins.trade import backend_admin as admin


def test_reserved_typed_namespaces(monkeypatch):
    kinds={1:ns._PID,2:ns._CGROUP};inos={1:ns._INIT_PID,2:ns._INIT_CGROUP};closed=[]
    def own(path,flags):return {'/proc/thread-self/ns/pid':1,'/proc/thread-self/ns/cgroup':2}[path]
    monkeypatch.setattr(ns,'os',SimpleNamespace(open=own,O_RDONLY=os.O_RDONLY,O_CLOEXEC=os.O_CLOEXEC,
        close=closed.append,fstat=lambda fd:SimpleNamespace(st_ino=inos[fd])))
    monkeypatch.setattr(ns.fcntl,'ioctl',lambda fd,op:kinds[fd] if op==ns._NS_GET_NSTYPE else None)
    ns.initial_namespaces();assert closed==[1,2]
    for values,fd in ((kinds,1),(kinds,2),(inos,1),(inos,2)):
        original=values[fd];values[fd]=original+1
        with pytest.raises(ValueError):ns.initial_namespaces()
        assert closed[-1]==fd;values[fd]=original


def test_manager_socket_liveness(monkeypatch):
    # Real poll and fd lifetimes; socket credentials below are a test double, not PID1 evidence.
    r,w=os.pipe();cred=[1,0,0]
    class Peer:
        def __enter__(self):return self
        def __exit__(self,*exc):pass
        def settimeout(self,t):pass
        def connect(self,path):assert path=='/run/systemd/private'
        def getsockopt(self,level,opt,*args):
            if opt==socket.SO_PEERCRED:return struct.pack('3i',*cred)
            assert opt==getattr(socket,'SO_PEERPIDFD',77);return os.dup(r)
    monkeypatch.setattr(socket,'socket',lambda *args:Peer())
    try:
        with ns.manager_peer():pass
        cred[0]=2
        with pytest.raises(ValueError),ns.manager_peer():pass
        cred[0]=1
        with pytest.raises(ValueError),ns.manager_peer():os.write(w,b'x')
    finally:os.close(r);os.close(w)


def test_manager_recaptured_not_cached(monkeypatch):
    monkeypatch.setattr(ns,'_pinned',None);monkeypatch.setattr(ns,'manager_peer',nullcontext)
    initial=Mock();fragment=Mock();monkeypatch.setattr(ns,'initial_namespaces',initial);monkeypatch.setattr(ns,'backend_fragment',fragment)
    unit=ns._UNIT;inv='1'*32;boot=['synthetic-boot'];cg='/system.slice/'+unit
    row=dict(LoadState='loaded',ActiveState='active',MainPID=str(os.getpid()),ControlGroup=cg,FragmentPath=str(ns._FRAGMENT),DropInPaths='',NeedDaemonReload='no',StandardInput='null',InvocationID=inv)
    monkeypatch.setattr(ns.subprocess,'check_output',lambda *a,**kw:'\n'.join(k+'='+v for k,v in row.items()))
    monkeypatch.setattr(Path,'read_text',lambda p:{'/proc/self/cgroup':'0::'+cg,'/proc/sys/kernel/random/boot_id':boot[0]}[str(p)])
    monkeypatch.setenv('INVOCATION_ID',inv);ns.capture();ns.verify();assert initial.call_count==fragment.call_count==2
    boot[0]='other-boot'
    with pytest.raises(ValueError):ns.verify()
    boot[0]='synthetic-boot'
    for k,v in [('MainPID','0'),('InvocationID','2'*32),('DropInPaths','foreign'),('ControlGroup','/other')]:
        old=row[k];row[k]=v
        with pytest.raises(ValueError):ns.verify()
        row[k]=old
    initial.side_effect=ValueError('child namespace')
    with pytest.raises(ValueError):ns.verify()


def test_managed_recursive_fence(tmp_path,monkeypatch):
    root=tmp_path/'cg';root.mkdir();mount=tmp_path/'mountinfo'
    monkeypatch.setattr(admin,'CGROUP_ROOT',root);monkeypatch.setattr(admin,'MOUNTINFO',mount)
    monkeypatch.setattr(ns,'_pinned',('synthetic',));verify=Mock();monkeypatch.setattr(ns,'verify',verify)
    for f in ('cgroup.controllers','cgroup.procs'):(root/f).touch()
    fd=os.open(root,os.O_DIRECTORY)
    try:mid=dict(l.split(':',1) for l in Path(f'/proc/self/fdinfo/{fd}').read_text().splitlines())['mnt_id'].strip()
    finally:os.close(fd)
    def line(path=root,sub='/',typ='cgroup2',mntid=mid):return f'{mntid} 2 0:1 {sub} {path} ro - {typ} cgroup rw\n'
    mount.write_text(line());events=root/'delegated.slice'/'deep'/'webtrade.service'/'cgroup.events';events.parent.mkdir(parents=True)
    probe=lambda _:dict(LoadState='masked',ActiveState='inactive',SubState='dead',MainPID='0',ControlGroup='')
    def check():return admin.verify_stopped(probe,root,mount)
    events.write_text('populated 0\n');assert check() and verify.call_count==1
    events.write_text('populated 1\n')
    with pytest.raises(RuntimeError,match='still populated'):check()
    events.unlink()
    with pytest.raises(RuntimeError,match='unobservable residual'):check()
    events.write_text('populated 0\n')
    for text in (line(sub='/slice'),line()+line(),line()+line(root/'deep'),line(typ='tmpfs'),line(mntid='0')):
        mount.write_text(text)
        with pytest.raises(RuntimeError,match='inspect cgroup'):check()
    mount.write_text(line());verify.side_effect=ValueError('current binding changed')
    with pytest.raises(RuntimeError,match='inspect cgroup'):check()
