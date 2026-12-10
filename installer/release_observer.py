"""Fixed observation-only units. Never consult caller paths or cached evidence."""
import os
from pathlib import Path
import re
import stat
import subprocess

STEM = 'unitrade-origin-observer'
SOCKET, SERVICE = STEM+'.socket', STEM+'.service'
PATH = Path('/run')/(STEM+'.sock')
UNITS = Path('/etc/systemd/system')
COMMON = 'LoadState ActiveState SubState UnitFileState FragmentPath DropInPaths NeedDaemonReload InvocationID ControlGroup Result Job'


def require(ok):
    if not ok: raise ValueError('unverified product namespace observer')


def bodies(dest):
    return {SOCKET: f"""[Unit]
Description=UniTrade namespace observation listener
[Socket]
ListenStream={PATH}
SocketMode=0600
Accept=no
RemoveOnStop=yes
Service={SERVICE}
[Install]
WantedBy=multi-user.target
""", SERVICE: f"""[Unit]
Description=UniTrade single-use namespace observation
RefuseManualStart=yes
StartLimitIntervalSec=10
StartLimitBurst=60
[Service]
Type=exec
User=65534
Group=65534
UMask=0077
CapabilityBoundingSet=
NoNewPrivileges=yes
PrivateTmp=yes
PrivateDevices=yes
PrivateNetwork=yes
ProtectHome=yes
ProtectSystem=strict
ProtectKernelTunables=yes
ProtectKernelModules=yes
RestrictNamespaces=yes
RestrictAddressFamilies=AF_UNIX
InaccessiblePaths=-/run/kam-trade-backend -/etc/kam-trade-backend -/var/lib/kam-trade-backend -/var/lib/kam-unitrade-profiles -/run/systemd/private -/run/dbus -/run/user -/opt/kam-unitrade-private
LoadCredential=reply.py:{dest}/source/installer/release_origin_reply.py
StandardInput=file:/proc/1/ns/cgroup
ExecStart=/usr/bin/python3 -ISB %d/reply.py
RuntimeMaxSec=15
Restart=no
"""}


def show(name):
    require(name in (SOCKET,SERVICE))
    keys = (COMMON + (' ControlPID' if name == SOCKET else ' MainPID StandardInput')).split()
    p = subprocess.run(['/usr/bin/systemctl','--system','show','--all',*['--property='+k for k in keys],name],stdin=subprocess.DEVNULL,capture_output=True,text=True,timeout=4,env={'LC_ALL':'C','PATH':'/usr/bin:/bin'})
    rows = dict(line.split('=',1) for line in p.stdout.splitlines()); require(set(rows)==set(keys))
    require(p.returncode==0 or (p.returncode==4 and rows['LoadState']=='not-found'))
    if rows['Job']=='0':rows['Job']=''  # D-Bus no-job sentinel, never normalize a live job.
    return rows


def pid(name,row):return row['ControlPID' if name==SOCKET else 'MainPID']


def owned(name,row):
    return row['LoadState']=='loaded' and row['FragmentPath']==str(UNITS/name) and row['DropInPaths']=='' and row['NeedDaemonReload']=='no'


def invocation(value):
    require(re.fullmatch('[0-9a-f]{32}',value) and value!='0'*32);return value


def endpoint(active):
    if not active: require(not os.path.lexists(PATH));return
    s=PATH.lstat();require(stat.S_ISSOCK(s.st_mode) and stat.S_IMODE(s.st_mode)==0o600 and s.st_uid==s.st_gid==0 and s.st_nlink==1)
    return (s.st_dev,s.st_ino)


def listener(dest):
    from release_payload import trusted,hashfile
    for name,body in bodies(dest).items():
        path=trusted(UNITS/name);require(path.is_file() and path.stat().st_nlink==1 and path.read_text()==body)
    row=show(SOCKET);require(owned(SOCKET,row) and row['SubState'] in ('listening','running') and (row['ActiveState'],row['ControlPID'],row['UnitFileState'],row['Result'])==('active','0','enabled','success') and not row['Job'])
    helper=trusted(dest/'source/installer/release_origin_reply.py');require(helper.is_file() and helper.stat().st_nlink==1)
    return invocation(row['InvocationID']), endpoint(True),hashfile(helper)


def idle(row):
    return owned(SERVICE,row) and (row['ActiveState'],row['SubState'],row['MainPID'],row['UnitFileState'],row['Result'],row['Job'])==('inactive','dead','0','static','success','')


def sender(pid,previous):
    row=show(SERVICE);group='/system.slice/'+SERVICE
    require(owned(SERVICE,row) and row['ActiveState']=='active' and row['MainPID']==str(pid) and row['ControlGroup']==group and row['StandardInput']=='file' and row['UnitFileState']=='static' and not row['Job'])
    require(Path(f'/proc/{pid}/cgroup').read_text().splitlines()==['0::'+group]);current=invocation(row['InvocationID']);require(current!=previous);return current


def inventory(record,dest):
    if not record:return {}
    expected=bodies(dest);require(record.get('observer')==expected)
    return {UNITS/n:body for n,body in expected.items()}


def absent(name,row):
    return (row['LoadState'],row['ActiveState'],row['SubState'],pid(name,row),row['FragmentPath'],row['DropInPaths'],row['UnitFileState'],row['Job'])==('not-found','inactive','dead','0','','','','')


def stopped(name,row):
    state='disabled' if name==SOCKET else 'static'
    return owned(name,row) and (row['ActiveState'],row['SubState'],pid(name,row),row['UnitFileState'],row['Result'],row['Job'])==('inactive','dead','0',state,'success','')


def check(installed,live=False):
    active=False
    for name in (SOCKET,SERVICE):
        row=show(name)
        if not installed:
            require(absent(name,row) and not os.path.lexists(UNITS/name));continue
        require(owned(name,row) and not row['Job'])
        if name==SOCKET:
            active=row['ActiveState']=='active'
            require(stopped(name,row) and not live or (active and row['SubState'] in ('running','listening') and row['UnitFileState']=='enabled' and row['ControlPID']=='0' and row['Result']=='success'))
            endpoint(active)
        else:
            require(idle(row) or (active and row['ActiveState']=='active' and int(row['MainPID'])>1 and row['UnitFileState']=='static'))
    if not installed:endpoint(False)


def publication(before,after,current,empty):
    # Under the transaction authority lock, including resume after partial file replacement.
    groups=set();endpoint(False)
    for name in (SOCKET,SERVICE):
        path=UNITS/name;row=show(name);body=current(path)
        require(body in (before.get(path),after.get(path)))
        require(absent(name,row) or (stopped(name,row) and body is not None))
        groups.add(row['ControlGroup'])
    empty({SOCKET,SERVICE},groups)


def stop(expected,current,ctl,empty):
    from release_lifecycle import LifecycleRefusal,reason
    errors=[];groups=set()
    # Inspect both members first; stopping a listener must never affect a foreign responder.
    def claimed(name):
        row=show(name);require(current(UNITS/name)==expected[UNITS/name] and owned(name,row) and not row['Job']);groups.add(row['ControlGroup']);return row
    rows={name:claimed(name) for name in (SOCKET,SERVICE)}
    endpoint(rows[SOCKET]['ActiveState']=='active')
    for name in (SOCKET,SERVICE):
        try:
            row=claimed(name)
            if row['ActiveState']=='failed' or row['Result']!='success':errors.append(name+'/pre:failed')
            ctl(('system',name),*(['disable','--now'] if name==SOCKET else ['stop']))
        except Exception as exc:errors.append(name+'/stop:'+reason(exc))
    for name in (SOCKET,SERVICE):
        try:require(stopped(name,claimed(name)))
        except Exception as exc:errors.append(name+'/post:'+reason(exc))
    try:endpoint(False);empty({SOCKET,SERVICE},groups)
    except Exception as exc:errors.append('observer residual:'+reason(exc))
    if errors:raise LifecycleRefusal('; '.join(errors))
