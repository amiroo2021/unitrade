"""Inventory both managers without changing a unit. Called only by the backend."""
from pathlib import Path
import os
import sys

if __name__=='__main__':
    if not sys.flags.isolated or not sys.flags.no_site: raise SystemExit('isolated distro interpreter required')
    sys.path.extend((str(Path(__file__).resolve().parents[1]),'/usr/lib/python3/dist-packages'))

from installer import existing_hermes_inventory as old, existing_hermes_peer as peer
from installer import release_namespace as ns
from installer.ut_system import UNITS,standalone
from installer.light_admission import observe,properties,trusted
from plugins.trade import backend_admin as admin,trade_runtime_identity as identity


def classify(units,scope,name):
    return next((r for r,s in units.items() if (s['scope'],s['name'])==(scope,name)),None)


def inspect(live):
    ns.initial_namespaces()
    if peer._group(os.getppid())!='/system.slice/kam-trade-backend.service': raise RuntimeError('backend parent required')
    manifest=identity.origin_json(trusted(identity.MANIFEST).read_bytes()); units=manifest['light_runtime']['units']
    names=old.NAMES | {s['name'] for s in units.values()}
    processes={}; group_root=admin.CGROUP_ROOT
    def scan(scope,conn):
        for name in sorted(names):
            role=classify(units,scope,name)
            if role is None:
                old.inactive(conn,name,persistent_mask=live and (scope,name) in UNITS.values(),
                             allow_dormant_gateway=not live)
                continue
            spec=units[role]
            if not live and role!='backend':
                # Frontends are intentionally not yet running at backend-first boot.
                row=properties(scope,name,'ActiveState','MainPID','SubState')
                if row=={'ActiveState':'inactive','MainPID':'0','SubState':'dead'}: continue
            p=observe(spec)
            if role=='backend' and p.pid!=os.getppid(): raise RuntimeError('competing backend invocation')
            groups={p.cgroup}
            with peer._unit(conn,name,groups) as record:
                if int(record['MainPID'])!=p.pid or bytes(record['InvocationID']).hex()!=p.invocation:
                    raise RuntimeError('manager generation changed')
            processes[role]=p
    with peer._manager('unix:path=/run/systemd/private',1) as system:
        scan('system',system)
        if old.user_manager_absent(system):
            if live or any(s['scope']=='user' for s in units.values()):
                raise RuntimeError('cannot verify root-user writer fences without its manager')
        else:
            with peer._unit(system,'user@0.service',{peer._USER},manager=True) as controller:
                with peer._manager('unix:path=/run/user/0/systemd/private',int(controller['MainPID'])) as user:
                    scan('user',user)
    allowed={group_root/p.cgroup.lstrip('/'):r for r,p in processes.items()}
    for group in admin._cgroup_tree(group_root,admin.MOUNTINFO):
        if group in allowed:
            role=allowed[group];members=(group/'cgroup.procs').read_text().splitlines();main=str(processes[role].pid)
            if main not in members or live and role!='backend' and members!=[main]: raise RuntimeError('nonexclusive frontend cgroup')
        elif group.name in names or live and any(p in group.parents for p,r in allowed.items() if r!='backend'):
            if dict(line.split() for line in (group/'cgroup.events').read_text().splitlines()).get('populated')!='0':
                raise RuntimeError('competing writer cgroup')
    pids={p.pid for p in processes.values()}|{os.getpid()}
    standalone(Path('/proc'),pids)
    for entry in Path('/proc').iterdir():
        if not entry.name.isdecimal() or int(entry.name) in pids: continue
        try: args=(entry/'cmdline').read_bytes().split(b'\0')
        except (FileNotFoundError,ProcessLookupError): continue
        if any(a.endswith(b'/light_runtime.py') and b in (b'backend',b'webtrade',b'webtrade2') for a,b in zip(args,args[1:])):
            raise RuntimeError('competing standalone lightweight service')
    for role,old_process in processes.items():
        if observe(units[role])!=old_process: raise RuntimeError('inventory changed')

if __name__=='__main__':
    if sys.argv[1:] not in (['live'],['boot']): raise SystemExit('expected boot or live')
    inspect(sys.argv[1]=='live')
