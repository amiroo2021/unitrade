"""Bind observed manager generations and actual connected peers to native origin reports."""
from dataclasses import dataclass
import hashlib
import os
from pathlib import Path
import re
import stat
import subprocess
from threading import RLock

from installer import existing_hermes_peer as peer, release_namespace as ns
from plugins.trade import backend_admin as admin
from plugins.trade import trade_runtime_identity as identity


def properties(scope,unit,*keys):
    if scope not in ('system','user') or not re.fullmatch(r'[a-z0-9@.-]+\.service',unit): raise ValueError('invalid service')
    env={'PATH':'/usr/bin:/bin','LC_ALL':'C',**({'XDG_RUNTIME_DIR':'/run/user/0'} if scope=='user' else {})}
    result=subprocess.run(['/usr/bin/systemctl','--'+scope,'show','--all',unit,*['-p'+key for key in keys]],env=env,
                          cwd='/',stdin=subprocess.DEVNULL,capture_output=True,timeout=4,text=True,check=True)
    row=dict(line.split('=',1) for line in result.stdout.splitlines())
    if row.keys()!=set(keys): raise RuntimeError('incomplete manager observation')
    return row


def trusted(path):
    if path.resolve(strict=True)!=path: raise RuntimeError('noncanonical policy path')
    for p in (path,*path.parents):
        st=p.lstat()
        if st.st_uid!=0 or st.st_mode & 0o022: raise RuntimeError('policy path not administrator-controlled')
    if not path.is_file(): raise RuntimeError('invalid policy file')
    return path

@dataclass(frozen=True)
class Process:
    pid:int
    generation:str
    cgroup:str
    invocation:str


def observe(spec, *, boot=False):
    name,scope=spec['name'],spec['scope']
    fields='Id LoadState MainPID ControlGroup InvocationID'.split()
    if not boot: fields += 'ActiveState SubState NeedDaemonReload FragmentPath DropInPaths'.split()
    row=properties(scope,name,*fields)
    def require(key, expected, observed, ok=None):
        if not (expected==observed if ok is None else ok):
            raise RuntimeError(f'{scope}/{name}: {key}: expected {expected!r}, observed {observed!r}')
    require('Id',name,row['Id']); require('LoadState','loaded',row['LoadState'])
    cg=row['ControlGroup']; inv=row['InvocationID']; raw=row['MainPID']
    require('MainPID','PID > 1',raw,raw.isdecimal() and int(raw)>1)
    pid=int(raw)
    groups=(['/system.slice/'+name] if scope=='system' else
            ['/user.slice/user-0.slice/user@0.service/'+part+name for part in ('','app.slice/')])
    require('ControlGroup',groups,cg,cg in groups)
    require('InvocationID','nonzero 32-digit hex',inv,bool(re.fullmatch('[0-9a-f]{32}',inv)) and inv!='0'*32)
    require('process cgroup',cg,peer._group(pid))
    if not boot:
        for key,value in [('ActiveState','active'),('SubState','running'),('NeedDaemonReload','no'),
                          ('FragmentPath',spec['fragment']),('DropInPaths','')]:
            require(key,value,row[key])
        require('fragment SHA-256',spec['sha256'],hashlib.sha256(trusted(Path(row['FragmentPath'])).read_bytes()).hexdigest())
    return Process(pid,identity.generation(pid),cg,inv)


def committed(manifest,base=Path('/opt/unitrade')):
    source=Path(manifest['root']);revision=manifest['revision']
    row=identity.origin_json(trusted(base/'installed.json').read_bytes())
    if (source!=base/'releases'/revision/'source' or (base/'current').resolve(strict=True)!=source.parent
        or row.get('product')!='unitrade' or row.get('pending') is not False or row.get('revision')!=revision
        or not re.fullmatch('[0-9a-f]{32}',str(row.get('deployment','')))
        or set(row.get('roles',[]))!=set(manifest['light_runtime']['units'])-{'backend'}):
        raise RuntimeError('not a committed current deployment; writer authority refused')
    return row['deployment']


class Admission:
    def __init__(self,manifest,path,runtime,epoch,surfaces):
        self.manifest,self.path,self.runtime,self.epoch,self.surfaces=manifest,path,runtime,epoch,surfaces
        self.units=manifest['light_runtime']['units']; self.peers={}; self.lock=RLock(); self.live_deployment=None

    def configuration(self, *, boot=False):
        if (identity.origin_json(trusted(self.path).read_bytes())!=self.manifest or
            identity.required_surfaces(self.path.with_name('frontends.json'))!=self.surfaces):
            raise RuntimeError('serving policy changed; backend restart required')
        expected={r for r,s in identity.FRONTEND_SURFACES.items() if set(s)<=self.surfaces}|{'backend'}
        if set(self.units)!=expected: raise RuntimeError('incomplete unit policy')
        for role,spec in self.units.items():
            name='hermes-gateway.service' if role=='telegram' else 'kam-trade-backend.service' if role=='backend' else f'kam-socket-{role}.service'
            if spec['name']!=name or spec['scope'] not in (('system','user') if role=='telegram' else ('system',)):
                raise RuntimeError('invalid unit policy')
        ns.initial_namespaces()
        with ns.manager_peer():
            ns.manager()
            current = observe(self.units['backend'], boot=True) if boot else observe(self.units['backend'])
            if current.pid!=os.getpid(): raise RuntimeError('not current backend')

    def inventory(self,*,live):
        helper=Path(__file__).with_name('light_inventory.py')
        subprocess.run(['/usr/bin/python3','-ISB',str(helper),'live' if live else 'boot'],
                       env={'PATH':'/usr/bin:/bin','LC_ALL':'C'},cwd='/',stdin=subprocess.DEVNULL,
                       stdout=subprocess.DEVNULL,timeout=30,check=True)

    def startup(self):
        self.configuration(boot=True); self.inventory(live=False)

    def _measure(self,role,process):
        self.configuration()
        if observe(self.units[role])!=process: raise RuntimeError('service process changed')
        if role=='telegram':
            from installer.light_gateway import verify_peer
            conf=self.manifest['light_runtime']
            verify_peer(Path(self.manifest['root']).parent,Path(conf['profile']),Path(conf['host']),process.pid)
        selected=set(identity.FRONTEND_SURFACES[role])|{'backend'}
        def probe(r):
            p=observe(self.units[r]);return {'MainPID':str(p.pid),'LoadState':'loaded','ActiveState':'active'}
        reports=admin.verify_migrated(self.manifest,self.runtime,probe=probe,surfaces=selected,epoch=self.epoch)
        if any(reports[s]['pid']!=process.pid or reports[s]['generation']!=process.generation for s in selected-{'backend'}):
            raise RuntimeError('serving report from a different generation')
        if observe(self.units[role])!=process: raise RuntimeError('service generation changed during measurement')
        self.configuration()
        return reports

    def ready(self):
        with self.lock:
            self.configuration(); self.inventory(live=False)
            out=admin.verify_migrated(self.manifest,self.runtime,surfaces={'backend'},epoch=self.epoch)
            for role in self.units.keys()-{'backend'}:
                if role not in self.peers: raise RuntimeError('waiting for frontend socket observation: '+role)
                process,_=self.peers[role]; out.update(self._measure(role,process))
            return out

    def fenced(self):
        with self.lock:
            deployment=committed(self.manifest)
            self.ready(); self.inventory(live=True)
            if committed(self.manifest)!=deployment or self.live_deployment not in (None,deployment):
                raise RuntimeError('committed deployment changed')
            self.live_deployment=deployment
        return True

    def admit(self,conn,desk,*,frontend_only=False,refresh=False,live_write=False):
        if desk not in ('spot','perp'): return False
        with peer._peer(conn) as pid, self.lock:
            group=peer._group(pid)
            roles=[r for r,s in self.units.items() if r!='backend' and Path(group).name==s['name']]
            if len(roles)!=1: return False
            role=roles[0]
            if role!='telegram' and desk!='perp': return False
            previous=self.peers.get(role)
            if frontend_only:
                current=observe(self.units[role])
                if current.pid!=pid or current.cgroup!=group or refresh and (not previous or current!=previous[0]): return False
                reports=self._measure(role,current)
                if refresh: self.inventory(live=True)
                self.peers[role]=current,reports
            else:
                if not previous: return False
                current,reports=previous
                if (current.pid!=pid or current.cgroup!=group or identity.generation(pid)!=current.generation
                    or (self.runtime/'epoch').read_text()!=self.epoch): return False
                if live_write:
                    if committed(self.manifest)!=self.live_deployment: return False
                    self._measure(role,current); self.inventory(live=True)
                    if committed(self.manifest)!=self.live_deployment: return False
                else:
                    for s in identity.FRONTEND_SURFACES[role]:
                        if identity.origin_json((self.runtime/f'{s}.{pid}.origins.json').read_bytes())!=reports[s]: return False
            return peer._group(pid)==group
