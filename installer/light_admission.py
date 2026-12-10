"""Local socket registration for the public installer. No release-manager attestation."""
import os
from pathlib import Path
import re
import socket
import struct
import subprocess
from threading import RLock

from plugins.trade import backend_admin as admin, trade_runtime_identity as identity

NAMES = {'backend':'kam-trade-backend.service', 'telegram':'hermes-gateway.service',
         'webtrade':'kam-socket-webtrade.service', 'webtrade2':'kam-socket-webtrade2.service'}


def _show(scope, names, keys):
    if scope not in ('system','user') or not all(re.fullmatch(r'[a-z0-9@.-]+\.service',n) for n in names):
        raise ValueError('invalid service')
    env={'PATH':'/usr/bin:/bin','LC_ALL':'C',**({'XDG_RUNTIME_DIR':'/run/user/0'} if scope=='user' else {})}
    p=subprocess.run(['/usr/bin/systemctl','--'+scope,'show','--all',*names,*['-p'+k for k in keys]],env=env,
                     cwd='/',stdin=subprocess.DEVNULL,capture_output=True,timeout=4,text=True)
    if p.returncode not in (0,4): raise RuntimeError('cannot query '+scope+' service manager')
    rows=[dict(line.split('=',1) for line in block.splitlines()) for block in p.stdout.strip().split('\n\n')]
    if len(rows)!=len(names) or any(row.keys()!=set(keys) for row in rows): raise RuntimeError('incomplete service state')
    return rows


def properties(scope, name, *keys):
    return _show(scope,[name],keys)[0]


def trusted(path):
    if path.resolve(strict=True)!=path: raise RuntimeError('noncanonical policy path')
    for p in (path,*path.parents):
        st=p.lstat()
        if st.st_uid!=0 or st.st_mode & 0o022: raise RuntimeError('policy path not administrator-controlled')
    if not path.is_file(): raise RuntimeError('invalid policy file')
    return path


def committed(manifest,base=Path('/opt/unitrade')):
    source=Path(manifest['root']);revision=manifest['revision']
    row=identity.origin_json(trusted(base/'installed.json').read_bytes())
    if (source!=base/'releases'/revision/'source' or (base/'current').resolve(strict=True)!=source.parent
        or row.get('product')!='unitrade' or row.get('pending') is not False or row.get('revision')!=revision
        or not re.fullmatch('[0-9a-f]{32}',str(row.get('deployment','')))
        or set(row.get('roles',[]))!=set(manifest['light_runtime']['units'])-{'backend'}):
        raise RuntimeError('not a committed current deployment; writer authority refused')
    return row['deployment']


def check_named_writers(units,peers):
    """Check known competing local services, not the entire machine or remote writers."""
    names=admin.TRADING_UNITS
    for scope in ('system','user'):
        if scope=='user' and properties('system','user@0.service','ActiveState','MainPID','ControlGroup')=={
            'ActiveState':'inactive','MainPID':'0','ControlGroup':''}:
            # No running user manager. Its boot paths (and standalone/remote writers)
            # are explicitly covered by the operator's separate writer-fence confirmation.
            continue
        gateway=units.get('telegram')
        if gateway and gateway['scope']==scope:
            # The reused gateway predates the socket adapter. Its name is not
            # evidence that an old direct writer was actually replaced.
            g=properties(scope,gateway['name'],'MainPID','ActiveState','ControlGroup'); pid=int(g['MainPID'])
            if pid or g['ActiveState'] not in ('inactive','failed') or g['ControlGroup']:
                if pid<=1 or any((r:=peers.get(s)) is None or r['pid']!=pid or r['generation']!=identity.generation(pid)
                                  for s in identity.FRONTEND_SURFACES['telegram']):
                    raise RuntimeError('unobserved current gateway may still be a direct writer')
        other=names-{u['name'] for u in units.values() if u['scope']==scope}
        rows=_show(scope,sorted(other),('Id','LoadState','ActiveState','UnitFileState','MainPID','ControlGroup'))
        if {r['Id'] for r in rows}!=other: raise RuntimeError('incomplete competing writer observation')
        for r in rows:
            if (r['LoadState'] not in ('masked','not-found','loaded') or r['ActiveState'] not in ('inactive','failed') or
                r['UnitFileState'] not in ('','masked','disabled') or r['MainPID']!='0' or r['ControlGroup']):
                raise RuntimeError('competing writer not fenced: '+scope+'/'+r['Id'])


class Admission:
    def __init__(self,manifest,path,runtime,epoch,surfaces):
        self.manifest,self.path,self.runtime,self.epoch,self.surfaces=manifest,path,runtime,epoch,surfaces
        self.units=manifest['light_runtime']['units']; self.peers={}; self.lock=RLock(); self.deployment=None

    def policy(self):
        policy=trusted(self.path.with_name('frontends.json'))
        if (identity.origin_json(trusted(self.path).read_bytes())!=self.manifest or
            identity.required_surfaces(policy)!=self.surfaces): raise RuntimeError('serving policy changed; restart required')
        expected={r for r,s in identity.FRONTEND_SURFACES.items() if set(s)<=self.surfaces}|{'backend'}
        if set(self.units)!=expected: raise RuntimeError('incomplete unit policy')
        for role,spec in self.units.items():
            if spec['name']!=NAMES[role] or spec['scope'] not in (('system','user') if role=='telegram' else ('system',)):
                raise RuntimeError('invalid selected service')

    def pid(self,role):
        unit=self.units[role]; return int(properties(unit['scope'],unit['name'],'MainPID')['MainPID'])

    def startup(self):
        self.policy()
        if self.pid('backend')!=os.getpid(): raise RuntimeError('not the current backend MainPID')

    def current_epoch(self):
        return (self.runtime/'epoch').read_text()==self.epoch

    def report(self,surface,pid):
        return dict(surface=surface,pid=pid,generation=identity.generation(pid),epoch=self.epoch,revision=self.manifest['revision'])

    def ready(self):
        with self.lock:
            self.startup(); out={'backend':self.report('backend',os.getpid())}
            for role in self.units.keys()-{'backend'}:
                for surface in identity.FRONTEND_SURFACES[role]:
                    p=self.peers.get(surface)
                    if (not p or self.pid(role)!=p['pid'] or self.report(surface,p['pid'])!=p or
                        self.units[role]['name'] not in admin.service_groups(p['pid'])):
                        raise RuntimeError('waiting for frontend socket registration: '+surface)
                    out[surface]=p
            if not self.current_epoch(): raise RuntimeError('backend epoch changed')
            return out

    def fenced(self):
        with self.lock:
            self.startup(); deployment=committed(self.manifest)
            check_named_writers(self.units,self.peers)
            if (not self.current_epoch() or self.deployment not in (None,deployment) or committed(self.manifest)!=deployment):
                raise RuntimeError('execution deployment changed')
            self.deployment=deployment
        return True

    def admit(self,conn,desk,*,frontend_only=False,refresh=False,live_write=False):
        pid,uid,_=struct.unpack('3i',conn.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))
        if uid!=os.geteuid() or pid<=1 or desk not in ('spot','perp'): return False
        with self.lock:
            groups=admin.service_groups(pid)
            roles=[r for r,s in self.units.items() if r!='backend' and s['name'] in groups]
            if len(roles)!=1: return False
            role=roles[0]; surface='telegram-'+desk if role=='telegram' else role
            if (role!='telegram' and desk!='perp') or self.pid(role)!=pid: return False
            self.policy()
            report=self.report(surface,pid)
            if not self.current_epoch(): return False
            if not frontend_only and self.peers.get(surface)!=report: return False
            if live_write:
                if self.deployment is None or committed(self.manifest)!=self.deployment: return False
                check_named_writers(self.units,self.peers)
                if committed(self.manifest)!=self.deployment: return False
            if (self.pid(role)!=pid or identity.generation(pid)!=report['generation'] or
                admin.service_groups(pid)!=groups or not self.current_epoch()): return False
            if frontend_only: self.peers[surface]=report
            return True
