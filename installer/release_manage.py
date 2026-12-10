"""Private, offline-only product lifecycle. Guest root only. No package index/venue credentials accepted."""
import argparse
from contextlib import contextmanager
import fcntl
import hashlib
import importlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time

ROOT=Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT/'installer'))
from release_payload import BASE,PRODUCT,ENV,attest,bound,hashfile,need,revision,run,stage as stage_payload,syncdir,trusted,write
from release_custody import CFG,DATA,STATE,collect,decode,fingerprint,recover,snapshot
from backtest_extension import check_layout, directives, sealed, selection

ACTIVE=BASE/'active.json'; PENDING=BASE/'pending.json';HISTORY=BASE/'previous.json'; EPOCH=BASE/'epoch.json'
ROLES=('telegram','webtrade','webtrade2')


def stage(rev, house):
    dest = stage_payload(rev, house)
    # An existing sealed revision may have been staged before an operator opted in.
    sealed(dest, selected=selection())
    return dest


def selected(value):
    roles=[] if value=='none' else value.split(',');need(len(set(roles))==len(roles) and not set(roles)-set(ROLES),'unknown/duplicate frontend');return [r for r in ROLES if r in roles]


def unitpath(unit):
    scope,name=unit;return Path('/etc/systemd/system' if scope=='system' else '/root/.config/systemd/user')/name


def ctl(unit,*words):
    scope,name=unit;command=['/usr/bin/systemctl',*(['--user'] if scope=='user' else []),*words,name]
    return subprocess.run(command,env=ENV|{'XDG_RUNTIME_DIR':'/run/user/0'},cwd='/',stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,text=True,timeout=180,check=True).stdout.strip()


def probe(unit):
    keys='LoadState ActiveState SubState UnitFileState MainPID DropInPaths FragmentPath NeedDaemonReload ControlGroup Result InvocationID'.split();scope,name=unit
    p=subprocess.run(['/usr/bin/systemctl',*(['--user'] if scope=='user' else []),'show','--all',*['--property='+k for k in keys],name],env=ENV|{'XDG_RUNTIME_DIR':'/run/user/0'},capture_output=True,text=True,timeout=10)
    if p.returncode not in (0,4) or not set(keys)<={x.partition('=')[0] for x in p.stdout.splitlines() if '=' in x}:
        manager='root user manager (systemctl --user, /run/user/0)' if scope=='user' else 'system manager (systemctl --system)'
        raise LifecycleRefusal('cannot inspect '+manager+' for '+name+'; check manager availability and unit properties; writer inventory incomplete')
    return dict(x.split('=',1) for x in p.stdout.splitlines() if '=' in x)


def load(path):
    if not os.path.lexists(path):return None
    trusted(path);need(path.is_file() and path.stat().st_nlink==1,'unsafe deployment record');return json.loads(path.read_text())

def source(rec):return BASE/'releases'/revision(rec['rev'])

def private_dir(path):
    path.mkdir(mode=0o700,parents=True,exist_ok=True);trusted(path);need(path.stat().st_mode&0o777==0o700,'expected private directory')


def profile(role):return DATA/('execution' if PRODUCT=='classic' or role=='backend' else role)


def preflight_profile(role):
    p=profile(role);private_dir(p);env=p/'.env'
    if env.exists():trusted(env);need(env.stat().st_mode&0o777==0o600 and env.stat().st_nlink==1,'unsafe profile environment')
    if role=='telegram' and PRODUCT=='unitrade' and env.exists():
        keys=[l.partition('=')[0].strip() for l in env.read_text().splitlines() if '=' in l and not l.lstrip().startswith('#')];need(all(k.startswith('TELEGRAM_') for k in keys),'unexpected backend settings in Telegram profile')
    if role.startswith('webtrade'):
        # The actual product parser must observe an explicit password AND a stable session secret.
        prefix=('WEB_',) if role=='webtrade' else ('WEBTRADE2_','TRADE_WEB_','WEB_');keys={}
        for l in env.read_text().splitlines():
            k,s,v=l.partition('=');
            if s:keys[k.strip()]=v.strip().strip('\"').strip("'")
        need(all(any(keys.get(pre+t) for pre in prefix) for t in ('PASSWORD','SESSION_SECRET')),'web credentials must be provisioned privately')
        if PRODUCT=='unitrade':need(all(k.startswith(('WEB_','WEBTRADE_','WEBTRADE2_','TRADE_WEB_')) for k in keys),'unexpected backend settings in web frontend profile')


def custody_abi(dest):
    # Conservative, non-negotiable policy: without a separately reviewed migration,
    # only revisions interpreting custody identically may share existing money state.
    return custody_abi_source(dest/'source')


def custody_abi_source(src):
    h=hashlib.sha256()
    inputs=[src/'installer/tradecore-origin.json',*(src/'installer/release-lock'/n for n in ('product.lock','worker.lock','gateway.json','installation-collisions.json'))]
    inputs += [p for p in (src/'plugins/trade').rglob('*') if p.is_file() and 'tests' not in p.parts and '__pycache__' not in p.parts]
    inputs.append(src/'installer/release_namespace.py')
    inputs.extend(src/'installer'/name for name in ('existing_hermes_admission.py','existing_hermes_inventory.py',
                  'existing_hermes_peer.py','ut_system.py','release_payload.py','release_boot.py'))
    plugin=src/'installer/existing_gateway_plugin/unitrade_gateway'
    if plugin.exists():inputs.extend(plugin/n for n in ('__init__.py','runtime.py','attach.py','contract.py','plugin.yaml'))
    need(all(p.is_file() for p in inputs),'incompatible custody ABI; reviewed migration required')
    for p in sorted(inputs):h.update(p.relative_to(src).as_posix().encode()+b'\0'+bytes.fromhex(hashfile(p)))
    return h.hexdigest()


def render(dest,roles,variant,public=False,*,existing_binding=None):
    if existing_binding is not None:
        from installer.existing_hermes_admission import verify_existing_gateway
        need(PRODUCT=='unitrade' and roles==['telegram'],
             'existing gateway requires Telegram-only UniTrade selection')
        verify_existing_gateway(existing_binding)  # BEFORE constructing any profile or managed unit.
        preflight_profile('backend')
        cfg=variant.configuration(dest,roles)
        manifest=json.loads(cfg['build.json']);manifest['existing_hermes']=existing_binding
        cfg['build.json']=json.dumps(manifest,sort_keys=True)+'\n'
        cfg['existing-hermes.json']=json.dumps(existing_binding,sort_keys=True)+'\n'
        return dict(schema=1,rev=dest.name,roles=roles,existing_hermes=existing_binding,
                    units=unit_bodies(dest,['backend'],variant.UNITS,public=public),config=cfg,
                    custody_abi=custody_abi(dest),**({'channel':'public'} if public else {}))
    chosen=['backend',*roles] if PRODUCT=='unitrade' else roles
    bodies={};cfg=variant.configuration(dest,roles);src=dest/'source';exe=dest/'product/bin/python';site=dest/'gateway';telegram_target=site/'plugins/platforms/telegram/adapter.py'
    if 'telegram' in roles:
        if PRODUCT=='unitrade':
            from installer.ut_system import Host
            Host().linger()
        from release_telegram import ADAPTER, render_managed
        ext = sealed(dest, selected=selection())
        check_layout(ext, serving=False)
        preflight_profile('telegram');trusted(telegram_target);need((site/'hermes_cli/main.py').is_file(),'missing locked Hermes gateway')
        with tempfile.TemporaryDirectory() as tmp:
            cfg['telegram_adapter.py'], cfg['telegram-profile.yaml'] = render_managed(
                telegram_target, profile('telegram'), Path(tmp), ext, dest/'gateway-serving'/ADAPTER)
        cfg['telegram-manifest.json']=json.dumps({'capabilities':{'trade':True}})+'\n'
    if 'telegram' in roles:need((dest/'gateway-serving/plugins/platforms/telegram/adapter.py').read_text()==cfg['telegram_adapter.py'],'gateway serving layout/configuration mismatch')
    for role in chosen:preflight_profile(role)
    bodies=unit_bodies(dest,chosen,variant.UNITS,public=public)
    return dict(schema=1,rev=dest.name,roles=roles,units=bodies,config=cfg,custody_abi=custody_abi(dest),**({'channel':'public'} if public else {}))


def unit_bodies(dest,chosen,units,public=None):
    # Native process-origin verification regenerates the effective unit bodies.
    if public is None:
        installed=load(ACTIVE) or {}; public=installed.get('rev')==dest.name and installed.get('channel')=='public'
    src=dest/'source';exe=dest/'product/bin/python';bodies={}
    for role in chosen:
        scope,name=units[role];home=profile(role);extra=[];order='After=local-fs.target';worker=dest/'worker/bin/python'
        if PRODUCT=='unitrade' and role!='backend':
            extra+=['Environment=TRADE_BACKEND_SOCKET=/run/kam-trade-backend/trade.sock TRADE_BACKEND_TOKEN=/run/kam-trade-backend/token',f'InaccessiblePaths=-{DATA}/execution -/root/.hermes',f'NoExecPaths={dest}/worker',"ExecStartPre=/usr/bin/timeout 60 /bin/sh -c 'until test -S /run/kam-trade-backend/admin.sock; do sleep 1; done'"]
            if scope=='system':order='Requires=kam-trade-backend.service\nAfter=kam-trade-backend.service'
        else:extra.append(f'Environment=TRADECORE_APEX_SDK_PYTHON={worker} AFTERMATH_WRITE_LOG_PATH={home}/cache/aftermath/diagnostics.jsonl AFTERMATH_SIGNED_TX_DIR={home}/cache/aftermath/signed-tx')
        if role=='backend':
            extra+=['StandardInput=null','RuntimeDirectory=kam-trade-backend','StateDirectory=kam-trade-backend','RuntimeDirectoryMode=0700','StateDirectoryMode=0700','TimeoutStopSec=infinity','KillMode=mixed']
        if PRODUCT=='classic':extra+=['RuntimeDirectory=kam-classic-private','RuntimeDirectoryMode=0700','RuntimeDirectoryPreserve=yes']
        if role=='telegram':extra.extend([f'ReadOnlyPaths={CFG}/telegram_adapter.py','KillSignal=SIGINT',*directives(sealed(dest))])
        # This private preparation has no external service connectivity by design.
        if not public: extra+=['IPAddressDeny=any','IPAddressAllow=localhost']
        extra+=['Environment=HERMES_DISABLE_LAZY_INSTALLS=1 UV_OFFLINE=1 PIP_NO_INDEX=1','Environment=WEBTRADE2_WRITE_ENABLED=0 WEBTRADE2_DRY_RUN=1 WEBTRADE2_LADDER_ENABLED=0']
        bodies[role]='\n'.join(['[Unit]',f'Description=Private {PRODUCT} {role}',order,'[Service]','Type=simple','UMask=0077','NoNewPrivileges=yes','PrivateTmp=yes','PrivateDevices=yes','CapabilityBoundingSet=','RestrictNamespaces=yes','ProtectKernelTunables=yes','ProtectKernelModules=yes','ProtectSystem=strict',f'ReadWritePaths={home}',*( ['ReadWritePaths=/run/kam-trade-backend'] if PRODUCT=='unitrade' and role!='backend' else []),f'ReadOnlyPaths={BASE}/releases',f'WorkingDirectory={src}',f'Environment=HOME={home} HERMES_HOME={home}',*extra,f'ExecStart={exe} -IB {src}/installer/release_boot.py {role}','Restart=no','[Install]','WantedBy='+('default.target' if scope=='user' else 'multi-user.target'),''])
    return bodies


def files(rec,variant):
    if not rec:return {}
    need('observer' not in rec,'older observer deployment: no automatic migration')
    if 'existing_hermes' in rec:
        need(rec['roles']==['telegram'] and set(rec['units'])=={'backend'} and
             set(rec['config'])=={'existing-hermes.json','build.json','frontends.json'} and
             json.loads(rec['config']['existing-hermes.json'])==json.loads(rec['config']['build.json'])['existing_hermes']==rec['existing_hermes'] and
             json.loads(rec['config']['frontends.json'])=={'roles':['telegram']},'invalid existing gateway inventory')
    else:
        need(set(rec['units'])<=variant.UNITS.keys() and set(rec['config'])<={'build.json','frontends.json','telegram_adapter.py','telegram-profile.yaml','telegram-manifest.json'},'invalid managed inventory')
    return {**{unitpath(variant.UNITS[r]):s for r,s in rec['units'].items()},**{({'telegram-profile.yaml':profile('telegram')/'config.yaml','telegram-manifest.json':profile('telegram')/'kam/install_state.json'}.get(n,CFG/n)):s for n,s in rec['config'].items()}}


def current(p):
    if not os.path.lexists(p):return None
    trusted(p);need(p.is_file() and p.stat().st_nlink==1,'unmanaged hardlink or special file');return p.read_text()


def check(rec,variant,*,live=False,existing_first=False):
    if rec:
        attest(source(rec));need(rec.get('schema')==1 and rec.get('custody_abi')==custody_abi(source(rec)),'release/custody ABI mismatch')
    for p,body in files(rec,variant).items():need(current(p)==body,'unit/configuration drift')
    for role,u in variant.UNITS.items():
        if role!='backend' and (existing_first or rec and 'existing_hermes' in rec):
            # Existing-mode inventory authenticates the available managers itself (including
            # authoritative absence of root's user manager). We own no frontend units.
            continue
        d=probe(u)
        if rec and role in rec['units']:
            need(d['LoadState']=='loaded' and d['FragmentPath']==str(unitpath(u)) and not d['DropInPaths'] and d['NeedDaemonReload']=='no','foreign effective unit');
            if live:need(d['ActiveState']=='active' and int(d['MainPID'])>0 and d['UnitFileState']=='enabled','selected service not enabled/running')
        else:need(d['LoadState']=='not-found' and d['ActiveState']=='inactive' and d['MainPID']=='0' and not d['DropInPaths'] and not os.path.lexists(unitpath(u)),'unowned selected-product unit')


from release_lifecycle import LifecycleRefusal, PersistentFenceRefusal, empty_groups, guarded_start, reason, strict_stop


def stop(rec,v):
    strict_stop(rec,v,ctl,probe,unitpath,current)


def start(rec,v):
    need(rec,'not installed');check(rec,v)
    roles=[] if 'existing_hermes' in rec else rec['roles']
    for r in (['backend'] if PRODUCT=='unitrade' else [])+roles:
        ctl(v.UNITS[r],'enable','--now');
        if r=='backend':
            from installer.ut_system import Host
            # Start() also runs full immutable-tree and worker readiness inside the backend process.
            # Wait only for this observed process generation, never infer ready from a socket or extend a verifier exception.
            service=probe(v.UNITS[r]);pid=service['MainPID'];need(pid.isdigit() and int(pid)>0,'missing backend process');ticks=Path('/proc/'+pid+'/stat').read_text().rsplit(')',1)[1].split()[19];deadline=time.monotonic()+240
            while True:
                row=probe(v.UNITS[r]);need(row['ActiveState']=='active' and row['MainPID']==pid and Path('/proc/'+pid+'/stat').read_text().rsplit(')',1)[1].split()[19]==ticks,'backend exited or changed generation during readiness')
                try: reply=Host().admin('status')
                except (ConnectionRefusedError,FileNotFoundError):
                    need(time.monotonic()<deadline,'measured backend not ready before deadline');time.sleep(.4);continue
                need(reply.get('mode')=='read-only' and not reply.get('active') and not reply.get('journal_fault'),'backend did not start safely read-only');break
    deadline=time.monotonic()+240;first=None
    while True:
        for role in rec['units']:
            d=probe(v.UNITS[role]);need(d['ActiveState'] not in ('failed','inactive','deactivating'),'selected service exited during readiness: '+role)
        try:v.validate(rec,probe)
        except PersistentFenceRefusal:raise
        except (RuntimeError,ValueError,FileNotFoundError,ConnectionError) as exc:
            if first is None:
                first=reason(exc);print('first validation refusal: '+first,file=sys.stderr,flush=True)
            if time.monotonic()>=deadline:raise LifecycleRefusal('validation deadline: first='+first+'; last='+reason(exc)) from exc
            time.sleep(1);continue
        check(rec,v,live=True);v.validate(rec,probe);return


def readonly_status(host):
    row = host.admin('status')
    need(row['mode'] == 'read-only' and row['live_writes'] is False and row['active'] == [] and
         row['unresolved'] == [] and row['journal_fault'] is False, 'backend is not safely read-only')


def existing_ready():
    from installer.ut_system import Host
    host = Host(); readonly_status(host)
    reports = host.admin('origins')
    need(set(reports) == {'backend','telegram-perp','telegram-spot'}, 'missing native backend or existing gateway origins')
    readonly_status(host)
    return reports


def backend_generation(unit):
    row = probe(unit)
    need(row['ActiveState']=='active' and row['SubState']=='running' and int(row['MainPID'])>1 and
         re.fullmatch('[0-9a-f]{32}',row['InvocationID']), 'backend failed or changed during installation')
    return int(row['MainPID']), row['InvocationID']


def await_existing(unit, identity, *, origins):
    from installer.ut_system import Host
    deadline = time.monotonic()+240
    while True:
        need(backend_generation(unit) == identity, 'backend generation changed during validation')
        try:
            if origins:
                reports=existing_ready()
                need(reports['backend']['pid']==identity[0], 'backend origin belongs to a different process')
            else: readonly_status(Host())
        except (FileNotFoundError,ConnectionRefusedError,RuntimeError) as exc:
            if time.monotonic() >= deadline:
                raise LifecycleRefusal('existing gateway readiness deadline: '+reason(exc)) from exc
            time.sleep(.5); continue
        need(backend_generation(unit) == identity, 'backend generation changed during validation'); return


def restore_first_backend(unit, body):
    path=unitpath(unit); row=probe(unit)
    need(current(path)==body, 'generated backend unit drift; refusing foreign stop')
    if row['LoadState']=='not-found':
        need(row['ActiveState']=='inactive' and row['MainPID']=='0' and not row['DropInPaths'], 'unobserved backend state')
    else:
        from release_lifecycle import owned
        need(owned(row,path), 'foreign effective backend unit; refusing stop')
        ctl(unit,'stop')
        if probe(unit)['UnitFileState']=='enabled': ctl(unit,'disable')
        if probe(unit)['ActiveState']=='failed': ctl(unit,'reset-failed')  # only the newly created, measured unit
        row=probe(unit)
        need((row['ActiveState'],row['SubState'],row['MainPID'],row['UnitFileState'])==('inactive','dead','0','disabled'),
             'new backend not stopped and disabled; preserve installation evidence')
    empty_groups({unit[1]},{row['ControlGroup']})


def first_existing(dest,v,selected_gateway):
    from installer.existing_gateway_activation import registered_gateway
    from host_capabilities import enrollment
    from public_lifecycle import exclusive_file
    unit=v.UNITS['backend']; path=unitpath(unit); marker=BASE/'first-install.json'
    need(enrollment(PRODUCT)==selected_gateway, 'gateway changed before plugin registration')
    need(not any(os.path.lexists(p) for p in (ACTIVE,PENDING,EPOCH,HISTORY,marker)), 'nonpristine release records')
    check(None,v,existing_first=True)
    deployment=os.urandom(16).hex(); marker_body=json.dumps({'schema':1,'revision':dest.name,'deployment':deployment})
    exclusive_file(marker,marker_body.encode())
    created={}; primary=None
    def install(f, body):
        # Publish a complete, synced inode with NOREPLACE semantics. Remember that inode before
        # the link, so an interrupt or fsync failure cannot strand a partially published file.
        with tempfile.NamedTemporaryFile('w', dir=f.parent) as tmp:
            tmp.write(body); tmp.flush(); os.fsync(tmp.fileno()); inode=os.fstat(tmp.fileno())
            created[f]=(body,inode)
            os.link(tmp.name,f)
        syncdir(f.parent)
    def ours(f):
        if not os.path.lexists(f): return False
        return os.path.samestat(created[f][1],f.lstat())
    def cleanup():
        if path in created and ours(path):
            restore_first_backend(unit,created[path][0])
        # These are generated install artifacts, never the execution state, journal, profiles or key.
        for f,(body,_) in reversed(list(created.items())):
            if ours(f):
                need(current(f)==body,'generated artifact changed; preserving evidence'); f.unlink(); syncdir(f.parent)
            else: need(not os.path.lexists(f),'unowned artifact appeared during publication; not removed')
            del created[f]
        run('/usr/bin/systemctl','--system','daemon-reload')
        check(None,v,existing_first=True)
    try:
        with registered_gateway(selected_gateway,dest) as gateway:
            try:
                binding=gateway.binding
                need(all(binding[k]==selected_gateway[k] for k in ('scope','unit','fragment_sha256','executable_sha256','home')),
                     'registered gateway differs from the approved selection')
                rec=render(dest,['telegram'],v,public=True,existing_binding=binding)
                bodies=files(rec,v)
                need(all(current(f) is None for f in bodies), 'pre-existing unmanaged backend unit/configuration')
                private_dir(CFG); v.initialize()
                with v.authority():
                    for f,body in bodies.items():
                        install(f,body)
                    # release_boot and namespace verification require ACTIVE and no PENDING. The exclusive lock
                    # and durable marker make this a provisional read-only boot, never a resumable installation.
                    install(ACTIVE,json.dumps(rec,sort_keys=True))
                run('/usr/bin/systemctl','--system','daemon-reload'); check(rec,v)
                ctl(unit,'start'); identity=backend_generation(unit)
                await_existing(unit,identity,origins=False)
                gateway.restart_confirmed()
                await_existing(unit,identity,origins=True)
                ctl(unit,'enable'); check(rec,v,live=True); await_existing(unit,identity,origins=True)
                install(EPOCH,json.dumps(deployment))
                need(load(ACTIVE)==rec and load(EPOCH)==deployment and current(marker)==marker_body,'first-install publication changed')
                marker.unlink(); syncdir(BASE)
            except BaseException as exc:
                primary=exc
                if created: cleanup()
                raise
    except BaseException as exc:
        # Even exit-time errors after successful validations must unwind our artifacts. On a
        # secondary/ambiguous rollback failure retain the marker and refuse all automatic replay.
        if not os.path.lexists(marker): exclusive_file(marker,marker_body.encode())
        if created: cleanup()
        if exc is primary or exc.__context__ is None and primary is None:
            need(current(marker)==marker_body,'first-install marker changed'); marker.unlink(); syncdir(BASE)
        raise
    return {'revision':dest.name,'existing_gateway':selected_gateway['scope'],'mode':'read-only','origins':['backend','telegram-perp','telegram-spot']}


def state_digest():
    rows=collect({'owner':STATE,'profiles':DATA})
    # Only these two generated routing files are transaction outputs, not economic custody.
    prefix='profiles/'+profile('telegram').name+'/'
    for n in ('kam','config.yaml','kam/install_state.json'):rows.pop(prefix+n,None)
    return fingerprint(rows)


def publish(tx,v):
    before,after=tx['before'],tx['after'];old,new=files(before,v),files(after,v)
    with v.authority():
        need(load(EPOCH) in (tx['prior_deployment'],tx['deployment']),'deployment changed before publication');need(tx['state']==state_digest(),'custody/generation changed; never replay or restore old state');
        for p in old.keys()|new.keys():need(current(p) in (old.get(p),new.get(p)),'refusing foreign file during publication')
        names=set();groups=set()
        for r in set((before or {}).get('units',{}))|set((after or {}).get('units',{})):
            u=v.UNITS[r];d=probe(u);names.add(u[1]);groups.add(d['ControlGroup'])
            need(d['ActiveState']=='inactive' and d['SubState']=='dead' and d['MainPID']=='0' and not d['DropInPaths'],'writer not verifiably stopped during publication')
            absent=d['LoadState']=='not-found' and not d['FragmentPath'] and not d['UnitFileState']
            disabled=d['LoadState']=='loaded' and d['FragmentPath']==str(unitpath(u)) and d['UnitFileState']=='disabled'
            need(absent or disabled,'writer not verifiably disabled during publication')
        empty_groups(names,groups)
        for p in sorted(old.keys()|new.keys()):
            if current(p)==new.get(p):continue
            if p not in new:p.unlink();syncdir(p.parent);continue
            p.parent.mkdir(parents=True,exist_ok=True);trusted(p.parent)
            with tempfile.NamedTemporaryFile('w',dir=p.parent,delete=False) as f:f.write(new[p]);f.flush();os.fsync(f.fileno())
            os.replace(f.name,p);syncdir(p.parent)
        scopes={v.UNITS[r][0] for r in set((before or {}).get('units',{}))|set((after or {}).get('units',{}))}
        for scope in scopes:run('/usr/bin/systemctl',*(['--user'] if scope=='user' else []),'daemon-reload',env={'XDG_RUNTIME_DIR':'/run/user/0'})
        check(after,v)
        if 'rollback' in tx:write(BASE/'rollback.json',tx['rollback'])
        write(HISTORY,before);write(ACTIVE,after);write(EPOCH,tx['deployment']);PENDING.unlink();syncdir(BASE)


def args():
    p=argparse.ArgumentParser(allow_abbrev=False);p.add_argument('action',choices='stage install update rollback verify status start stop backup restore-check recover uninstall resume acquire enable-live enable-writes disable-writes'.split());p.add_argument('--revision',type=revision);p.add_argument('--wheelhouse',type=Path);p.add_argument('--cache',type=Path,help='assemble a new --wheelhouse from the four approved offline caches');p.add_argument('--frontends');p.add_argument('--key-file',type=Path);p.add_argument('--archive',type=Path);p.add_argument('--output',type=Path);p.add_argument('--confirm-writers-fenced',action='store_true');p.add_argument('--initialize-pristine',action='store_true');p.add_argument('--expected-generation');p.add_argument('--expected-deployment');return p.parse_args()


def record_status():
    # A snapshot of release records, not proof that the host has no other writers.
    # Missing records never justify creating a directory or entering rehearsal mode.
    def snapshot_records():
        if os.path.lexists(BASE/'first-install.json'):
            return {'status':'first installation interrupted; review required','revision':None,'roles':None,'pending':True,'deployment':None,'authority':'not probed'}
        rec=load(ACTIVE); pending=load(PENDING); epoch=load(EPOCH)
        if rec is not None:
            need(isinstance(rec,dict) and isinstance(rec.get('roles'),list) and
                 all(r in ROLES for r in rec['roles']), 'invalid active release record')
            revision(rec.get('rev'))
        need(epoch is None or isinstance(epoch,str) and re.fullmatch('[0-9a-f]{32}',epoch),'invalid deployment record')
        return {'status':'transaction pending' if pending is not None else 'installed' if rec else 'not installed',
                'revision':(rec or {}).get('rev'),'roles':(rec or {}).get('roles'),
                'pending':pending is not None,'deployment':epoch,'authority':'not probed'}
    for ancestor in (BASE,*BASE.parents):
        try: ancestor.lstat()
        except FileNotFoundError: continue
        trusted(ancestor); break
    if ancestor != BASE:
        return {'status':'not installed','revision':None,'roles':None,'pending':False,'deployment':None,'authority':'not probed'}
    need(BASE.is_dir() and BASE.stat().st_mode&0o777==0o700,'expected private deployment directory')
    fd=os.open(BASE,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        try: fcntl.flock(fd,fcntl.LOCK_SH|fcntl.LOCK_NB)
        except BlockingIOError: raise LifecycleRefusal('deployment busy; no consistent status snapshot available') from None
        return snapshot_records()
    finally:os.close(fd)


def main(a=None, *, public=False):
    a=a or args();need(os.geteuid()==0 and Path('/proc/1/comm').read_text().strip()=='systemd','systemd host and root required')
    if a.action=='status':
        need(not a.cache,'--cache is for install/update only')
        return record_status()
    os.umask(0o077)
    if public:
        from public_lifecycle import reject_observer
        reject_observer()
    elif (load(ACTIVE) or {}).get('channel')=='public':
        need(a.action not in ('install','update','stage','rollback'), 'use install.sh or update.sh for public releases')
        from public_lifecycle import reject_observer
        reject_observer()
    else:
        need(run('/usr/bin/systemd-detect-virt','--vm') not in ('','none'),'private offline rehearsal requires a VM')
        marker=Path('/etc/kam-private-disposable');need(os.path.lexists(marker),'private rehearsal marker missing; use install.sh for a public installation')
        need(trusted(marker).is_file() and marker.read_text().strip()=='private-release-prep:'+Path('/etc/machine-id').read_text().strip(),'missing guest-bound disposable rehearsal marker')
    if PRODUCT=='unitrade' and not public:
        from public_lifecycle import reject_observer
        reject_observer()
    private_dir(BASE);fd=os.open(BASE,os.O_RDONLY|os.O_DIRECTORY);fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB);rec=load(ACTIVE);pending=load(PENDING);cmd=a.action
    need(not os.path.lexists(BASE/'first-install.json'),'interrupted first installation; independent recovery required; no replay')
    need(not a.cache or cmd in ('install','update'),'--cache is for install/update only')
    need(not pending or cmd=='resume','unfinished transaction: resume only');dest=None
    if cmd in ('stage','install','update'):
        need(a.revision and a.wheelhouse,'revision and wheelhouse required')
        # A bound re-exec need not provision its own immutable target again. Still attest the exact target below.
        dest=BASE/'releases'/a.revision
        if cmd=='stage' or ROOT!=dest/'source' or Path(sys.prefix)!=dest/'product':
            if a.cache:
                need(a.confirm_writers_fenced,'external writer inventory/fence required')
                need(cmd!='update' or (a.key_file and a.archive and not a.initialize_pristine),'update requires backup, not initialization')
                bound(ROOT,a.revision)
                from release_provision import manifest,prepare
                spec=manifest();prepare(spec,{role:a.cache/role for role in spec},a.wheelhouse)
            dest=stage(a.revision,a.wheelhouse)
        if cmd=='stage':return {'sealed':dest.name}
    if not dest:
        if cmd=='rollback':need(rec and load(HISTORY),'no prior installed release');dest=source(load(HISTORY))
        elif cmd=='resume':need(pending,'no pending transaction');dest=source(pending['after'] or pending['before'])
        elif cmd in ('recover','restore-check') and not rec:dest=BASE/'releases'/revision(a.revision)
        else:need(rec,'not installed');dest=source(rec)
    attest(dest)
    # Repeat under the immutable application interpreter; the lock is released on exec.
    if Path(sys.prefix)!=dest/'product' or ROOT!=dest/'source':
        # Do not run stage again in the product interpreter. The sealed target alone is sufficient on re-entry.
        os.execve(dest/'product/bin/python',[str(dest/'product/bin/python'),'-IB',str(dest/'source/installer/release_manage.py'),*sys.argv[1:]],ENV)
    sys.path.insert(0,str(ROOT));v=importlib.import_module('release_variant')
    if public:
        need(a.from_deployment==(load(EPOCH) if rec else 'pristine'),'deployment changed after operator confirmation')
        from public_lifecycle import apply_setup
        apply_setup(a,rec,v)
        if not rec and getattr(a,'selection',None):
            need(cmd=='install' and a.initialize_pristine and a.frontends=='telegram', 'invalid existing gateway first install')
            return first_existing(dest,v,a.selection)
    if cmd in ('recover','restore-check'):
        return recover(a.key_file,a.archive,a.output) if cmd=='recover' else {'binding':decode(a.key_file,a.archive)['binding'],'restored':False}
    if cmd=='resume':
        need(a.confirm_writers_fenced,'external fence required');v.fence(False,probe);publish(pending,v);return {'resumed':True,'started':False}
    if cmd!='disable-writes':check(rec,v)
    if cmd=='verify':
        check(rec,v,live=True)
        if 'existing_hermes' in rec: existing_ready()
        else: v.validate(rec,probe)
        return {'verified':rec['rev'],'roles':rec['roles']}
    if rec and 'existing_hermes' in rec:
        if cmd in ('acquire','enable-live'):
            # A separate post-install invocation; never called by first_existing(). The backend
            # enforces the stronger live peer, writer, generation and journal fences itself.
            need(a.confirm_writers_fenced and sys.stdin.isatty() and sys.stderr.isatty(), 'independent fenced operator terminal required')
            check(rec,v,live=True)
            from installer.ut_system import Host
            need(set(Host().admin('origins'))=={'backend','telegram-perp','telegram-spot'},'missing native gateway origins')
            need(input('Type '+cmd+' '+dest.name+': ')==cmd+' '+dest.name,'authority confirmation mismatch')
            v.operator(cmd,dest); return {'authority':cmd}
        raise LifecycleRefusal('existing gateway lifecycle transition requires a separately reviewed handoff')
    if cmd in ('enable-writes','acquire','enable-live','disable-writes'):
        need(a.confirm_writers_fenced and sys.stdin.isatty(),'independent fenced operator terminal required');
        if cmd=='enable-writes':v.fence(False,probe)
        if cmd!='disable-writes':check(rec,v,live=True);v.validate(rec,probe)
        need(input('Type '+cmd+' '+dest.name+': ')==cmd+' '+dest.name,'authority confirmation mismatch');v.operator(cmd,dest);return {'authority':cmd}
    need(a.confirm_writers_fenced,'external writer inventory/fence required')
    if cmd=='install' and rec:
        v.fence(False,probe)
        need(rec['rev']==dest.name and (a.frontends is None or selected(a.frontends)==rec['roles']),'use update to change selection/release')
        guarded_start(rec,v,start,stop)
        return {'unchanged':True}
    if cmd=='start':
        v.fence(False,probe)
        guarded_start(rec,v,start,stop)
        return {'started':rec['rev']}
    if cmd=='stop':v.fence(False,probe);stop(rec,v);return {'stopped':rec['rev']}
    fresh=not rec;need(not fresh or cmd=='install' and a.initialize_pristine and not HISTORY.exists(),'pristine install requires explicit initialization; do not initialize for recovery')
    if fresh and public:v.inspect_fresh(probe)
    else:v.fence(fresh,probe)
    after=None
    if cmd not in ('backup','uninstall'):
        roles=selected(a.frontends) if a.frontends is not None else (rec or {}).get('roles',[])
        if cmd=='rollback':roles=load(HISTORY)['roles']
        if cmd=='update' and rec and 'telegram' in roles and 'telegram' in rec['roles'] and sealed(source(rec)) is not None:
            need(sealed(dest) is not None, 'update would drop the active Telegram extension')
        after=render(dest,roles,v,public=public)
        if rec:need(after['custody_abi']==rec['custody_abi'],'incompatible custody code/dependencies: reviewed migration required')
        if cmd=='rollback':need(after==load(HISTORY),'previous release/unit selection no longer reproducible')
    runtime_epoch=Path('/run/kam-trade-backend/epoch');observed_epoch=json.loads(runtime_epoch.read_text()) if PRODUCT=='unitrade' and not fresh and runtime_epoch.exists() else None
    if fresh:
        for p in files(after,v):need(current(p) is None,'pre-existing unmanaged config/unit')
        if public:v.fence(True,probe)
        private_dir(CFG);v.initialize()
    else:
        need(a.key_file and a.archive,'separate backup key and new backup filename required')
        if cmd in ('update','rollback'):
            from public_lifecycle import quiescent
            g=quiescent(rec,v)
            if cmd=='rollback':need(a.expected_generation==g and a.expected_deployment==load(EPOCH),'rollback binding changed; services not stopped')
            from public_lifecycle import receipts, generation as live_generation
            if public:
                private_dir(a.archive.parent);need(not os.path.lexists(a.archive),'backup destination exists')
            with v.maintenance(rec,probe):
                receipts();need(live_generation()==g,'owner generation changed before stop');stop(rec,v)
        else:stop(rec,v)
    with (v.backup_authority() if cmd=='backup' else v.authority()):
        generation=json.loads((STATE/'owner.json').read_text())['generation'] if PRODUCT=='unitrade' else fingerprint(collect({'owner':STATE}));
        if cmd=='rollback':need(a.expected_generation==generation and a.expected_deployment==load(EPOCH),'independent current ownership generation and deployment required')
        next_deployment=os.urandom(16).hex()
        if not fresh:snapshot(a.key_file,a.archive,{'rev':rec['rev'],'generation':generation,'deployment':load(EPOCH),'boot':Path('/proc/sys/kernel/random/boot_id').read_text().strip(),'service_epoch':observed_epoch,'roles':rec['roles'],'next_deployment':next_deployment,'next_revision':(after or {}).get('rev'),'custody_state':state_digest() if public and PRODUCT=='classic' else None})
        if cmd=='backup':return {'encrypted':True,'generation':generation,'services':'stopped'}
        tx={'before':rec,'after':after,'state':state_digest(),'prior_deployment':load(EPOCH),'deployment':next_deployment}
        if public and not fresh:tx['rollback']={'archive':a.archive.name}
        write(PENDING,tx)
    publish(tx,v)
    if after:
        guarded_start(after,v,start,stop)
    return {'revision':(after or {}).get('rev'),'preserved_custody':True}

if __name__=='__main__':
    try:print(json.dumps(main(),sort_keys=True))
    except Exception as e:
        from release_lifecycle import public_reason
        sys.exit('refused: '+public_reason(e))
