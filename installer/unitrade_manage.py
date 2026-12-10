"""Manage a dedicated root-owned UniTrade deployment. No trade or venue calls."""
import argparse
from contextlib import contextmanager, ExitStack
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
if __package__ in (None, ''):
    sys.path.insert(0, str(ROOT))
from installer.ut_system import BACK, MIGRATED, Host, render_units, run, safe_path
from plugins.trade import execution_owner as auth, trade_runtime_identity as identity

RECOVERY = ('backup','recover','restore-check','rollback')
KNOWN = [BACK, *MIGRATED.values()]
RECEIPT = 'installation.json'


def require(ok, reason):
    if not ok: raise RuntimeError(reason)


def roles(value):
    selected = [] if value == 'none' else value.split(',')
    if len(set(selected)) != len(selected) or set(selected) - MIGRATED.keys():
        raise argparse.ArgumentTypeError('expected none or unique comma-separated telegram,webtrade,webtrade2')
    return [role for role in MIGRATED if role in selected]


def release_manifest(revision):
    require(isinstance(revision,str) and re.fullmatch('[0-9a-f]{40}',revision), 'supply --revision FULL_REVIEWED_SHA')
    git = ['/usr/bin/git','-C',str(ROOT)]
    require(run([*git,'rev-parse','HEAD']) == revision, 'checkout differs from reviewed revision')
    require(not run([*git,'status','--porcelain','--untracked-files=all','--ignored']), 'release must be clean, including ignored files')
    return identity.make_manifest(ROOT, revision, ROOT)


def private_text(path):
    auth.private_dir(path.parent)
    with os.fdopen(auth.open_private(path,os.O_RDONLY)) as f: return f.read()


def packed(obj):
    return json.dumps(obj,sort_keys=True)+'\n'


def digest(text):
    return hashlib.sha256(text.encode()).hexdigest()


def check_file(path, expected):
    s = path.lstat()
    require(path.resolve()==path and stat.S_ISREG(s.st_mode) and s.st_uid==os.geteuid() and s.st_nlink==1 and not s.st_mode & 0o022, 'unsafe unit file: '+path.name)
    require(digest(path.read_text())==expected, 'managed unit drift: '+path.name)


@contextmanager
def locked(cfg):
    auth.private_dir(cfg,create=True)
    fd=os.open(cfg,os.O_RDONLY|os.O_NOFOLLOW|os.O_DIRECTORY)
    try:
        fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        yield
    finally: os.close(fd)


def previous(host):
    if host.cfg.exists() or host.cfg.is_symlink(): auth.private_dir(host.cfg)
    path=host.cfg/RECEIPT
    if not path.exists() and not path.is_symlink(): return None
    rec=json.loads(private_text(path))
    require(rec['schema']==1 and isinstance(rec['roles'],list) and rec['roles']==[r for r in MIGRATED if r in rec['roles']], 'invalid installer record')
    names={'build.json','frontends.json'}
    require(set(rec['units'])=={':'.join(u) for u in [BACK,*(MIGRATED[r] for r in rec['roles'])]},'invalid unit inventory')
    require(set(rec['config'])==names,'invalid configuration inventory')
    for n in names:
        require(digest(private_text(host.cfg/n))==rec['config'][n], 'managed configuration drift: '+n)
    require(json.loads(private_text(host.cfg/'frontends.json'))=={'roles':rec['roles']},'frontend selection drift')
    return rec


def inventory(host,rec):
    states={}
    for unit in KNOWN:
        path=host.unitfile(unit); d=host.probe(unit); key=':'.join(unit)
        if rec and key in rec['units']:
            check_file(path,rec['units'][key])
            if unit==MIGRATED['telegram']:
                pinned='# adapter-sha256='+digest(private_text(host.cfg/'telegram_adapter.py'))
                require(pinned in path.read_text().splitlines(),'private adapter drift')
            require(d['LoadState']=='loaded' and d['FragmentPath']==str(path) and not d['DropInPaths'] and d.get('NeedDaemonReload','no')=='no','unexpected effective unit: '+key)
        else:
            require(not os.path.lexists(path) and d['LoadState']=='not-found' and d['ActiveState']=='inactive' and d['MainPID']=='0' and not d['DropInPaths'], 'unmanaged unit: '+key)
        states[unit]=d
    return states


def desired(args,old):
    old=old or {}
    home=safe_path(Path(args.hermes_home or old.get('hermes_home') or os.environ.get('HERMES_HOME') or Path.home()/'.hermes'))
    selected=old.get('roles',[]) if args.frontends is None else args.frontends
    saved=old.get('hermes_root') if old.get('hermes_root')!=old.get('root') else None
    explicit=args.hermes_root or saved or os.environ.get('HERMES_SRC_ROOT')
    if not explicit and 'telegram' in selected:
        candidates={p.resolve() for p in (home/'hermes-agent',Path.home()/'.hermes/hermes-agent',Path('/usr/local/lib/hermes-agent')) if (p/'hermes_cli/main.py').is_file()}
        require(len(candidates)==1,'ambiguous or missing Hermes tree: specify --hermes-root')
        explicit=candidates.pop()
    hermes=safe_path(Path(explicit or ROOT))
    python=safe_path(Path(args.python or old.get('python') or '/opt/unitrade-venv/bin/python'))
    return dict(roles=selected,hermes_home=str(home),hermes_root=str(hermes),python=str(python),revision=args.revision or old.get('revision'),root=str(ROOT))


def profile_preflight(home,selected):
    auth.private_dir(home)
    env=home/'.env'
    if not {'webtrade','webtrade2'}.intersection(selected):
        if os.path.lexists(env): os.close(auth.open_private(env,os.O_RDONLY))
        return
    # Remember presence only; never echo, copy or retain settings in a receipt.
    names=set()
    with os.fdopen(auth.open_private(env,os.O_RDONLY)) as stream:
        for line in stream:
            key,sep,value=line.partition('=')
            if sep:
                if value.strip().strip('"').strip("'").strip(): names.add(key.strip())
                else: names.discard(key.strip())
    if 'webtrade' in selected:
        require({'WEB_PASSWORD','WEB_SESSION_SECRET'}<=names,'provision private WebTrade password and stable session secret')
    if 'webtrade2' in selected:
        for suffix in ('PASSWORD','SESSION_SECRET'):
            require(any(prefix+suffix in names for prefix in ('WEBTRADE2_','TRADE_WEB_','WEB_')), 'provision private WebTrade2 password and stable session secret')


def telegram_overlay(hermes):
    """Patch a disposable copy; systemd binds only this file inside the selected gateway."""
    import shutil
    import tempfile
    from installer.adapter_wiring import apply_adapter_wiring, verify_adapter_wiring, TELEGRAM_ADAPTER
    with tempfile.TemporaryDirectory(prefix='unitrade-adapter-') as tmp:
        tree=Path(tmp)/'tree'; target=tree/TELEGRAM_ADAPTER
        target.parent.mkdir(parents=True); shutil.copyfile(hermes/TELEGRAM_ADAPTER,target)
        result=apply_adapter_wiring(hermes_root=tree,hermes_home=Path(tmp)/'empty-profile',capabilities=['trade'])
        require(result['ok'] and verify_adapter_wiring(hermes_root=tree,capabilities=['trade'])[0], 'unsupported Telegram adapter; private overlay could not be verified')
        return target.read_text()


@contextmanager
def offline_authority(host):
    """Publish changes only while both durable locks exclude execution and transfer."""
    from plugins.trade.trade_backend import release_ownership
    auth.private_dir(host.state)
    with ExitStack() as stack:
        for name in ('owner.lock','transition.lock'):
            fd=auth.open_private(host.state/name,os.O_RDWR)
            stack.callback(os.close,fd)
            fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        record=auth.load_owner(host.state/'owner.json')
        require(record and record['owner']=='legacy','controlled offline transfer required for update')
        release_ownership(host.state)
        yield


def apply(args,host):
    old=previous(host); conf=desired(args,old)
    units=render_units(ROOT,Path(conf['python']),Path(conf['hermes_home']),Path(conf['hermes_root']),conf['roles'])
    if args.dry_run:
        return dict(**conf, units=[':'.join(u) for u in units], live=False, checks='offline plan only; no service, dependency or fence checks')
    require(args.confirm_writers_fenced,'inventory local and remote writers and supply --confirm-writers-fenced')
    require(old or args.command=='install','missing installation record; use install or recovery')
    if not old:
        require(args.initialize_pristine,'fresh host requires --initialize-pristine; never use for recovery')
        require(not host.cfg.exists() or not any(host.cfg.iterdir()), 'unmanaged configuration; use recovery')
        for d in (host.state,host.runtime):
            if os.path.lexists(d): auth.private_dir(d); require(not any(d.iterdir()),'nonpristine state; use recovery')
    manifest=release_manifest(conf['revision'])
    configs={'build.json':packed(manifest),'frontends.json':packed({'roles':conf['roles']})}
    overlay=telegram_overlay(Path(conf['hermes_root'])) if 'telegram' in conf['roles'] else None
    if overlay is not None: units[MIGRATED['telegram']] += '# adapter-sha256='+digest(overlay)+'\n'
    rec=dict(**conf,schema=1,config={k:digest(v) for k,v in configs.items()},units={':'.join(k):digest(v) for k,v in units.items()})
    states=inventory(host,old)
    if old and old!=rec:
        require(args.command=='update','use update to change a managed installation')
        require(all(states[u]['ActiveState']=='inactive' and states[u]['MainPID']=='0' and states[u]['UnitFileState']=='disabled' for u in KNOWN if ':'.join(u) in old['units']), 'update requires all owned units stopped and disabled in a maintenance window')

    elif old:
        require(auth.load_owner(host.state/'owner.json') is not None,'missing execution owner: use recovery')
        os.close(auth.open_private(host.state/'operations.jsonl',os.O_RDONLY))
        if states[BACK]['ActiveState']=='active':
            require(host.admin('status')['mode']=='read-only','installer never modifies an acquired/live backend')
    profile_preflight(Path(conf['hermes_home']),conf['roles'])
    host.deps(Path(conf['python']),ROOT,Path(conf['hermes_root']),conf['roles'])
    if 'telegram' in conf['roles']: host.linger()
    host.fences(create=not old)
    if not old: auth.initialize_legacy(host.state)
    if old!=rec:
        with offline_authority(host):
            publish(host,old,rec,units,configs,overlay)
    states=inventory(host,rec)
    for unit in units:
        scope,name=unit
        if states[unit]['UnitFileState']!='enabled': host.ctl(scope,'enable',name)
        if states[unit]['ActiveState']!='active': host.ctl(scope,'start',name)
        if unit==BACK: require(host.ready()['mode']=='read-only','backend is not read-only')
    runtime=summarize(host,rec,check=True)
    return dict(**runtime,changed=old!=rec,origins='run verify after selected frontends have emitted evidence')


def publish(host,old,rec,units,configs,overlay):
    for unit,text in units.items():
        path=host.unitfile(unit)
        require(path.resolve()==path,'unexpected unit path')
        path.parent.mkdir(parents=True,exist_ok=True)
        auth.atomic_private(path,text)
    for unit in KNOWN:
        if old and ':'.join(unit) in old['units'] and unit not in units: host.unitfile(unit).unlink()
    for name,text in configs.items(): auth.atomic_private(host.cfg/name,text)
    if overlay is not None: auth.atomic_private(host.cfg/'telegram_adapter.py',overlay)
    elif old and 'telegram' in old['roles']: (host.cfg/'telegram_adapter.py').unlink()
    for scope in sorted({u[0] for u in KNOWN if u in units or old and ':'.join(u) in old['units']}): host.ctl(scope,'daemon-reload')
    auth.atomic_private(host.cfg/RECEIPT,packed(rec))


def summarize(host,rec,*,check=False):
    require(rec,'not installed')
    states=inventory(host,rec)
    units={':'.join(u):{'active':d['ActiveState'],'boot':d['UnitFileState']} for u,d in states.items() if ':'.join(u) in rec['units']}
    if check: require(all(d=={'active':'active','boot':'enabled'} for d in units.values()),'owned units not all active and boot-enabled')
    mode=host.admin('status')['mode'] if states[BACK]['ActiveState']=='active' else 'stopped'
    return dict(roles=rec['roles'],revision=rec['revision'],mode=mode,units=units)


def verify(host,rec):
    result=summarize(host,rec,check=True)
    require(release_manifest(rec['revision'])==json.loads(private_text(host.cfg/'build.json')), 'release/manifest mismatch')
    profile_preflight(Path(rec['hermes_home']),rec['roles'])
    host.fences(); host.deps(Path(rec['python']),ROOT,Path(rec['hermes_root']),rec['roles'])
    if 'telegram' in rec['roles']: host.linger()
    expected={'backend', *(s for s in identity.SURFACES if s.split('-')[0] in rec['roles'])}
    require(set(host.admin('origins'))==expected,'missing selected in-process origins')
    result['origins']=sorted(expected)
    return result


def operator(host, action, confirmed):
    require(sys.stdin.isatty() and sys.stderr.isatty(), 'independent operator terminal required')
    require(os.geteuid()==0 and confirmed,'operator must independently fence all other local and remote writers')
    with locked(host.cfg):
        rec=previous(host); verify(host,rec)
        before=host.admin('status')
        wanted='read-only' if action=='acquire' else 'acquired'
        require(before['mode']==wanted and not before['active'] and not before['unresolved'] and not before['journal_fault'], 'unexpected authority or unresolved operations')
        phrase=f"{action.upper()} {rec['revision']}"
        print(f'Type {phrase} to authorize this process only:',file=sys.stderr)
        require(input()==phrase,'authorization phrase did not match')
        host.admin(action)
        after=host.admin('status')
        require(after['mode']==('acquired' if action=='acquire' else 'live'),'authority readback did not match')
        return {'mode':after['mode'],'revision':rec['revision']}


def parser():
    p=argparse.ArgumentParser(description=__doc__,allow_abbrev=False,epilog='Recovery commands: '+', '.join(RECOVERY))
    sub=p.add_subparsers(dest='command',required=True)
    for name in ('install','update'):
        item=sub.add_parser(name,allow_abbrev=False)
        item.add_argument('--dry-run',action='store_true',help='offline plan; not a host preflight')
        item.add_argument('--frontends',type=roles,metavar='none|ROLE[,ROLE]')
        for key in ('hermes-home','hermes-root','python'): item.add_argument('--'+key,type=Path)
        item.add_argument('--revision',help='full reviewed Git SHA of this clean checkout')
        item.add_argument('--confirm-writers-fenced',action='store_true',help='operator verified all external, standalone and other-account writers cannot start')
        item.add_argument('--initialize-pristine',action='store_true')
    for name in ('acquire','enable-live'):
        sub.add_parser(name,allow_abbrev=False).add_argument('--confirm-writers-fenced',action='store_true')
    dep=sub.add_parser('dependencies',allow_abbrev=False,help='provision a new dedicated venv from hash-locked offline wheels')
    dep.add_argument('--venv',type=Path,default=Path('/opt/unitrade-venv'))
    dep.add_argument('--wheelhouse',type=Path); dep.add_argument('--lock',type=Path)
    dep.add_argument('--frontends',type=roles); dep.add_argument('--dry-run',action='store_true')
    for name in ('status','verify'): sub.add_parser(name)
    return p


def main(argv=None,*,host=None):
    argv=list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] in RECOVERY:
        from installer.ut_recovery import recovery_main
        return recovery_main(argv)
    args=parser().parse_args(argv); host=host or Host()
    try:
        if args.command in ('install','update') and not args.dry_run:
            require(os.geteuid()==0,'root required by backend authority contract')
            with locked(host.cfg): result=apply(args,host)
        elif args.command in ('install','update'): result=apply(args,host)
        elif args.command=='dependencies':
            from installer.ut_dependencies import provision
            result=provision(args,ROOT)
        elif args.command in ('acquire','enable-live'):
            result=operator(host,args.command,args.confirm_writers_fenced)
        else:
            rec=previous(host)
            result=verify(host,rec) if args.command=='verify' else summarize(host,rec)
        print(json.dumps(result,sort_keys=True)); return 0
    except (RuntimeError,OSError,ValueError,KeyError,TypeError,subprocess.SubprocessError) as exc:
        print('refused: '+str(exc),file=sys.stderr); return 1


if __name__ == '__main__':
    raise SystemExit('Historical installer entry point disabled on this private branch; use ./release')
    raise SystemExit(main())
