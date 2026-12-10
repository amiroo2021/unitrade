"""Offline-release utility and local operator plane. Never submit an exchange request."""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import signal
import select
import socket
import struct
import subprocess
import sys
import threading
import uuid

from . import trade_runtime_identity as identity

from installer.ut_system import MIGRATED, UNITS
PROPS = ('LoadState','ActiveState','SubState','MainPID','ControlGroup')
TRADING_UNITS = {unit for _,unit in (*UNITS.values(),*MIGRATED.values())} | {
    'kam-trade-backend.service','trade-web.service','kam-socket-telegram.service',
    *('kam-classic-'+role+'.service' for role in UNITS)}


def unit_state(role, units=UNITS):
    scope, unit=units[role]
    cmd=['/usr/bin/systemctl']+(['--user'] if scope=='user' else [])+['show',unit]+['--property='+k for k in PROPS]
    env={'PATH':'/usr/bin:/bin','XDG_RUNTIME_DIR':'/run/user/0','LC_ALL':'C'}
    reply=subprocess.run(cmd,env=env,stdin=subprocess.DEVNULL,capture_output=True,text=True,timeout=5,check=True)
    return dict(line.split('=',1) for line in reply.stdout.splitlines() if '=' in line)


CGROUP_ROOT=Path('/sys/fs/cgroup')
MOUNTINFO=Path('/proc/self/mountinfo')


def _cgroup_tree(root, mountinfo):
    """Observe the whole v2 tree, not just an optional systemd property."""
    root=Path(root)
    try:
        mounts=[row.split() for row in Path(mountinfo).read_text().splitlines()]
        match=[row for row in mounts if len(row)>8 and row[4]==str(root)]
        if (len(match)!=1 or match[0][3]!='/' or match[0][match[0].index('-')+1]!='cgroup2'
                or any(row[4].startswith(str(root)+'/') for row in mounts)):
            raise ValueError('missing, partial, or overmounted hierarchy')
        # Guard against a stale/unreadable mount. The CLI must be in the service manager namespace.
        from installer import release_namespace
        if release_namespace.captured():
            if (root,mountinfo)!=(CGROUP_ROOT,MOUNTINFO):
                raise ValueError('unexpected managed hierarchy path')
            release_namespace.verify()
        else:
            # Independent privileged operator CLI, not a fallback for a failed managed check.
            release_namespace.initial_namespaces()
            if not os.path.samestat(os.stat('/proc/thread-self/ns/cgroup'),os.stat('/proc/1/ns/cgroup')):
                raise ValueError('different manager cgroup namespace')
        # The visible directory must actually be the mount named by the exact row.
        fd=os.open(root,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
        try:
            info=dict(line.split(':',1) for line in Path(f'/proc/self/fdinfo/{fd}').read_text().splitlines())
            if info['mnt_id'].strip()!=match[0][0]:raise ValueError('hidden hierarchy mount')
        finally:os.close(fd)
        (root/'cgroup.controllers').read_text(); (root/'cgroup.procs').read_text()
        def failed(exc):raise exc
        return [Path(path) for path,_,_ in os.walk(root,onerror=failed)]
    except (OSError, ValueError, IndexError, KeyError, subprocess.SubprocessError) as exc:
        # Fixed class and source callsite only: no argv, values or request data.
        import sys,traceback
        last=traceback.extract_tb(exc.__traceback__)[-3:]
        print('cgroup observation refused: '+type(exc).__name__+' '+','.join(Path(f.filename).name+':'+str(f.lineno) for f in last),file=sys.stderr,flush=True)
        raise RuntimeError('cannot independently inspect cgroup v2 hierarchy') from exc


def verify_stopped(probe=unit_state, cgroups=CGROUP_ROOT, mountinfo=MOUNTINFO, *, units=UNITS, require_mask=True):
    properties={}
    for role in units:
        item=probe(role)
        loads={'masked'} if require_mask else {'masked','loaded','not-found'}
        if (item.get('LoadState') not in loads or (item.get('ActiveState'),item.get('SubState'),item.get('MainPID')) != ('inactive','dead','0')):
            raise RuntimeError('pre-gate service not stopped and masked: '+role)
        properties[role]=item
    observed=_cgroup_tree(cgroups,mountinfo)
    for role, (_, unit) in units.items():
        reported=properties[role]['ControlGroup']
        if reported and (not reported.startswith('/') or '..' in Path(reported).parts):
            raise RuntimeError('invalid unit cgroup')
        expected=cgroups/reported.lstrip('/') if reported else None
        # Inactive units can have ControlGroup=''. Check *every* matching unit
        # subtree; populated includes descendants even if the unit leader exited.
        for group in observed:
            if group.name!=unit and group!=expected: continue
            try: events=dict(row.split() for row in (group/'cgroup.events').read_text().splitlines())
            except (OSError, ValueError) as exc: raise RuntimeError('unobservable residual cgroup: '+role) from exc
            if events.get('populated')!='0': raise RuntimeError('pre-gate service still populated: '+role)
    return True


def verify_migrated(manifest, runtime, probe=lambda role:unit_state(role,MIGRATED), *,
                    surfaces=frozenset(identity.SURFACES), epoch=None, existing_gateway=None):
    if 'backend' not in surfaces or not surfaces <= identity.SURFACES.keys():
        raise ValueError('invalid required origin surfaces')
    def main_pid(role):
        if role == 'backend': return os.getpid()
        # Authenticated observation held by the existing-mode verifier, which
        # also re-reads the complete manager invocation after these reports.
        if role == 'telegram' and existing_gateway is not None: return existing_gateway.pid
        unit = probe(role)
        if unit['LoadState'] != 'loaded' or unit['ActiveState'] != 'active': raise ValueError()
        return int(unit['MainPID'])

    result={}
    processes={}
    # Re-measure this interpreter's installed dependency on every origin verification.
    identity.validate_contract(manifest)
    core=identity.measure_core(manifest.get('tradecore'))
    boot_epoch=(runtime/'epoch').read_text()
    for surface, anchors in identity.SURFACES.items():
        if surface not in surfaces: continue
        role='telegram' if surface.startswith('telegram-') else surface
        try:
            if role not in processes:
                pid = main_pid(role)
                if pid <= 0: raise ValueError()
                processes[role] = (pid, identity.generation(pid))
            pid, generation = processes[role]
            report=identity.origin_json((runtime/f'{surface}.{pid}.origins.json').read_text())
            if (set(report) != {'schema','pid','generation','revision','surface','epoch','tradecore','modules','binding'} or
                type(report['schema']) is not int or report['schema']!=2 or type(report['pid']) is not int or
                report['binding']!=identity.expected_binding(manifest,surface,core) or
                report['pid']!=pid or report['generation']!=generation or
                report['revision']!=manifest['revision'] or report['surface']!=surface or
                report['epoch']!=boot_epoch or (epoch is not None and report['epoch']!=epoch) or
                report.get('tradecore')!=core or set(report['modules'])!=set(anchors)):
                raise ValueError()
            for name, anchor in anchors.items():
                m=report['modules'][name]
                expected=Path(manifest['root']).joinpath(*name.split('.')).with_suffix('.py')
                blob=manifest['modules'][name]
                if (m!=dict(anchor=anchor,path=str(expected),blob=blob) or expected.resolve(strict=True)!=expected or
                    identity.blob_id(expected.read_bytes())!=blob): raise ValueError()
            result[surface]=report
        except (OSError,ValueError,KeyError,TypeError) as exc:
            raise RuntimeError('missing or stale in-process build evidence: '+surface) from exc
    # A unit may restart during collection. Never combine two Telegram processes,
    # or count reports for a process that the service manager has since replaced.
    for role, (pid, generation) in processes.items():
        try:
            if main_pid(role) != pid or identity.generation(pid) != generation: raise ValueError()
        except (OSError, ValueError, KeyError, TypeError) as exc:
            raise RuntimeError('stale process during origin verification: '+role) from exc
    if (runtime/'epoch').read_text()!=boot_epoch: raise RuntimeError('stale backend epoch')
    return result


def frontend_peer_role(cgroup):
    """Only an observable unified cgroup can distinguish managed peers from operators."""
    rows = [line[3:] for line in cgroup.splitlines() if line.startswith('0::')]
    if len(rows) != 1 or not rows[0].startswith('/') or '..' in Path(rows[0]).parts:
        raise RuntimeError('cannot classify socket peer')
    parts = Path(rows[0]).parts
    if 'unitrade-origin-observer.service' in parts:
        raise RuntimeError('namespace observer is not an execution peer')
    if any(unit in parts for _, unit in UNITS.values()):
        raise RuntimeError('legacy frontend cannot submit')
    roles = [role for role, (_, unit) in MIGRATED.items() if unit in parts]
    if len(roles) > 1: raise RuntimeError('ambiguous frontend role')
    return roles[0] if roles else None


def _peer_cgroup(pid):
    return Path(f'/proc/{pid}/cgroup').read_text()


def service_groups(pid):
    """Components of the peer's systemd cgroup(s), including ancestor units."""
    parts=set()
    for row in _peer_cgroup(pid).splitlines():
        hierarchy, controllers, group=row.split(':',2)
        if (hierarchy,controllers)!=('0','') and 'name=systemd' not in controllers.split(','): continue
        path=Path(group)
        if not path.is_absolute() or '..' in path.parts: raise RuntimeError('unobservable operator/service cgroup')
        parts.update(path.parts[1:])
    if not parts: raise RuntimeError('unobservable operator/service cgroup')
    return parts


def operator_identity(conn):
    pid,uid,_=struct.unpack('3i',conn.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))
    if uid!=0 or pid<=1: raise PermissionError('independent root operator required')
    generation=identity.generation(pid)
    if service_groups(pid) & TRADING_UNITS: raise PermissionError('trading service is not an operator')
    return pid,generation


def _peer_pidfd(conn):
    # SO_PEERPIDFD is Linux UAPI; Python 3.11 does not expose the constant.
    try: return conn.getsockopt(socket.SOL_SOCKET, getattr(socket, 'SO_PEERPIDFD', 77))
    except OSError as exc: raise RuntimeError('SO_PEERPIDFD required for live admission') from exc


def verify_write_peer(conn, desk, *, manifest, manifest_path, runtime, surfaces, epoch, frontend_only=False, remember=None):
    # Never use a caller-supplied pid, role, generation or socket token as origin.
    # Linux SO_PEERPIDFD binds liveness to the CONNECTING process, not a reused PID.
    pid, _, _ = struct.unpack('3i', conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
    fd = _peer_pidfd(conn)
    try:
        alive = select.poll(); alive.register(fd, select.POLLIN)
        if pid <= 0 or alive.poll(0): return False
        from installer import release_namespace
        if release_namespace.captured():verify_stopped()  # Fresh manager, namespace, mount and writer checks.
        observed = _peer_cgroup(pid)
        role = frontend_peer_role(observed);generation=None;unit=None
        if frontend_only and role is None:return False
        if role is not None:
            selected = set(identity.FRONTEND_SURFACES[role])
            if not selected <= surfaces or (role != 'telegram' and desk != 'perp'): return False
            if release_namespace.captured():unit=release_namespace.frontend_unit(role,pid,observed)
            policy = manifest_path.with_name('frontends.json')
            if identity.required_surfaces(policy) != surfaces or identity.origin_json(manifest_path.read_bytes()) != manifest:
                return False
            reports = verify_migrated(manifest, runtime, surfaces=selected | {'backend'}, epoch=epoch)
            generation = identity.generation(pid)
            if any((reports[s]['pid'], reports[s]['generation']) != (pid, generation) for s in selected):
                return False
            if identity.required_surfaces(policy) != surfaces: return False
            if unit is not None and release_namespace.frontend_unit(role,pid,observed)!=unit:return False
        # Unmanaged token-holding host clients retain their existing operator trust.
        if _peer_cgroup(pid)!=observed or alive.poll(0):return False
        if frontend_only and role is not None and remember is not None:remember(role,(pid,generation,epoch,unit))
        return True
    finally:
        os.close(fd)


def control(backend, message, verify, *, light=False):
    action=message.get('command')
    if light and action in ('acquire','reclaim','enable-live') and message.get('confirm_writers_fenced') is not True:
        raise ValueError('independently fence unmanaged and remote writers and their boot paths; --confirm-writers-fenced required')
    if action=='status': return backend.admin_status()
    if action=='quiesce' and light: return backend.check_quiescent()
    if action=='acquire': backend.acquire_execution()
    elif action=='reclaim': backend.reclaim_stale_owner()
    elif action=='origins': return verify()
    elif action=='enable-live':
        if not light:
            left, right = socket.socketpair()
            with left, right:
                os.close(_peer_pidfd(right))
            verify()
        backend.enable_live_writes()
    elif action=='drain': backend.drain()
    elif action=='reconcile': return backend.reconcile(message['operation_id'],message.get('outcome'),message.get('evidence'))
    elif action=='transfer':
        backend.transfer_to_legacy()
        from . import execution_owner as authority
        with authority.transition(backend.owner_file):
            owner=authority.load_owner(backend.owner_file)
            if not owner or owner['owner']!='legacy': raise RuntimeError('no durable legacy transfer receipt')
            return dict(backend.admin_status(),legacy_generation=owner['generation'])
    else: raise ValueError('unknown administrative command')
    return backend.admin_status()


def serve(backend=None, runtime=identity.RUNTIME, manifest_path=identity.MANIFEST, stop=None, verify=None, *, require_light=False):
    if backend is None and (runtime!=identity.RUNTIME or manifest_path!=identity.MANIFEST or verify is not None):
        raise ValueError('production backend cannot override its runtime or policy paths')
    if backend is not None and (Path(runtime).resolve()==identity.RUNTIME or
            any(path is not None and Path(path).resolve()==fixed for path,fixed in (
                (getattr(backend,'root',None),identity.STATE),(getattr(backend,'runtime_dir',None),identity.RUNTIME)))):
        raise ValueError('injected backend may not use authoritative state or runtime')
    from .trade_backend import TradeBackend
    from .tradedesk import get_tradedesk
    from .spotdesk import get_spotdesk
    from . import execution_owner  # needed as an actually loaded ownership gate

    if stop is None:
        stop=threading.Event()
        for sig in (signal.SIGTERM,signal.SIGINT): signal.signal(sig,lambda *_:stop.set())
    manifest=identity.origin_json(manifest_path.read_text())
    if require_light and 'light_runtime' not in manifest: raise RuntimeError('missing lightweight peer policy')
    policy_path = manifest_path.with_name('frontends.json')
    boot_surfaces = identity.required_surfaces(policy_path)
    epoch_id = uuid.uuid4().hex
    boot_epoch = json.dumps(epoch_id)  # Existing report format binds the exact epoch file text.
    # Readiness only. Never use this map for write admission, ownership or authority.
    startup_peers={};peer_lock=threading.Lock()
    def remember(role,value):
        with peer_lock:startup_peers[role]=value
    def deployment_checks():
        # Pending registration is a refusal, not a positive observation. Avoid
        # repeatedly walking the hierarchy while a cold frontend is itself
        # measuring its first connected peer. The full fence remains mandatory
        # below, including for an empty selection or an old startup receipt.
        with peer_lock:
            if any(set(parts) & boot_surfaces and role not in startup_peers
                   for role,parts in identity.FRONTEND_SURFACES.items()):
                raise RuntimeError('waiting for selected frontend socket observation')
        verify_stopped()  # All legacy writers, independent of the origin policy.
        if identity.required_surfaces(policy_path) != boot_surfaces:
            raise RuntimeError('frontend policy changed; backend restart required')
        reports=verify_migrated(manifest, runtime, surfaces=boot_surfaces, epoch=boot_epoch)
        with peer_lock:require_startup_peers(reports,startup_peers,boot_epoch)
        return reports
    readiness_check = verify or deployment_checks
    from functools import partial
    admission = partial(verify_write_peer, manifest=manifest, manifest_path=manifest_path,
                        runtime=runtime, surfaces=boot_surfaces, epoch=boot_epoch, remember=remember)
    fence_check = verify_stopped
    if os.path.lexists(manifest_path.with_name('existing-hermes.json')) != ('existing_hermes' in manifest):
        raise RuntimeError('incomplete existing gateway selection')
    if 'existing_hermes' in manifest:
        from installer import existing_hermes_admission as host, release_namespace
        if (not release_namespace.captured() or runtime != identity.RUNTIME or manifest_path != identity.MANIFEST
                or boot_surfaces != host.SURFACES or verify is not None or backend is not None):
            raise RuntimeError('existing gateway requires sealed backend and Telegram-only origin policy')
        release_namespace.verify()
        guard = host.Admission(manifest['existing_hermes'], manifest, manifest_path, runtime, boot_epoch)
        # Boot is not acquisition or frontend readiness. Before the selected
        # gateway restarts there is no registered data peer; only authenticated
        # health and the independent admin socket should be reachable.
        guard._configuration()
        admission, readiness_check, fence_check = guard.admit, guard.ready, guard.fenced
    if 'light_runtime' in manifest:
        if (backend is not None or verify is not None or runtime!=identity.RUNTIME or manifest_path!=identity.MANIFEST
                or 'existing_hermes' in manifest or Path(manifest.get('root','')).resolve()!=Path(__file__).resolve().parents[2]):
            raise RuntimeError('lightweight backend requires canonical custody, build and serving source')
        from installer.light_admission import Admission
        guard=Admission(manifest,manifest_path,runtime,boot_epoch,boot_surfaces)
        guard.startup()
        admission,readiness_check,fence_check=guard.admit,guard.ready,guard.fenced
    if backend is None:
        backend=TradeBackend(get_tradedesk(),identity.STATE,get_spotdesk(),runtime_dir=runtime,fence_check=fence_check)
    # Lock state before replacing runtime artifacts. Keep managed-mode callers' API unchanged.
    restrictions={'restrict_data_peers':True} if 'existing_hermes' in manifest or 'light_runtime' in manifest else {}
    if 'light_runtime' in manifest: restrictions['require_custody']=True
    backend.start(write_admission=admission, **restrictions)
    admin=runtime/'admin.sock'
    try:
        identity.private_json(runtime/'epoch',epoch_id)
        light='light_runtime' in manifest
        if not light: identity.record('backend',manifest_path,runtime,epoch=boot_epoch)
        admin.unlink(missing_ok=True)
        with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as server:
            server.bind(str(admin)); admin.chmod(0o600); server.listen(4); server.settimeout(0.2)
            while not stop.is_set():
                try: conn,_=server.accept()
                except socket.timeout: continue
                with conn:
                    conn.settimeout(2)
                    try:
                        operator=operator_identity(conn)
                        msg=json.loads(_line(conn,8192))
                        if operator_identity(conn)!=operator: raise PermissionError('operator generation changed')
                        data=control(backend,msg,readiness_check,light=light)
                        response={'ok':True,'result':data}
                    except Exception as exc: response={'ok':False,'error':str(exc)}
                    try: conn.sendall(json.dumps(response).encode()+b'\n')
                    except OSError: pass
    finally:
        admin.unlink(missing_ok=True); backend.stop()


def require_startup_peers(reports,peers,epoch):
    from installer import release_namespace
    for role,surfaces in identity.FRONTEND_SURFACES.items():
        for surface in surfaces:
            if surface in reports:
                r=reports[surface]
                pid=r['pid'];unit=release_namespace.frontend_unit(role,pid,_peer_cgroup(pid)) if release_namespace.captured() else None
                if peers.get(role)!=(pid,r['generation'],epoch,unit):raise RuntimeError('missing current frontend socket observation')


def _line(conn,limit):
    data=b''
    while b'\n' not in data:
        buf=conn.recv(min(4096,limit-len(data))) if len(data)<limit else b''
        if not buf: raise ValueError('incomplete or oversized administrative frame')
        data+=buf
    return data.split(b'\n',1)[0]


def admin_call(message,runtime=identity.RUNTIME):
    with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as conn:
        conn.settimeout(15); conn.connect(str(runtime/'admin.sock')); conn.sendall(json.dumps(message).encode()+b'\n'); response=json.loads(_line(conn,1024*1024))
    if not response.get('ok'): raise RuntimeError(response.get('error','operator request refused'))
    return response['result']


def restore_legacy(expected_generation, *, restore=False, state=identity.STATE, probe=None, run=None):
    """Offline operator transfer receipt. Never unmask a unit without holding both locks."""
    from . import execution_owner as authority
    from .trade_backend import release_ownership
    owner=state/'owner.json'
    light=state==identity.STATE and light_manifest_installed()
    if light and restore: raise RuntimeError('public installer does not restore private legacy services')
    with authority.file_lock(state/'owner.lock',must_exist=True), authority.file_lock(state/'transition.lock',must_exist=True):
        if light: pass  # Public verify-legacy only reads the offline owner and journal receipt.
        elif probe is None:
            verify_stopped()
            verify_stopped(lambda role:unit_state(role,MIGRATED), units=MIGRATED, require_mask=False)
        else: probe()
        record=authority.load_owner(owner)
        if not record or record['owner']!='legacy' or record['generation']!=expected_generation:
            raise RuntimeError('legacy generation does not match transferred generation')
        release_ownership(state)  # inspects the locked authoritative journal; unreadable/missing fails closed
        if restore:
            for action in ('unmask','start'):
                for scope,unit in UNITS.values():
                    cmd=['/usr/bin/systemctl']+(['--user'] if scope=='user' else [])+[action, unit]
                    (run or subprocess.run)(cmd, check=True, timeout=90, stdin=subprocess.DEVNULL,
                                             env={'PATH':'/usr/bin:/bin','XDG_RUNTIME_DIR':'/run/user/0'})
        return {'mode':'legacy','generation':record['generation'],'restored':restore,
                **({'verified':'local owner and journal only'} if light else {})}


def light_manifest_installed():
    return os.path.lexists(identity.MANIFEST) and 'light_runtime' in identity.origin_json(identity.MANIFEST.read_bytes())


def main():
    parser=argparse.ArgumentParser(description=__doc__); sub=parser.add_subparsers(dest='command',required=True)
    for name in ('serve','init-legacy','drain','status','quiesce','origins','transfer'): sub.add_parser(name)
    for name in ('acquire','reclaim','enable-live'):
        sub.add_parser(name).add_argument('--confirm-writers-fenced',action='store_true',help='independently checked competing writers and their boot paths')
    for name in ('verify-legacy','restore-legacy'): sub.add_parser(name).add_argument('generation')
    manifest=sub.add_parser('manifest'); manifest.add_argument('--repo',type=Path,required=True); manifest.add_argument('--revision',required=True);manifest.add_argument('--release-root',type=Path,required=True);manifest.add_argument('--out',type=Path,required=True)
    rec=sub.add_parser('reconcile'); rec.add_argument('operation_id'); rec.add_argument('--outcome',choices=['accepted','rejected']);rec.add_argument('--evidence',help='non-secret case or venue receipt reference; never supply credentials')
    args=parser.parse_args(); os.umask(0o077)
    try:
        if args.command=='manifest': identity.private_json(args.out,identity.make_manifest(args.repo,args.revision,args.release_root))
        elif args.command in ('verify-legacy','restore-legacy'):
            print(json.dumps(restore_legacy(args.generation,restore=args.command=='restore-legacy')))
        elif args.command=='init-legacy':
            from .execution_owner import initialize_legacy
            if light_manifest_installed(): raise RuntimeError('public custody is initialized only by the public installer')
            verify_stopped(); initialize_legacy()
        elif args.command=='serve': serve()
        else:
            if args.command=='reconcile' and bool(args.outcome)!=bool(args.evidence): parser.error('outcome and evidence must be supplied together')
            print(json.dumps(admin_call(vars(args)),sort_keys=True))
    except (OSError,RuntimeError,ValueError,subprocess.SubprocessError) as exc:
        print('refused: '+str(exc),file=sys.stderr);return 1
    return 0


if __name__=='__main__': raise SystemExit(main())
