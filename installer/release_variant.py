"""UniTrade: preserve the V3 backend identity/cgroup/epoch verifier and private migrated service names."""
from contextlib import contextmanager
import json
from release_payload import need
from release_custody import STATE,CFG,DATA
from installer.ut_system import BACK,Host,MIGRATED
from installer.unitrade_manage import offline_authority
from plugins.trade import execution_owner as auth,trade_runtime_identity as identity

UNITS={'backend':BACK,**MIGRATED}


def inspect_fresh(probe):
    from pathlib import Path
    import os
    h=Host()
    for path in (STATE,CFG,h.runtime):
        need(not os.path.lexists(path) or path.resolve()==path and path.is_dir() and not any(path.iterdir()),'nonpristine state/config/runtime; never reinitialize')
    for role in MIGRATED:
        for scope in ('system','user'):
            d=probe((scope,'kam-classic-'+role+'.service'));need(d['LoadState'] in ('masked','not-found') and d['ActiveState']=='inactive' and d['MainPID']=='0','conflicting Classic unit')
    h.fences(inspect_pristine=True)


def pre_stop(rec, probe):
    from plugins.trade.trade_backend import release_ownership
    h=Host(); d=probe(BACK)
    if d['ActiveState']=='active':
        status=h.admin('status')
        need(status['mode'] in ('read-only','transferred') and status['live_writes'] is False and status['active']==[] and status['unresolved']==[] and status['journal_fault'] is False,'active or ambiguous operations: reconcile and transfer before maintenance')
        owner=auth.load_owner(STATE/'owner.json');need(owner and owner['owner']=='legacy','backend ownership not transferred')
        release_ownership(STATE)
    else:
        need(d['ActiveState']=='inactive' and d['SubState']=='dead' and d['MainPID']=='0','backend not demonstrably quiescent')
        with authority():pass


@contextmanager
def maintenance(rec, probe):
    # Exclude a concurrent acquire/live RPC from the final status read through stop.
    if probe(BACK)['ActiveState'] != 'active':
        with authority():
            row=probe(BACK);need((row['ActiveState'],row['SubState'],row['MainPID'])==('inactive','dead','0'),'backend changed before stop');yield
        return
    import os, fcntl
    fd=auth.open_private(STATE/'transition.lock',os.O_RDONLY)
    try:
        fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        need(probe(BACK)['ActiveState']=='active','backend changed before stop');pre_stop(rec,probe);yield
    finally:os.close(fd)


def fence(fresh,probe):
    for role in MIGRATED:
        for scope in ('system','user'):
            d=probe((scope,'kam-classic-'+role+'.service'));need(d['LoadState'] in ('masked','not-found') and d['ActiveState']=='inactive','conflicting Classic unit')
    host=Host();host.fences(create=fresh)
    if fresh:
        for p in (STATE,CFG,host.runtime):need(not p.exists() or not any(p.iterdir()),'nonpristine state/config/runtime; never reinitialize')
    elif probe(BACK)['ActiveState']=='active':
        status=host.admin('status');need(status['mode'] in ('read-only','transferred') and not status['active'] and status['journal_fault'] is False,'drain/transfer with backend authority before lifecycle transition')


def authority():return offline_authority(Host())
@contextmanager
def backup_authority():
    # Capture unknowns verbatim without calling the transfer/settlement gate.
    # This read-only lock cannot authorize publish/replay or reinitialize a lost owner.
    from contextlib import ExitStack
    import fcntl,os
    from plugins.trade.trade_backend import _latest
    with ExitStack() as stack:
        for name in ('owner.lock','transition.lock'):
            fd=auth.open_private(STATE/name,os.O_RDONLY);stack.callback(os.close,fd);fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        need(auth.load_owner(STATE/'owner.json'),'missing custody owner');_latest(STATE/'operations.jsonl');yield


def initialize():auth.initialize_legacy(STATE)
def configuration(dest,roles):
    src=dest/'source';manifest=identity.make_manifest(src,dest.name,src)
    return {'build.json':json.dumps(manifest,sort_keys=True)+'\n','frontends.json':json.dumps({'roles':roles},sort_keys=True)+'\n'}

def validate(rec,probe):
    from release_lifecycle import LifecycleRefusal,PersistentFenceRefusal,reason
    required={'backend',*(s for s in identity.SURFACES if s.split('-')[0] in rec['roles'])};h=Host()
    def observe(stage,observe_one):
        try:return observe_one()
        except (RuntimeError,ValueError,FileNotFoundError,ConnectionError) as exc:
            failure=PersistentFenceRefusal if str(exc) in ('cannot independently inspect cgroup v2 hierarchy','manager launch namespace verified; fresh PID1 observation required') else LifecycleRefusal
            raise failure(stage+': '+reason(exc)) from exc
    observe('operator writer fence',h.fences)
    origins=observe('native backend origins',lambda:h.admin('origins'))
    need(set(origins)==required,'missing backend/selected frontend process origins')

def operator(action,dest):
    need(action in ('acquire','enable-live'),'no direct frontend writer in UniTrade');h=Host();s=h.admin('status');need(s['mode']==('read-only' if action=='acquire' else 'acquired') and not s['active'] and not s['unresolved'] and not s['journal_fault'],'unsafe owner/journal for transition');h.admin(action);need(h.admin('status')['mode']==('acquired' if action=='acquire' else 'live'),'authority readback failed')
