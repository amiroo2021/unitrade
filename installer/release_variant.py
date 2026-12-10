"""UniTrade: preserve the V3 backend identity/cgroup/epoch verifier and private migrated service names."""
from contextlib import contextmanager
import json
from release_payload import need
from release_custody import STATE,CFG,DATA
from installer.ut_system import BACK,Host,MIGRATED
from installer.unitrade_manage import offline_authority
from plugins.trade import execution_owner as auth,trade_runtime_identity as identity

UNITS={'backend':BACK,**MIGRATED}


def fence(fresh,probe):
    for role in MIGRATED:
        for scope in ('system','user'):
            d=probe((scope,'kam-classic-'+role+'.service'));need(d['LoadState'] in ('masked','not-found') and d['ActiveState']=='inactive','conflicting Classic unit')
    host=Host();host.fences(create=fresh)
    if fresh:
        for p in (STATE,CFG,host.runtime):need(not p.exists() or not any(p.iterdir()),'nonpristine state/config/runtime; never reinitialize')
    elif probe(BACK)['ActiveState']=='active':
        status=host.admin('status');need(status['mode']=='read-only' and not status['active'] and not status['journal_fault'],'drain/transfer with backend authority before lifecycle transition')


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
