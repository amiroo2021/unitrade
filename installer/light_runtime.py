"""Run only the product's canonical services in its private interpreter."""
import importlib
import os
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
WEBS = ('webtrade','webtrade2')

def web_endpoint(role):
    if role not in WEBS: raise ValueError('unknown web frontend')
    env=Path(os.environ['HERMES_HOME'])/'.env'
    if not env.is_file() or any(os.environ.get(p+s) for p in ('WEB_', 'TRADE_WEB_', 'WEBTRADE2_')
                                 for s in ('PASSWORD','SESSION_SECRET')):
        raise ValueError('web authentication must come from the selected profile .env')
    # Check explicit secrets before the wheel can generate or persist a replacement.
    if role=='webtrade':
        from tradecore.webtrade_config import _load_dotenv, load_config
        values=_load_dotenv(env); prefixes=('WEB_',)
    else:
        from tradecore.webtrade2_config import _parse_env_file, WebTrade2Config
        values=_parse_env_file(env); prefixes=('WEBTRADE2_','TRADE_WEB_','WEB_')
    if not all(any(values.get(p+s,'').strip() for p in prefixes) for s in ('PASSWORD','SESSION_SECRET')):
        raise ValueError('web authentication missing from selected profile .env')
    cfg=load_config() if role=='webtrade' else WebTrade2Config()
    if not cfg.password.strip() or not cfg.session_secret.strip(): raise ValueError('invalid web authentication')
    host=(values.get('WEBTRADE_HOST') or cfg.host) if role=='webtrade' else cfg.host
    if not host.strip() or not 1<=cfg.port<=65535: raise ValueError('invalid web listener')
    return host,cfg.port

def serve_web(role):
    host,port=web_endpoint(role)
    import uvicorn
    app=importlib.import_module('plugins.trade.'+role+'.app').app
    uvicorn.run(app, host=host, port=port, reload=False, workers=1, lifespan='on')

def verify_web(role):
    from http.client import HTTPConnection
    host,port=web_endpoint(role)
    conn=HTTPConnection('127.0.0.1' if host=='0.0.0.0' else '::1' if host=='::' else host,port,timeout=4)
    try:
        conn.request('GET','/api/exchanges'); reply=conn.getresponse()
        if reply.status!=401: raise RuntimeError('protected trading route did not reject anonymous access')
    finally: conn.close()

def custody(state,runtime,*,fresh):
    from plugins.trade import execution_owner as authority
    from plugins.trade.trade_backend import release_ownership
    if fresh and os.path.lexists(runtime):
        raise RuntimeError('existing backend runtime; refusing first install')
    if fresh and not os.path.lexists(state):
        state.mkdir(mode=0o700,exist_ok=False)
        authority.initialize_legacy(state)
        return
    authority.private_dir(state)
    for file in ('owner.lock','transition.lock','operations.jsonl','owner.json'):
        os.close(authority.open_private(state/file,os.O_RDONLY))
    with authority.file_lock(state/'owner.lock',must_exist=True), authority.file_lock(state/'transition.lock',must_exist=True):
        # A failed first install keeps custody. Only an untouched bootstrap can
        # be reused without a deployment receipt; never reset history or ownership.
        if fresh and ({p.name for p in state.iterdir()} != {'owner.lock','transition.lock','owner.json','operations.jsonl'}
                      or (state/'operations.jsonl').stat().st_size != 0):
            raise RuntimeError('existing non-pristine custody; explicit migration required')
        record=authority.load_owner(state/'owner.json')
        if not record or record['owner']!='legacy': raise RuntimeError('backend incumbent requires deliberate transfer')
        release_ownership(state)


def check_mode(action,health,status):
    allowed={'read-only','acquired','live'} if action=='verify-origins' else {'read-only'}
    if (health['mode'] not in allowed or health['mode']!=status['mode'] or health['ready'] is not True
            or status['live_writes'] is not (status['mode']=='live') or status['journal_fault'] is not False):
        raise RuntimeError('backend health and admin status do not establish required execution mode')


def backend_action(action):
    from plugins.trade import trade_runtime_identity as identity
    if action in ('init-pristine','check-custody'):
        return custody(identity.STATE,identity.RUNTIME,fresh=action=='init-pristine')
    from plugins.trade import backend_admin as admin
    if action=='check-backend-host':
        import socket, subprocess
        from installer import release_namespace
        release_namespace.initial_namespaces()
        with release_namespace.manager_peer(): pass
        left,right=socket.socketpair()
        with left,right:
            # SO_PEERPIDFD is required even for an authenticated frontend read.
            os.close(admin._peer_pidfd(left))
        subprocess.run(['/usr/bin/python3','-ISB','-c',
                        "import sys;sys.path.append('/usr/lib/python3/dist-packages');import dbus"],check=True,timeout=10)
        return
    if action=='backend': return admin.serve(require_light=True)
    from plugins.trade.trade_client import SocketTradeClient
    health=SocketTradeClient(identity.RUNTIME/'trade.sock',identity.RUNTIME/'token',require_ready=True).health()
    status=admin.admin_call({'command':'status'})
    check_mode(action,health,status)
    if action=='quiesce':
        from plugins.trade import execution_owner as authority
        if status['active'] or status['unresolved'] or (authority.load_owner() or {}).get('owner')!='legacy':
            raise RuntimeError('active, unresolved or acquired custody; refusing update')
    if action=='verify-origins':
        reports=admin.admin_call({'command':'origins'})
        if set(reports)!=identity.required_surfaces(identity.MANIFEST.with_name('frontends.json')):
            raise RuntimeError('missing selected frontend evidence')


def main(args):
    if not sys.flags.isolated or Path(sys.prefix)!=ROOT.parent/'product': raise RuntimeError('expected isolated product venv')
    sys.path.insert(0,str(ROOT))
    os.environ['TRADECORE_APEX_SDK_PYTHON']=str(ROOT.parent/'worker/bin/python')
    if len(args)==2 and args[0]=='check-web':
        web_endpoint(args[1])
        from tradecore.web_registration import surface_resources
        return surface_resources(args[1])
    if len(args)==2 and args[0]=='verify-web': return verify_web(args[1])
    if len(args)==1 and args[0] in WEBS: return serve_web(args[0])

    if len(args)==1 and args[0] in ('init-pristine','check-custody','check-backend-host','backend','verify-backend','verify-origins','quiesce'):
        return backend_action(args[0])
    raise ValueError('unknown service action')

if __name__=='__main__': main(sys.argv[1:])
