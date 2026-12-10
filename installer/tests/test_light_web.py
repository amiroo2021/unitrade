"""Real wheel ASGI routing. Only manager observations and exchange desks are fixtures."""
import hashlib, importlib, json, os, shutil, subprocess
from contextlib import ExitStack, nullcontext
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[2]
PRODUCT=json.loads((ROOT/'RELEASE.json').read_text())['product']

class EmptyDesk:
    def __init__(self): self.reads=0;self.writes=0
    def list_exchanges(self): self.reads+=1;return []
    def execute(self,*args): self.writes+=1;raise AssertionError('unexpected venue dispatch')

class RealWeb(TestCase):
    def check_role(self,role):
        from starlette.testclient import TestClient
        from installer.light_runtime import web_endpoint
        with TemporaryDirectory() as d,ExitStack() as stack:
            root=Path(d);profile=root/'profile';profile.mkdir();(profile/'.env').write_text('WEB_PASSWORD=test-me\nWEB_SESSION_SECRET=session-test-key\n')
            stack.enter_context(patch.dict(os.environ,{'HERMES_HOME':str(profile)},clear=True))
            venue=EmptyDesk();self.assertEqual(web_endpoint(role),('0.0.0.0',9001 if role=='webtrade' else 9009))
            client,guard=socket_fixture(root,role,venue,stack)
            module=importlib.import_module('plugins.trade.'+role+'.app')
            from plugins.trade.frontend_binding import LazyFrontend
            stack.enter_context(patch.object(module,'_default_app',LazyFrontend(module._serving_app)))
            with TestClient(module.app) as web:
                self.assertEqual(web.get('/api/exchanges').status_code,401)
                self.assertTrue(web.post('/login',data={'password':'test-me'},follow_redirects=False).cookies)
                response=web.get('/api/exchanges');self.assertEqual((response.status_code,response.json()['exchanges']),(200,[]))
                self.assertGreater(venue.reads,0)
                cookie='webtrade_csrf' if role=='webtrade' else 'webtrade2_csrf'
                response=web.post('/api/trade/execute',json={'preview_id':'never-issued'},headers={'X-CSRF-Token':web.cookies.get(cookie,'')})
                self.assertFalse(response.json().get('success'));self.assertEqual(venue.writes,0)
                if PRODUCT=='unitrade':
                    self.assertIn(role,guard.peers)
                    self.assertEqual(client.health()['mode'],'read-only')
                    from plugins.trade.confirmation import apply_confirmation
                    req={'desk':'perp','operation':'new_order','exchange':'mexc','account':'fixture','symbol':'BTC','operation_id':'isolated-fixture','side':'buy','price':'1','volume':'1','order_type':'limit'}
                    client.register_preview(req)
                    from plugins.trade.confirmation import ReadOnlyRefusal
                    self.assertIsInstance(client.execute(apply_confirmation(req)),ReadOnlyRefusal)
                    self.assertEqual(venue.writes,0)
                    (guard.runtime/f'{role}.{os.getpid()}.origins.json').unlink()
                    with self.assertRaises(RuntimeError):client.list_exchanges()
                    self.assertEqual(venue.writes,0)

    def test_webtrade_serving_routes(self): self.check_role('webtrade')
    def test_webtrade2_serving_routes(self): self.check_role('webtrade2')

def socket_fixture(root,role,venue,stack):
    from plugins.trade import backend_admin as admin, execution_owner as owner,trade_runtime_identity as identity
    from plugins.trade import tradedesk,spotdesk,trade_backend,trade_client
    from installer import light_admission as admission
    # Create a real source revision (also works before a working-tree fix is committed).
    repo=root/'repo';repo.mkdir();shutil.copytree(ROOT/'plugins/trade',repo/'plugins/trade',ignore=shutil.ignore_patterns('__pycache__'))
    (repo/'installer').mkdir()
    for name in ('frontend-origin-v2.json','tradecore-pilot.lock','tradecore-origin.json'):shutil.copyfile(ROOT/'installer'/name,repo/'installer'/name)
    def git(*args):return subprocess.check_output(['git','-C',str(repo),*args],stderr=subprocess.DEVNULL,text=True).strip()
    git('init','-q');git('add','.');git('-c','user.email=fixture@example.invalid','-c','user.name=Fixture','commit','-qm','isolated')
    cfg=root/'cfg';cfg.mkdir(mode=0o700);state=root/'state';run=root/'run';manifest_path=cfg/'build.json'
    for mod,key,value in ((identity,'RUNTIME',run),(identity,'STATE',state),(identity,'MANIFEST',manifest_path),(owner,'STATE_DIR',state),(owner,'RUNTIME_DIR',run)):
        stack.enter_context(patch.object(mod,key,value))
    manifest=identity.make_manifest(repo,git('rev-parse','HEAD'),ROOT)
    names={'backend':'kam-trade-backend.service',role:'kam-socket-'+role+'.service'}
    manifest['light_runtime']={'units':{r:{'scope':'system','name':n} for r,n in names.items()}}
    manifest_path.write_text(json.dumps(manifest));(cfg/'frontends.json').write_text(json.dumps({'roles':[role]}))
    owner.initialize_legacy(state); epoch='"fixture"';surfaces=frozenset({'backend',role})
    guard=admission.Admission(manifest,manifest_path,run,epoch,surfaces)
    backend=trade_backend.TradeBackend(venue,state,runtime_dir=run)
    backend.start(write_admission=guard.admit,restrict_data_peers=True);stack.callback(backend.stop)
    (run/'epoch').write_text(epoch)
    for key,val in [('TRADE_BACKEND_SOCKET',str(backend.socket_path)),('TRADE_BACKEND_TOKEN',str(backend.token_path))]:os.environ[key]=val
    groups={r:'/system.slice/'+name for r,name in names.items()}; pid=os.getpid()
    current=admission.Process(pid,identity.generation(pid),groups[role],'a'*32)
    # No real systemd, no positive origin stub: the PID on the real socket and
    # complete product + wheel + registered handler reports remain mandatory.
    stack.enter_context(patch.object(admission.peer,'_group',return_value=groups[role]))
    stack.enter_context(patch.object(admission,'observe',return_value=current))
    stack.enter_context(patch.object(admission.ns,'initial_namespaces'))
    stack.enter_context(patch.object(admission.ns,'manager_peer',return_value=nullcontext()))
    stack.enter_context(patch.object(admission.ns,'manager'))
    identity.record('backend',manifest_path,run,epoch=epoch)
    return trade_client.SocketTradeClient(backend.socket_path,backend.token_path),guard
