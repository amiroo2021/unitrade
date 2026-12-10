"""Exercise the actual light ASGI composition and backend socket without exchange access."""
import json, os
from contextlib import ExitStack
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch


class EmptyDesk:
    def __init__(self): self.reads=0;self.writes=0
    def list_exchanges(self): self.reads+=1;return []
    def execute(self,*args): self.writes+=1;raise AssertionError('unexpected venue dispatch')


class RealWeb(TestCase):
    def check_role(self,role):
        from starlette.testclient import TestClient
        from installer import light_admission, light_runtime
        from plugins.trade import execution_owner as owner, trade_runtime_identity as identity
        from plugins.trade.trade_backend import TradeBackend
        with TemporaryDirectory() as d,ExitStack() as stack:
            root=Path(d);profile=root/'profile';profile.mkdir()
            env=b'WEB_PASSWORD=test-me\nWEB_SESSION_SECRET=session-test-key\n'; (profile/'.env').write_bytes(env)
            stack.enter_context(patch.dict(os.environ,{'HERMES_HOME':str(profile)},clear=True))
            self.assertEqual(light_runtime.web_endpoint(role),('0.0.0.0',9001 if role=='webtrade' else 9009))

            run=root/'run';state=root/'state'; venue=EmptyDesk()
            for mod,key,value in ((identity,'RUNTIME',run),(owner,'STATE_DIR',state),(owner,'RUNTIME_DIR',run)):
                stack.enter_context(patch.object(mod,key,value))
            owner.initialize_legacy(state)
            backend=TradeBackend(venue,state,runtime_dir=run)
            units={r:{'name':light_admission.NAMES[r],'scope':'system'} for r in ('backend',role)}
            manifest={'root':str(root),'revision':'b'*40,'light_runtime':{'units':units}}
            path=root/'build.json';path.write_text(json.dumps(manifest))
            (root/'frontends.json').write_text(json.dumps({'roles':[role]}))
            guard=light_admission.Admission(manifest,path,run,'fixture',{'backend',role})
            # Real token, peer PID, generation, policy and serving registration. Only service manager data is supplied.
            stack.enter_context(patch.object(light_admission,'properties',return_value={'MainPID':str(os.getpid())}))
            groups=stack.enter_context(patch.object(light_admission.admin,'service_groups',return_value={units[role]['name']}))
            stack.enter_context(patch.object(light_admission,'trusted',side_effect=lambda p:p))  # temporary test tree
            backend.start(write_admission=guard.admit,restrict_data_peers=True);stack.callback(backend.stop)
            (run/'epoch').write_text('fixture')
            app=light_runtime.web_app(role)
            with self.assertRaisesRegex(RuntimeError,'registration'): guard.ready()
            with TestClient(app) as web:
                self.assertEqual(guard.ready()[role]['pid'],os.getpid())
                self.assertEqual(web.get('/api/exchanges').status_code,401)
                self.assertTrue(web.post('/login',data={'password':'test-me'},follow_redirects=False).cookies)
                response=web.get('/api/exchanges');self.assertEqual((response.status_code,response.json()['exchanges']),(200,[]))
                self.assertGreater(venue.reads,0)
                cookie='webtrade_csrf' if role=='webtrade' else 'webtrade2_csrf'
                response=web.post('/api/trade/execute',json={'preview_id':'never-issued'},headers={'X-CSRF-Token':web.cookies.get(cookie,'')})
                self.assertFalse(response.json().get('success'));self.assertEqual(venue.writes,0)
                from plugins.trade.trade_client import SocketTradeClient
                from plugins.trade.confirmation import apply_confirmation, ReadOnlyRefusal
                client=SocketTradeClient(backend.socket_path,backend.token_path)
                req={'desk':'perp','operation':'new_order','exchange':'mexc','account':'fixture','symbol':'BTC','operation_id':'isolated-fixture','side':'buy','price':'1','volume':'1','order_type':'limit'}
                client.register_preview(req)
                self.assertIsInstance(client.execute(apply_confirmation(req)),ReadOnlyRefusal)
                self.assertEqual(venue.writes,0)
            groups.return_value=set()
            with self.assertRaises(RuntimeError): client.list_exchanges()
            with self.assertRaisesRegex(RuntimeError,'refused'),TestClient(light_runtime.web_app(role)):
                self.fail('refused startup must not serve')
            self.assertEqual((profile/'.env').read_bytes(),env)

    def test_webtrade_serving_routes(self): self.check_role('webtrade')
    def test_webtrade2_serving_routes(self): self.check_role('webtrade2')
