"""Public socket admission. No system services, exchange or production custody."""
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch, Mock
import json, os, socket

from installer import light_admission as adm

class Startup(TestCase):
    def test_backend_first_and_genuine_selected_socket(self):
        with TemporaryDirectory() as d:
            root=Path(d); pid=os.getpid(); name='kam-socket-webtrade.service'
            units={r:{'name':n,'scope':'system'} for r,n in [('backend','kam-trade-backend.service'),('webtrade',name)]}
            manifest={'light_runtime':{'units':units},'revision':'a'*40}
            path=root/'build.json'; path.write_text(json.dumps(manifest)); (root/'frontends.json').write_text('{"roles":["webtrade"]}')
            guard=adm.Admission(manifest,path,root,'epoch',{'backend','webtrade'})
            # Fixture service manager, real SO_PEERCRED and real process start ticks.
            def props(scope,unit,*keys):
                self.assertEqual(scope,'system');self.assertEqual(keys,('MainPID',))
                return {'MainPID':str(pid)}
            with patch.object(adm,'properties',props):
                guard.startup(); (root/'epoch').write_text('epoch')
                with self.assertRaisesRegex(RuntimeError,'waiting'):guard.ready()

                left,right=socket.socketpair()
                with left,right,patch('plugins.trade.backend_admin._peer_cgroup',return_value='0::/custom.slice/'+name):
                    self.assertFalse(guard.admit(left,'perp'))
                    self.assertTrue(guard.admit(left,'perp',frontend_only=True))
                    self.assertTrue(guard.admit(left,'perp')); self.assertFalse(guard.admit(left,'spot'))
                    self.assertEqual(guard.ready()['webtrade']['pid'],pid)
                    with patch.object(guard,'pid',side_effect=[pid,0]): self.assertFalse(guard.admit(left,'perp'))
                    with patch.object(adm,'properties',return_value={'MainPID':'0'}): self.assertFalse(guard.admit(left,'perp'))
                    (root/'epoch').write_text('replacement');self.assertFalse(guard.admit(left,'perp'))

    def test_exited_backend_is_not_probed(self):
        from installer.install_trade import backend_ready
        manager=Mock();manager.show.return_value={'ActiveState':'failed','SubState':'failed'};probe=Mock()
        with self.assertRaisesRegex(RuntimeError,'failed/failed; see journalctl'): backend_ready(manager,probe)
        probe.assert_not_called();manager.show.assert_called_once()

    def test_reused_gateway_name_does_not_exempt_unobserved_direct_writer(self):
        # Unlike a socket-only web unit, this same service may still run an older direct plugin.
        units={'telegram':{'scope':'system','name':adm.NAMES['telegram']},
               'backend':{'scope':'system','name':adm.NAMES['backend']}}
        def show(scope,names,keys):
            if names==['user@0.service']: return [{k:{'ActiveState':'inactive','MainPID':'0','ControlGroup':''}[k] for k in keys}]
            if names==[adm.NAMES['telegram']]:return [{k:{'MainPID':str(os.getpid()),'ActiveState':'active','ControlGroup':'/custom/hermes-gateway.service'}[k] for k in keys}]
            return [dict(Id=n,LoadState='not-found',UnitFileState='',ActiveState='inactive',MainPID='0',ControlGroup='') for n in names]
        with patch.object(adm,'_show',show),self.assertRaisesRegex(RuntimeError,'unobserved.*gateway'):
            adm.check_named_writers(units,{})
