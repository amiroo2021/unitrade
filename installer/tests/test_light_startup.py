"""Backend-first inventory, with systemd data and cgroup files confined to a fixture."""
from contextlib import nullcontext, ExitStack
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch, Mock
import json, os
from installer import light_inventory as inv, light_admission as adm

class Startup(TestCase):
    def test_backend_first_scan_and_writer_refusal(self):
        with TemporaryDirectory() as d, ExitStack() as env:
            root=Path(d); unit='kam-trade-backend.service'; gateway='hermes-gateway.service'; cg='/system.slice/'+unit
            units={k:{'name':n,'scope':'system'} for k,n in [('backend',unit),('telegram',gateway)]}
            manifest=root/'build.json'; manifest.write_text(json.dumps({'light_runtime':{'units':units}}))
            group=root/cg[1:];group.mkdir(parents=True);(group/'cgroup.procs').write_text(str(os.getppid()))
            inactive=root/'system.slice'/gateway;inactive.mkdir();(inactive/'cgroup.events').write_text('populated 0')
            def props(scope,name,*keys):
                # Stopped frontend can be failed/failed, not just inactive/dead.
                row=dict(Id=name,LoadState='loaded',ActiveState='failed',SubState='failed',MainPID='0') if name==gateway else dict(Id=unit,LoadState='loaded',MainPID=str(os.getppid()),ControlGroup=cg,InvocationID='a'*32)
                return {k:row[k] for k in keys}
            for obj,attr,value in [(inv.ns,'initial_namespaces',lambda:None),(inv.identity,'MANIFEST',manifest),
                    (inv,'trusted',lambda p:p),(inv.peer,'_group',lambda p:cg),(inv.peer,'_manager',lambda *a:nullcontext(object())),
                    (inv.old,'NAMES',set()),(inv.old,'user_manager_absent',lambda c:True),(inv,'standalone',lambda *a:None),
                    (inv.admin,'CGROUP_ROOT',root),(inv.admin,'_cgroup_tree',lambda *a:[group,inactive]),
                    (adm,'properties',props),(inv,'properties',props)]:env.enter_context(patch.object(obj,attr,value))
            # Confine the standalone scanner to the fixture, not host processes.
            with patch.object(inv,'Path',side_effect=lambda p:root/'proc' if p=='/proc' else Path(p)):
                (root/'proc').mkdir();inv.inspect(False)
                (inactive/'cgroup.events').write_text('populated 1')
                with self.assertRaisesRegex(RuntimeError,'competing writer cgroup'): inv.inspect(False)
            with patch.object(adm.peer,'_group',return_value='/other.slice'):
                with self.assertRaisesRegex(RuntimeError,'system/.*process cgroup: expected .*observed .*other.slice'):
                    adm.observe(units['backend'],boot=True)

    def test_exited_backend_is_not_probed(self):
        from installer.install_trade import backend_ready
        manager=Mock();manager.show.return_value={'ActiveState':'failed','SubState':'failed'};probe=Mock()
        with self.assertRaisesRegex(RuntimeError,'failed/failed; see journalctl'): backend_ready(manager,probe)
        probe.assert_not_called();manager.show.assert_called_once()
