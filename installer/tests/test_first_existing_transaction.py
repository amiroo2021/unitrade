"""Exercise the fresh transaction; replace service operations, never operate on the host."""
from contextlib import contextmanager, ExitStack, nullcontext
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
from unittest import TestCase, mock

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT), str(ROOT/'installer')]
import release_manage as m
from installer import existing_gateway_activation as activation
import host_capabilities as caps

class Fresh(TestCase):
    def attempt(self, decline):
        with tempfile.TemporaryDirectory() as tmp, ExitStack() as s:
            root=Path(tmp); cfg=root/'cfg'; unit=root/'backend.service'; seen=[]; selected=dict(scope='system',unit='hermes-gateway.service',home=str(root/'home'),fragment_sha256='f'*64,executable_sha256='e'*64)
            state=root/'journal'; state.write_bytes(b'preserve history')
            for key,name in [('BASE','.'),('ACTIVE','active'),('PENDING','pending'),('HISTORY','previous'),('EPOCH','epoch'),('CFG','cfg')]: s.enter_context(mock.patch.object(m,key,root/name))
            def restart():
                self.assertTrue(m.ACTIVE.exists()); self.assertFalse(m.EPOCH.exists()); seen.append('restart approval')
                if decline: raise ValueError('operator declined')
            @contextmanager
            def register(*args):
                seen.append('register'); self.assertFalse(unit.exists()); yield SimpleNamespace(binding=selected,restart_confirmed=restart)
            s.enter_context(mock.patch.object(activation,'registered_gateway',register)); s.enter_context(mock.patch.object(caps,'enrollment',return_value=selected))
            for name,obj in dict(unitpath=lambda _:unit,check=lambda *a,**k:None,render=lambda *a,**k:{'rev':'fake'},files=lambda *a:{unit:'owned unit',cfg/'build.json':'readonly'},run=lambda *a:None,ctl=lambda u,cmd:seen.append(cmd),backend_generation=lambda u:(8,'inv'),await_existing=lambda *a,origins:seen.append('origins' if origins else 'read-only'),restore_first_backend=lambda *a:seen.append('restore')).items(): s.enter_context(mock.patch.object(m,name,obj))
            v=SimpleNamespace(UNITS={'backend':('system','backend.service')},initialize=lambda:None,authority=nullcontext)
            if decline:
                with self.assertRaisesRegex(ValueError,'operator declined'): m.first_existing(root,v,selected)
                self.assertEqual(seen,['register','start','read-only','restart approval','restore']); self.assertFalse(unit.exists()); self.assertFalse(m.ACTIVE.exists());self.assertFalse(m.EPOCH.exists())
            else:
                m.first_existing(root,v,selected)
                self.assertEqual(seen,['register','start','read-only','restart approval','origins','enable','origins']); self.assertTrue(m.EPOCH.exists())
            self.assertFalse((root/'first-install.json').exists()); self.assertEqual(state.read_bytes(),b'preserve history')
    def test_first_registration_then_readonly_then_restart(self): self.attempt(False)
    def test_refused_restart_unwinds_only_new_files(self): self.attempt(True)
