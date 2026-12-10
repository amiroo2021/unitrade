"""Synthetic manager and origin records; real Unix peer and generation handles."""
import os
import socket
import unittest
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from installer import existing_hermes_peer as peer
from plugins.trade import backend_admin as admin


class AdmissionTest(unittest.TestCase):
    def test_authoritative_backend_never_accepts_caller_policy_or_runtime_paths(self):
        for fields in ({'runtime':Path('/other')},{'manifest_path':Path('/elsewhere')},{'verify':lambda:True}):
            with self.assertRaisesRegex(ValueError,'cannot override'):admin.serve(**fields)

    def test_selected_peer_can_make_read_rpc_but_token_alone_cannot(self):
        import json
        from types import SimpleNamespace
        from plugins.trade.trade_backend import TradeBackend
        with TemporaryDirectory() as tmp:
            root=Path(tmp); backend=TradeBackend(SimpleNamespace(list_exchanges=lambda:['fixture']),root/'state',
                    fence_check=lambda:False)
            admitted=False
            backend.start(write_admission=lambda conn,desk: admitted, restrict_data_peers=True)

            try:
                def call():
                    msg=dict(method='call',desk='perp',name='list_exchanges',token=backend.token_path.read_text())
                    with socket.socket(socket.AF_UNIX) as c:
                        c.connect(str(backend.socket_path)); c.sendall(json.dumps(msg).encode()+b'\n')
                        return json.loads(c.makefile('rb').readline())
                self.assertFalse(call()['ok']); admitted=True
                self.assertEqual(call(),{'ok':True,'result':['fixture']})
                with self.assertRaises(RuntimeError):backend.acquire_execution()
                self.assertEqual(backend.admin_status()['mode'],'read-only')
            finally:backend.stop()

    def binding(self, scope='system'):
        return dict(schema=1,scope=scope,unit='hermes-gateway.service',fragment_sha256='1'*64,
                    executable_sha256='2'*64,plugin_binding_sha256='3'*64)

    def test_explicit_binding_rejects_paths_and_bool_schema(self):
        from installer import existing_hermes_admission as host
        for fields in ({'schema':True},{'unit':'different.service'},{'scope':'root'},{'path':'/tmp/plugin'}):
            with self.assertRaises(ValueError): host.verify_existing_gateway(self.binding()|fields)

    def test_installed_bytes_bound_to_stage_and_seal(self):
        import json
        from types import SimpleNamespace
        from installer import existing_hermes_admission as host
        with TemporaryDirectory() as tmp:
            base=Path(tmp); package=base/'unitrade-gateway'; package.mkdir()
            release=base/'releases'/('a'*40); source=release/'source/installer/existing_gateway_plugin/unitrade_gateway'
            source.mkdir(parents=True); index={}
            for name in ('plugin.yaml','__init__.py','attach.py','runtime.py','contract.py'):
                p=source/name; p.write_text('fixture'); (package/name).write_bytes(p.read_bytes()); (package/name).chmod(0o400)
                index[str(p.relative_to(release))]=[0o600,host.hashfile(p)]
            seal=release/'seal.json';seal.write_text(json.dumps(index)); (base/'adapter').write_text('fixture')
            contract=SimpleNamespace(HOST_FILES={},ADAPTER='adapter',discover=lambda _:dict(supported=True,files={'adapter':'fixture'}))
            record=package/'host-binding.json';record.write_text(json.dumps(dict(schema=1,slug=package.name,
                host=str(base),host_files={'adapter':'fixture'},release=str(release),revision=release.name,seal_sha256=host.hashfile(seal))))
            record.chmod(0o400); package.chmod(0o500)
            binding=self.binding()|{'plugin_binding_sha256':host.hashfile(record)}
            with patch.object(host,'BASE',base),patch.object(host,'_PLUGIN',package):
                host._verify_plugin_files(binding,False,contract)
                with self.assertRaisesRegex(ValueError,'different release'):host._verify_plugin_files(binding,True,contract)
                (package/'attach.py').write_text('changed')
                with self.assertRaisesRegex(ValueError,'differs from sealed'):host._verify_plugin_files(binding,False,contract)

    def test_public_api_binds_observation_to_socket_in_both_scopes(self):
        from installer import existing_hermes_admission as host
        a,b=socket.socketpair()
        with a,b,patch.object(host,'_installed') as check:
            for scope in ('system','user'):
                row=peer.Observation(scope,os.getpid(),'gen','id','/cg','/fragment',())
                with patch.object(host,'_inspect',return_value=row):
                    self.assertEqual(host.verify_existing_gateway(self.binding(scope),conn=b),row)
                    check.assert_called_with(self.binding(scope),False)
                with patch.object(host,'_inspect',return_value=replace(row,pid=1)),self.assertRaises(ValueError):
                    host.verify_existing_gateway(self.binding(scope),conn=b)

    def test_render_candidate_owns_backend_only_and_never_reads_gateway_profile(self):
        from installer import release_manage as m, existing_hermes_admission as host
        from types import SimpleNamespace
        binding = self.binding()
        variant = SimpleNamespace(UNITS={'backend':('system','kam-trade-backend.service')},
            configuration=lambda dest,roles: {'build.json':'{}','frontends.json':'{"roles":["telegram"]}'})
        with (patch.object(host,'verify_existing_gateway'), patch.object(m,'preflight_profile') as profile,
              patch.object(m,'custody_abi',return_value='fixture'), patch.object(m,'unit_bodies',return_value={'backend':'body'})):
            rec=m.render(Path('/fake/release'),['telegram'],variant,existing_binding=binding)
        self.assertEqual(rec['units'],{'backend':'body'})
        self.assertEqual(set(rec['config']),{'build.json','frontends.json','existing-hermes.json'})
        self.assertEqual(rec['existing_hermes'],binding)
        profile.assert_called_once_with('backend')

    def test_bound_gateway_rechecks_origins_and_generation_on_each_write(self):
        from installer import existing_hermes_admission as host
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            policy = root/'frontends.json'; policy.write_text('{"roles":["telegram"]}')
            import json
            manifest = {'revision':'fixture','existing_hermes':self.binding()}
            (root/'build.json').write_text(json.dumps(manifest))
            (root/'existing-hermes.json').write_text(json.dumps(self.binding()))
            (root/'existing-hermes.json').chmod(0o600)
            row = peer.Observation('system', os.getpid(), admin.identity.generation(os.getpid()), 'a'*32,
                                   '/system.slice/hermes-gateway.service', '/etc/systemd/system/hermes-gateway.service', ())
            reports = {s:{'pid':row.pid,'generation':row.generation} for s in host.SURFACES}
            binding = self.binding()
            gate = host.Admission(binding, manifest, root/'build.json', root, 'epoch')
            a,b = socket.socketpair()
            with (a,b, patch.object(host,'verify_existing_gateway',return_value=row) as inspect,
                  patch.object(admin,'verify_migrated',return_value=reports) as origins):
                self.assertFalse(gate.admit(b,'perp'))  # no current registered peer
                self.assertTrue(gate.admit(b,'spot',frontend_only=True))
                self.assertTrue(gate.admit(b,'perp'))
                self.assertTrue(gate.admit(b,'spot'))
                with self.assertRaisesRegex(RuntimeError,'read-only'): gate.fenced()
                self.assertGreaterEqual(origins.call_count,3)
                inspect.return_value=replace(row,invocation_id='b'*32)
                self.assertFalse(gate.admit(b,'perp'))
                inspect.return_value=row
                origins.side_effect=RuntimeError('origins drifted')
                with self.assertRaises(RuntimeError): gate.admit(b,'spot')

    def test_only_exact_selected_group_and_no_child_is_allowed(self):
        from installer import existing_hermes_inventory as inventory
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            group = root/'system.slice/hermes-gateway.service'
            group.mkdir(parents=True)
            (group/'cgroup.procs').write_text('42\n')
            row = peer.Observation('system',42,'g','i','/system.slice/hermes-gateway.service','/f',())
            inventory.check_groups(root,[group],row,50)
            for other in (root/'other.slice'/group.name,group/'child.scope'):
                other.mkdir(parents=True)
                (other/'cgroup.events').write_text('populated 1\n')
                with self.assertRaises(ValueError): inventory.check_groups(root,[group,other],row,50)
            (group/'cgroup.procs').write_text('42\n43\n')
            with self.assertRaises(ValueError): inventory.check_groups(root,[group],row,50)
