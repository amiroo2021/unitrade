"""Disposable custody and real loopback Unix protocol; never dispatch a venue."""
from contextlib import ExitStack
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
import os, socket
from unittest.mock import patch

class Custody(TestCase):
    def test_normal_transition_cannot_recreate_missing_lock(self):
        from plugins.trade import execution_owner as owner
        with TemporaryDirectory() as d:
            state=Path(d)/'state';owner.initialize_legacy(state)
            lock=state/'transition.lock';lock.unlink()
            with self.assertRaises(FileNotFoundError), owner.transition(state/'owner.json'): pass
            self.assertFalse(lock.exists())

    def test_public_offline_receipt_never_starts_private_layout(self):
        from plugins.trade import backend_admin as admin,execution_owner as owner
        with TemporaryDirectory() as d:
            root=Path(d);state=root/'state';record=owner.initialize_legacy(state)
            manifest=root/'build.json';manifest.write_text('{"light_runtime":{}}')
            with patch.multiple(admin.identity,STATE=state,MANIFEST=manifest),patch.object(admin,'verify_stopped',side_effect=AssertionError('private manager probe')):
                self.assertEqual(admin.restore_legacy(record['generation'],state=state)['mode'],'legacy')
                with self.assertRaisesRegex(RuntimeError,'not restore'):admin.restore_legacy(record['generation'],state=state,restore=True)
                with self.assertRaisesRegex(RuntimeError,'generation'):admin.restore_legacy('not-current',state=state)

    def test_direct_writer_and_backend_hold_incompatible_permanent_locks(self):
        from plugins.trade import execution_owner as owner
        from plugins.trade.trade_backend import TradeBackend
        with TemporaryDirectory() as d:
            root=Path(d); state=root/'state'; owner.initialize_legacy(state)
            backend=TradeBackend(None,state,runtime_dir=root/'run')
            with patch.object(owner,'STATE_DIR',state),owner.desk_gate({'operation':'new_order'}) as denied:
                self.assertIsNone(denied)
                with self.assertRaisesRegex(RuntimeError,'another backend or legacy'):backend.start(require_custody=True)
                self.assertFalse((root/'run/token').exists());self.assertFalse((root/'run/trade.sock').exists())
            backend.start(require_custody=True)
            try:
                with patch.object(owner,'STATE_DIR',state),owner.desk_gate({'operation':'new_order'}) as denied:
                    self.assertIsNotNone(denied)
            finally:backend.stop()

    def test_offline_init_does_not_reinitialize_old_or_missing_history(self):
        from installer.light_runtime import custody
        from plugins.trade import execution_owner as owner
        with TemporaryDirectory() as d:
            state,run=Path(d)/'state',Path(d)/'run'
            custody(state,run,fresh=True)
            first=(state/'owner.json').read_bytes()
            custody(state,run,fresh=False)
            custody(state,run,fresh=True)  # empty initialized custody from failed first install
            self.assertEqual((state/'owner.json').read_bytes(),first)
            with (state/'operations.jsonl').open('ab') as log: log.write(b'nonempty\n')
            with self.assertRaisesRegex(RuntimeError,'non-pristine'): custody(state,run,fresh=True)
            self.assertEqual((state/'operations.jsonl').read_bytes(),b'nonempty\n')
            with owner.file_lock(state/'owner.lock'), self.assertRaises(RuntimeError): custody(state,run,fresh=False)
            (state/'operations.jsonl').unlink()
            with self.assertRaises((RuntimeError,FileNotFoundError)): custody(state,run,fresh=False)
            self.assertFalse((state/'operations.jsonl').exists()); self.assertEqual((state/'owner.json').read_bytes(),first)

    def test_real_socket_refuses_unregistered_pid_even_with_authentic_token(self):
        from installer.light_admission import Admission
        from plugins.trade.trade_backend import TradeBackend
        from plugins.trade.trade_client import SocketTradeClient
        class NoVenue:
            def list_exchanges(self): raise AssertionError('unregistered call dispatched')
        with TemporaryDirectory() as d:
            root=Path(d); backend=TradeBackend(NoVenue(),root/'state',runtime_dir=root/'run')
            guard=Admission({'light_runtime':{'units':{}},'root':str(root)},root/'build.json',root/'run','epoch',frozenset({'backend'}))
            backend.start(write_admission=guard.admit,restrict_data_peers=True)
            try:
                client=SocketTradeClient(backend.socket_path,backend.token_path)
                self.assertEqual(client.health()['mode'],'read-only')
                self.assertFalse(client._roundtrip({'method':'health','token':'bad'})['ok'])
                with self.assertRaises(RuntimeError): client.list_exchanges()
                with self.assertRaises(RuntimeError): client.check_frontend_origin()
                with self.assertRaises(RuntimeError): TradeBackend(NoVenue(),backend.root,runtime_dir=backend.runtime_dir).start()
                self.assertEqual(backend.journal_path.read_bytes(),b'')
            finally: backend.stop()

    def test_light_manifest_rejects_injected_backend_before_start(self):
        from plugins.trade import backend_admin
        from threading import Event
        from unittest.mock import Mock
        stop=Event();stop.set()
        with TemporaryDirectory() as d:
            root=Path(d);cfg=root/'cfg';cfg.mkdir(mode=0o700);manifest=cfg/'build.json';manifest.write_text('{"light_runtime":{}}')
            backend=Mock(root=root/'state',runtime_dir=root/'run')
            with self.assertRaisesRegex(RuntimeError,'lightweight.*canonical'):
                backend_admin.serve(backend=backend,runtime=root/'run',manifest_path=manifest,stop=stop)
            backend.start.assert_not_called()

    def test_unselected_writer_cannot_be_whitelisted_by_matching_basename(self):
        from installer import light_admission as adm
        units={'backend':{'scope':'system','name':'kam-trade-backend.service'},
               'webtrade':{'scope':'system','name':'kam-socket-webtrade.service'}}
        def rows(scope,names,keys):
            if names==['user@0.service']: return [{'ActiveState':'active'}]
            return [dict(Id=n,LoadState='not-found',UnitFileState='',ActiveState='inactive',ControlGroup='',
                         MainPID='123' if n=='kam-socket-webtrade.service' else '0') for n in names]
        with patch.object(adm,'_show',rows),self.assertRaisesRegex(RuntimeError,'user/kam-socket-webtrade'):
            adm.check_named_writers(units,{})

    def test_pending_install_never_qualifies_for_live_enable(self):
        from installer.light_admission import committed
        import json
        with TemporaryDirectory() as d:
            base=Path(d); rev='a'*40;source=base/'releases'/rev/'source';source.mkdir(parents=True)
            (base/'current').symlink_to(source.parent); record={'product':'unitrade','pending':True,'revision':rev,'deployment':'1'*32,'roles':['webtrade']}
            (base/'installed.json').write_text(json.dumps(record)); manifest={'root':str(source),'revision':rev,'light_runtime':{'units':{'backend':{},'webtrade':{}}}}
            with self.assertRaises(RuntimeError):committed(manifest,base)
            record['pending']=False;(base/'installed.json').write_text(json.dumps(record));self.assertEqual(committed(manifest,base),'1'*32)

    def test_real_authenticated_read_and_confirmed_write_refusal(self):
        import struct
        from plugins.trade.trade_backend import TradeBackend
        from plugins.trade.trade_client import SocketTradeClient
        from plugins.trade.confirmation import ReadOnlyRefusal,apply_confirmation
        class FixtureDesk:
            def list_exchanges(self): return ['isolated-desk']
            def execute(self,*args): raise AssertionError('venue write attempted')
        # Protocol/engine test, not a claim of registered frontend authority.
        # This fixture never approves any frontend origin, fence, or live write.
        def read_peer(conn,desk,**kwargs):
            pid,uid,_=struct.unpack('3i',conn.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))
            return (pid,uid)==(os.getpid(),os.geteuid()) and desk=='perp' and not kwargs
        with TemporaryDirectory() as d:
            root=Path(d); backend=TradeBackend(FixtureDesk(),root/'state',runtime_dir=root/'run')
            backend.start(write_admission=read_peer,restrict_data_peers=True)
            try:
                client=SocketTradeClient(backend.socket_path,backend.token_path)
                self.assertEqual(client.list_exchanges(),['isolated-desk'])
                with self.assertRaises(RuntimeError):client.check_frontend_origin()
                req={'desk':'perp','operation':'new_order','exchange':'mexc','account':'fixture','symbol':'BTC','operation_id':'fixture-1','side':'buy','price':'1','volume':'1','order_type':'limit'}
                self.assertEqual(client.register_preview(req),'fixture-1')
                with self.assertRaisesRegex(RuntimeError,'conflict'):client.register_preview(dict(req,volume='2'))
                self.assertIsInstance(client.execute(apply_confirmation(req)),ReadOnlyRefusal)
                self.assertEqual(client.status('fixture-1')['state'],'preview')
                self.assertEqual(len(backend.journal_path.read_bytes().splitlines()),1)
            finally: backend.stop()

    def test_managed_reboot_never_recreates_lost_custody_lock_or_owner(self):
        from plugins.trade import execution_owner as authority
        from plugins.trade.trade_backend import TradeBackend
        for missing in ('owner.lock','transition.lock','owner.json','operations.jsonl'):
            with self.subTest(missing=missing),TemporaryDirectory() as d:
                root=Path(d); state=root/'state'; authority.initialize_legacy(state)
                (state/missing).unlink();engine=TradeBackend(None,state,runtime_dir=root/'run')
                with self.assertRaises((FileNotFoundError, RuntimeError)):
                    engine.start(require_custody=True,restrict_data_peers=True,write_admission=lambda *a,**k:False)
                self.assertFalse((state/missing).exists());self.assertFalse((root/'run/trade.sock').exists())

    def test_managed_startup_requires_no_writer_grant_and_preserves_generation(self):
        from plugins.trade import execution_owner as authority
        from plugins.trade.trade_backend import TradeBackend
        from plugins.trade.trade_client import SocketTradeClient
        with TemporaryDirectory() as d:
            root=Path(d);state=root/'state';record=authority.initialize_legacy(state)
            for _ in range(2):
                engine=TradeBackend(None,state,runtime_dir=root/'run')
                engine.start(require_custody=True,restrict_data_peers=True,write_admission=lambda *a,**k:False)
                try:
                    self.assertEqual(SocketTradeClient(engine.socket_path,engine.token_path).health()['mode'],'read-only')
                    self.assertEqual(authority.load_owner(engine.owner_file),record)
                    self.assertEqual(engine.journal_path.read_bytes(),b'')
                finally:engine.stop()

    def test_verify_committed_live_is_read_only_observation_but_never_cold_ready(self):
        from installer.light_runtime import check_mode
        status=dict(mode='live',live_writes=True,journal_fault=False)
        check_mode('verify-origins',{'mode':'live','ready':True},status)
        with self.assertRaises(RuntimeError):check_mode('verify-backend',{'mode':'live','ready':True},status)
        with self.assertRaises(RuntimeError):check_mode('verify-origins',{'mode':'read-only','ready':True},status)
