"""Two real backend processes, real AF_UNIX clients, fixture manager and inert desk."""
import json
import multiprocessing
import os
from pathlib import Path
import socket
import subprocess
import sys
import time
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from installer import light_admission as adm
from plugins.trade import backend_admin as admin, execution_owner as owner, trade_runtime_identity as ident
from plugins.trade.confirmation import apply_confirmation, ReadOnlyRefusal
from plugins.trade.trade_client import SocketTradeClient


class FixtureDesk:
    def __init__(self, root): self.root=root
    def list_exchanges(self): return ['fixture']
    def execute(self,request):
        from plugins.trade.canonical import CanonicalResponse
        with (self.root/'dispatch').open('a') as log: log.write(request['operation']+'\n')
        return CanonicalResponse(True,request['operation'],request['exchange'],request['account'])


def service(root, frontend, stop):
    from plugins.trade import tradedesk,spotdesk
    cfg=root/'cfg/build.json';run=root/'run';state=root/'state'
    def show(scope,names,keys):
        if keys==('MainPID',):
            pids={adm.NAMES['backend']:os.getpid(),adm.NAMES['webtrade']:frontend}
            return [{'MainPID':str(pids.get(names[0],0))}]
        if names==['user@0.service']: return [{'ActiveState':'inactive','MainPID':'0','ControlGroup':''}]
        return [dict(Id=n,LoadState='not-found',UnitFileState='',ActiveState='inactive',MainPID='0',ControlGroup='') for n in names]
    def cgroup(pid):
        if pid==frontend:return '0::/example.slice/kam-socket-webtrade.service'
        return '0::/example.slice/kam-socket-webtrade.service/worker' if (root/'child').exists() else '0::/user.slice/session-1.scope'
    commit=adm.committed
    with (patch.multiple(ident,STATE=state,RUNTIME=run,MANIFEST=cfg),patch.multiple(owner,STATE_DIR=state,RUNTIME_DIR=run),
          patch.object(adm,'_show',show),patch.object(adm,'committed',lambda m:commit(m,root)),
          patch.object(admin,'_peer_cgroup',cgroup),patch.object(tradedesk,'get_tradedesk',return_value=FixtureDesk(root)),
          patch.object(spotdesk,'get_spotdesk',return_value=FixtureDesk(root))):
        admin.serve(runtime=run,manifest_path=cfg,stop=stop,require_light=True)


class Operator(TestCase):
    def test_other_uid_cannot_use_either_plane(self):
        # Abstract fixture listener allows connecting without weakening a private directory.
        address='\0unitrade-fixture-'+os.urandom(12).hex()
        child='import os,socket,sys;os.setgroups([]);os.setgid(65534);os.setuid(65534);s=socket.socket(socket.AF_UNIX);s.connect(bytes.fromhex(sys.argv[1]));s.recv(1)'
        with socket.socket(socket.AF_UNIX) as server:
            server.bind(address);server.listen(1);server.settimeout(3)
            with subprocess.Popen([sys.executable,'-ISB','-c',child,address.encode().hex()]) as p:
                conn,_=server.accept()
                with conn:
                    with self.assertRaisesRegex(PermissionError,'root'):admin.operator_identity(conn)
                    guard=adm.Admission({'light_runtime':{'units':{}}},None,None,None,set())
                    self.assertFalse(guard.admit(conn,'perp',frontend_only=True))
                self.assertEqual(p.wait(3),0)

    def test_independent_operator_and_current_frontend_through_restart(self):
        ctx=multiprocessing.get_context('fork')
        with TemporaryDirectory() as d:
            root=Path(d);state=root/'state';run=root/'run';rev='b'*40
            cfg=root/'cfg';cfg.mkdir(mode=0o700);release=root/'releases'/rev;release.mkdir(parents=True)
            (release/'source').symlink_to(Path(__file__).resolve().parents[2]); (root/'current').symlink_to(release)
            roles=['webtrade','webtrade2']; units={r:{'scope':'system','name':adm.NAMES[r]} for r in ['backend',*roles]}
            (cfg/'build.json').write_text(json.dumps(dict(light_runtime={'units':units},root=str(release/'source'),revision=rev)))
            (cfg/'frontends.json').write_text(json.dumps(dict(roles=roles)))
            (root/'installed.json').write_text(json.dumps(dict(roles=roles,product='unitrade',pending=False,revision=rev,deployment='a'*32)))
            owner.initialize_legacy(state);journal=state/'operations.jsonl';lock_inode=(state/'owner.lock').stat().st_ino
            client=SocketTradeClient(run/'trade.sock',run/'token')
            # Independent CLI process: no token or data client. Also used in fixture child cgroup.
            def operator(command,affirm=False):
                payload=json.dumps(dict(command=command,confirm_writers_fenced=affirm))
                code='import socket,sys; s=socket.socket(socket.AF_UNIX);s.connect(sys.argv[1]);s.sendall((sys.argv[2]+"\\n").encode());print(s.makefile().readline())'
                response=json.loads(subprocess.check_output([sys.executable,'-ISB','-c',code,str(run/'admin.sock'),payload],timeout=10))
                if not response['ok']:raise RuntimeError(response['error'])
                return response['result']
            for index in range(2):
                stop=ctx.Event(); p=ctx.Process(target=service,args=(root,os.getpid(),stop)); p.start()
                try:
                    deadline=time.monotonic()+10
                    while not (run/'admin.sock').exists() and p.is_alive() and time.monotonic()<deadline: time.sleep(.01)
                    self.assertEqual(operator('status')['mode'],'read-only')
                    self.assertEqual((state/'owner.lock').stat().st_ino,lock_inode)
                    with self.assertRaises(RuntimeError):client.list_exchanges()
                    with self.assertRaisesRegex(RuntimeError,'waiting'):operator('origins')
                    with self.assertRaisesRegex(RuntimeError,'not an operator'):admin.admin_call({'command':'drain'},run)
                    (root/'child').touch()
                    with self.assertRaisesRegex(RuntimeError,'not an operator'):operator('acquire',True)
                    (root/'child').unlink()
                    if index:
                        self.assertNotEqual((run/'epoch').read_bytes(),epoch);self.assertNotEqual(client.token,token)
                        self.assertFalse(client._roundtrip({'method':'health','token':token})['ok'])
                        self.assertEqual(journal.read_bytes(),history)
                        with self.assertRaisesRegex(RuntimeError,'reclaim'):operator('acquire',True)
                        self.assertEqual(operator('reclaim',True)['mode'],'acquired')
                        self.assertNotEqual(owner.load_owner(state/'owner.json')['generation'],generation)
                        break
                    self.assertEqual(operator('quiesce')['mode'],'read-only'); epoch=(run/'epoch').read_bytes(); token=client.token
                    # Missing durable history is not a quiescent snapshot. Keep its exact inode and contents.
                    journal.rename(root/'held');
                    with self.assertRaises(RuntimeError):operator('quiesce')
                    self.assertFalse(journal.exists());(root/'held').rename(journal)
                    client.check_frontend_origin(); self.assertEqual(client.list_exchanges(),['fixture'])
                    req=dict(desk='perp',operation='new_order',exchange='mexc',account='fixture',symbol='BTC',operation_id='fixture-1',side='buy',price='1',volume='1',order_type='limit')
                    client.register_preview(req); confirmed=apply_confirmation(req)
                    self.assertIsInstance(client.execute(confirmed),ReadOnlyRefusal)
                    with self.assertRaisesRegex(RuntimeError,'confirm-writers-fenced'):operator('acquire')
                    self.assertEqual(operator('acquire',True)['mode'],'acquired')
                    self.assertIsInstance(client.execute(confirmed),ReadOnlyRefusal)
                    self.assertEqual(operator('enable-live',True)['mode'],'live') # webtrade2 is stopped
                    with self.assertRaises(RuntimeError):operator('quiesce')
                    self.assertTrue(client.execute(confirmed).success); self.assertTrue(client.execute(confirmed).success)
                    self.assertEqual((root/'dispatch').read_text(),'new_order\n')
                    history=journal.read_bytes(); self.assertEqual([json.loads(x)['state'] for x in history.splitlines()],['preview','running','complete'])
                    generation=owner.load_owner(state/'owner.json')['generation']
                finally:
                    stop.set();p.join(10)
                    if p.is_alive():p.kill();p.join()
                    self.assertEqual(p.exitcode,0)
