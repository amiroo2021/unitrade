"""No live managers: exercise libdbus and Linux peer handles on a private bus."""
import os
from contextlib import contextmanager
from unittest.mock import patch
import socket
import sys
import subprocess
import tempfile
import unittest
from pathlib import Path


class PeerTest(unittest.TestCase):
    @unittest.skipUnless(os.geteuid()==0, 'root peer credential required')
    def test_connected_gateway_is_the_live_manager_mainpid(self):
        from dataclasses import replace
        from installer import existing_hermes_peer as peer
        with tempfile.TemporaryDirectory() as tmp, socket.socket(socket.AF_UNIX) as listener:
            path = str(Path(tmp)/'sock'); listener.bind(path); listener.listen(1); listener.settimeout(3)
            child = 'import socket,sys;s=socket.socket(socket.AF_UNIX);s.connect(sys.argv[1]);s.recv(1)'
            with subprocess.Popen([sys.executable,'-ISBc',child,path]) as proc:
                try:
                    conn, _ = listener.accept()
                    with conn:
                        row = peer.Observation('system', proc.pid, 'generation', 'invocation', '/cgroup','/fragment', ())
                        with patch.object(peer,'observe',return_value=row):
                            self.assertEqual(peer.observe_connected_gateway('system',conn),row)
                        with patch.object(peer,'observe',return_value=replace(row,pid=os.getpid())), self.assertRaises(ValueError):
                            peer.observe_connected_gateway('system',conn)
                        def die(_scope):
                            proc.terminate(); proc.wait(timeout=3)
                            return row
                        with patch.object(peer,'observe',side_effect=die), self.assertRaises(ValueError):
                            peer.observe_connected_gateway('system',conn)
                        with patch.object(peer,'observe',return_value=row), self.assertRaises((ValueError,ProcessLookupError)):
                            peer.observe_connected_gateway('system',conn)
                finally:
                    proc.terminate()

    @unittest.skipUnless(os.geteuid()==0, 'root peer credential required')
    def test_rpc_uses_authenticated_connection(self):
        from installer import existing_hermes_peer as peer
        if not sys.flags.isolated:
            root = Path(__file__).resolve().parents[2]
            script = ('import sys,unittest;sys.path.append(sys.argv.pop(1));'
                      'unittest.main(module=None)')
            subprocess.run(['/usr/bin/python3','-IBc',script,str(root),
                            'installer.tests.test_existing_hermes_peer.PeerTest.'+self._testMethodName],
                           check=True, timeout=10)
            return
        from dbus.connection import Connection
        with tempfile.TemporaryDirectory() as tmp:
            addr = 'unix:path=' + str(Path(tmp) / 'bus')
            with subprocess.Popen(['/usr/bin/dbus-daemon', '--session', '--nofork', '--nopidfile',
                                   '--address=' + addr, '--print-address=1'], stdout=subprocess.PIPE) as bus:
                try:
                    self.assertTrue(bus.stdout.readline().startswith(addr.encode()))
                    with self.assertRaises(ValueError), peer._direct(addr, os.getpid()):
                        self.fail('accepted different peer')
                    with peer._direct(addr, bus.pid) as conn:
                        self.assertIsInstance(conn, Connection)
                        args = ('org.freedesktop.DBus','/org/freedesktop/DBus','org.freedesktop.DBus')
                        conn.call_blocking(*args, 'Hello', '', (), timeout=2)
                        self.assertEqual(conn.call_blocking(*args, 'GetConnectionUnixProcessID', 's',
                                                           ('org.freedesktop.DBus',), timeout=2), bus.pid)
                finally:
                    bus.terminate()


class ObservationTest(unittest.TestCase):
    """Simulated manager properties, real pidfd_open and process generation."""
    def fixture(self, scope, *, drift=False, wrong_group=False, foreign_manager=False):
        gateway_pid = None
        from installer import existing_hermes_peer as peer, release_namespace
        pid = os.getpid(); self.calls = []; unit = 'hermes-gateway.service'
        user = '/user.slice/user-0.slice/user@0.service'
        cg = (user + '/app.slice/' if scope == 'user' else '/system.slice/') + unit
        gateways = []

        class Manager:
            def __init__(self, system): self.system = system
            def call_blocking(self, dest, path, interface, method, signature, args, *, timeout):
                assert dest == 'org.freedesktop.systemd1'
                if method == 'GetUnit':
                    assert signature == 's' and path == '/org/freedesktop/systemd1'
                    assert args == (('user@0.service' if self.system and scope == 'user' else unit),)
                    return '/org/freedesktop/systemd1/unit/test'
                assert (path, interface, method, signature) == ('/org/freedesktop/systemd1/unit/test','org.freedesktop.DBus.Properties','Get','ss')
                iface, key = args
                assert iface == 'org.freedesktop.systemd1.' + ('Service' if key in ('MainPID','ControlGroup') else 'Unit')
                um = self.system and scope == 'user'
                if not um and key == 'InvocationID': gateways.append(True)
                return {'Id':'user@0.service' if um else unit, 'MainPID':pid if um else (gateway_pid or pid),
                        'LoadState':'loaded','ActiveState':'active','SubState':'running',
                        'ControlGroup':user if um else cg,'InvocationID':bytes([2 if drift and len(gateways)>1 else 1])*16,
                        'FragmentPath':'/etc/systemd/system/'+unit,'DropInPaths':[],
                        'NeedDaemonReload':False,'UnitFileState':'static' if um else 'enabled'}[key]

        @contextmanager
        def direct(address, expected_pid):
            self.calls.append((address,expected_pid)); yield Manager(address == 'unix:path=/run/systemd/private')

        if scope == 'user':
            proc = subprocess.Popen(['/bin/sleep','60']); self.addCleanup(proc.wait); self.addCleanup(proc.terminate)
            gateway_pid = proc.pid
        def group(n):
            if wrong_group: return '/other'
            if scope == 'user' and n == pid: return user+'/init.scope'
            self.assertEqual(n,gateway_pid or pid)
            return cg
        with (patch.object(peer,'_direct',direct), patch.object(peer,'_group',group),
              patch.object(peer,'_systemd_executable', side_effect=lambda n: n == 1 or not foreign_manager),
              patch.object(release_namespace,'initial_namespaces')):
            return peer.observe(scope)

    def test_user_manager_not_distro_systemd_refuses(self):
        with self.assertRaises(ValueError): self.fixture('user', foreign_manager=True)

    def test_system_only_never_connects_to_user_manager(self):
        row = self.fixture('system')
        self.assertEqual(self.calls, [('unix:path=/run/systemd/private',1)])
        self.assertEqual((row.scope,row.pid),('system',os.getpid()))

    def test_user_manager_is_chained_to_pid1_record(self):
        row = self.fixture('user')
        self.assertEqual(self.calls, [('unix:path=/run/systemd/private',1),('unix:path=/run/user/0/systemd/private', os.getpid())])
        self.assertEqual(row.scope,'user')

    def test_changed_generation_or_cgroup_refuses(self):
        for args in ({'drift':True},{'wrong_group':True}):
            with self.subTest(args=args), self.assertRaises(ValueError): self.fixture('system',**args)
