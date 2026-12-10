"""Isolated bootstrap tests; no service changes or product RPC."""
import subprocess
import sys
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

INSTALLER = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(INSTALLER))


class HostCapabilities(unittest.TestCase):
    def test_standalone_report(self):
        p = subprocess.run(['/usr/bin/python3', '-IB', INSTALLER/'host_capabilities.py'],
                           capture_output=True, text=True, timeout=60)
        self.assertIn(p.returncode, (0, 1))
        for item in ('initial-pid', 'initial-cgroup', 'cgroup-v2', 'system manager',
                     'root user manager', 'unshare --net', 'bwrap', 'Hermes', 'not authorization'):
            self.assertIn(item, p.stdout)

    def test_layout_mismatch_even_for_manager_view(self):
        import host_capabilities as h
        with self.assertRaisesRegex(ValueError, 'expected.*0xeffffffb'):
            h.check_inode('cgroup', 0x02000000, 0xf0000000)
        h.check_inode('cgroup', 0x02000000, 0xeffffffb)
        with self.assertRaises(ValueError):
            h.check_inode('cgroup', 0x20000000, 0xeffffffb)

    def test_dispatch_refuses_before_inventory_or_build(self):
        import host_capabilities as h
        import public_lifecycle as pub
        from types import SimpleNamespace
        failures = [('BLOCK', 'initial-pid', 'test namespace mismatch')]
        with patch.object(h, 'runtime_checks', return_value=failures), patch.object(pub, 'reject_observer',
                side_effect=AssertionError('continued after failed probe')):
            with self.assertRaisesRegex(pub.m.LifecycleRefusal, 'initial-pid'):
                pub.dispatch(SimpleNamespace(action='verify', check=True, apply=False, frontends=None, rollback=False))

    def test_classic_does_not_require_peer_pidfd(self):
        import host_capabilities as h
        with patch.object(h, 'socketpair', side_effect=AssertionError('Classic has no backend')), \
             patch.object(h, 'manager_peer', side_effect=AssertionError('Classic has no backend')), \
             patch.object(h, 'context'), patch.object(h, 'namespace'), patch.object(h, 'hierarchy'), patch.object(h, 'manager_check'):
            self.assertIn(('N/A', 'SO_PEERPIDFD', 'Classic direct execution does not require backend socket admission'), h.runtime_checks('kam'))

    def test_wrong_or_dead_peer_pidfd_refused(self):
        import host_capabilities as h
        import os
        for dead, error in [(False, 'not bound'), (True, 'not live')]:
            read, write = os.pipe()
            try:
                if dead: os.write(write, b'x')
                sock = Mock()
                sock.getsockopt.side_effect = [h.struct.pack('3i', 123, 0, 0), os.dup(read)]
                with patch.object(h.Path, 'read_text', return_value='Pid:\t0\n'), self.assertRaisesRegex(ValueError, error):
                    h.bound_peer(sock, (123, 0))
            finally:
                os.close(read); os.close(write)

    def test_sandbox_denial_is_a_blocker(self):
        import host_capabilities as h
        with patch.object(h, 'command', return_value=subprocess.CompletedProcess([], 1, '', 'Operation not permitted')):
            report = h.build_checks()
        self.assertEqual([r[0] for r in report], ['BLOCK', 'BLOCK'])
        self.assertIn('AppArmor', str(report))

    def test_existing_gateway_is_not_adopted(self):
        import host_capabilities as h
        with patch.object(h, 'command', return_value=subprocess.CompletedProcess([], 0,
                          'LoadState=loaded\nActiveState=active\nSubState=running\nMainPID=82\nUnitFileState=enabled\n', '')):
            row = h.manager_check('system', h.PRODUCT)
            self.assertEqual(row[0], 'CONFLICT')
            self.assertIn('active/running/enabled', row[2])
            self.assertIn('handoff', row[2])
            self.assertTrue(h.blockers([row]))

    def test_absent_manager_vs_failed_bus_never_proves_a_fence(self):
        import host_capabilities as h
        replies = [subprocess.CompletedProcess([], 1, '', 'No medium found'),
                   subprocess.CompletedProcess([], 0, 'LoadState=loaded\nActiveState=inactive\nSubState=dead\nMainPID=0\n', '')]
        with patch.object(h.os, 'geteuid', return_value=0):
            for absent, expected in [(True, 'NO MANAGER'), (False, 'UNOBSERVED')]:
                with patch.object(h, 'command', side_effect=replies), patch.object(h, 'endpoints_absent', return_value=absent):
                    row = h.manager_check('user', h.PRODUCT)
                    self.assertEqual(row[0], expected)
                    self.assertTrue(h.blockers([row]))

    def test_partial_mount_is_never_enough(self):
        import host_capabilities as h
        row = '32 21 0:22 / /sys/fs/cgroup rw - cgroup2 none rw'
        self.assertEqual(h.mount_id(row), '32')
        for bad in (row.replace(' / /', ' /sub /'), row+'\n'+row.replace('/sys/fs/cgroup', '/sys/fs/cgroup/x')):
            with self.assertRaises(ValueError): h.mount_id(bad)
