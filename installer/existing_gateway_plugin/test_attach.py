"""Focused offline tests. HOST_SRC points at a read-only checkout of the gateway lock."""
import hashlib
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

HERE = Path(__file__).resolve().parent
HOST = Path(os.environ.get('HOST_SRC', '/usr/local/lib/hermes-agent'))
REV = '522e121e90a08d0705343c32665d4b9a7a2c07b3'
ADAPTER = 'plugins/platforms/telegram/adapter.py'

def pinned_tree(root):
    import stage
    for name in (*stage.HOST_FILES, ADAPTER):
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(subprocess.check_output(['git','-C',str(HOST),'show',REV+':'+name]))
    return root

class Discovery(unittest.TestCase):
    @unittest.skipUnless((HOST/'hermes_cli/plugins.py').is_file(), 'HOST_SRC pinned gateway checkout unavailable')
    def test_stock_pin_selects_plugin_scoped_retry_hook(self):
        self.assertTrue((HERE/'stage.py').is_file(), 'registration staging tool missing')
        import stage
        with tempfile.TemporaryDirectory() as temp:
            host = pinned_tree(Path(temp))
            result = stage.discover(host)
            self.assertTrue(result['supported'])
            self.assertEqual(result['status'], 'initial-application-only')
            self.assertIn('register_telegram_handler', result['factories'])

    def test_unknown_registration_is_described_not_admitted(self):
        import stage
        with tempfile.TemporaryDirectory() as td:
            host=Path(td);context=host/'hermes_cli/plugins/context.py';context.parent.mkdir(parents=True)
            context.write_text('class PluginContext:\n    def register_command(self, *args): pass\n')
            adapter=host/'gateway/platforms/telegram.py';adapter.parent.mkdir(parents=True);adapter.touch()
            result=stage.discover(host)
            self.assertFalse(result['supported']);self.assertEqual(result['factories'],['register_command'])
            self.assertEqual(result['adapter_candidates'],['gateway/platforms/telegram.py'])

if __name__ == '__main__': unittest.main()
