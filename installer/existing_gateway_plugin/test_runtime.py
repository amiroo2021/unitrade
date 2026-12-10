import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

class Pins(unittest.TestCase):
    def test_scoped_imports_ignore_ambient_and_bytecode(self):
        self.assertTrue((Path(__file__).parent/'unitrade_gateway/runtime.py').is_file(),'sealed import bridge missing')
        from unitrade_gateway.runtime import ReleaseFinder
        from unitrade_gateway.contract import digest
        with tempfile.TemporaryDirectory() as td:
            dest=Path(td); site=dest/'product/lib/python3.11/site-packages'; pkg=site/'tradecore'; pkg.mkdir(parents=True)
            f=pkg/'__init__.py'; f.write_text('sealed = True'); index={str(f.relative_to(dest)):[0o400,digest(f.read_bytes())]}
            pin=ReleaseFinder(dest,index)
            self.assertIsNone(pin.find_spec('telegram',None)); self.assertIsNone(pin.find_spec('plugins.foo',None))
            with patch.dict(sys.modules), patch.object(sys,'meta_path',[pin,*sys.meta_path]):
                sys.modules.pop('tradecore',None)
                import tradecore
                self.assertTrue(tradecore.sealed);self.assertFalse((pkg/'__pycache__').exists())
                with self.assertRaises(ImportError):pin.find_spec('tradecore.foreign',None)
                f.write_text('sealed=False');sys.modules.pop('tradecore')
                with self.assertRaisesRegex(ImportError,'digest'):__import__('tradecore')

if __name__=='__main__':unittest.main()
