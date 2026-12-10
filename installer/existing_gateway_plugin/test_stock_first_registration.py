"""Focused first-registration check against the unchanged, pinned Hermes adapter."""
import asyncio
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
from unittest.mock import AsyncMock, patch


def main(hermes):
    # The plugin invalidates per-process receipts. Never run against a host's runtime.
    runtime=Path('/run/kam-trade-backend'); scratch=os.environ.get('D')
    private_ns=not os.path.samefile('/proc/self/ns/mnt','/proc/1/ns/mnt')
    if not scratch or not private_ns or not runtime.samefile(Path(scratch)/'run'):
        raise SystemExit('requires a private mount namespace with the scratch run directory bound over the backend runtime')
    from gateway.config import PlatformConfig
    from telegram.ext import Application
    from telegram.request import HTTPXRequest
    from hermes_cli.plugins import get_plugin_manager, PluginContext
    from hermes_cli.plugins_manifest import PluginManifest
    from unitrade_gateway.contract import ADAPTER, RAW
    rev = '522e121e90a08d0705343c32665d4b9a7a2c07b3'
    raw = subprocess.check_output(['git','-C',str(hermes),'show',rev+':'+ADAPTER]); assert hashlib.sha256(raw).hexdigest()==RAW
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp); source=root/'stock.py'; source.write_bytes(raw)
        def load(name, source):
            spec=importlib.util.spec_from_file_location(name,source); module=importlib.util.module_from_spec(spec);sys.modules[name]=module;spec.loader.exec_module(module);return module
        stock = load('plugins.platforms.telegram._unitrade_retry_check',source)
        package=root/'candidate'; shutil.copytree(Path(__file__).parent/'unitrade_gateway',package)
        (package/'host-binding.json').write_text(json.dumps({'host_files':{ADAPTER:RAW}}));plugin=load('candidate', package/'__init__.py')
        from candidate import runtime
        manager=get_plugin_manager(); ctx=PluginContext(PluginManifest(name='unitrade-gateway'),manager)
        # This check is only for PTB application replacement, not backend admission.
        slots={desk:object() for desk in ('trade','tradespot')}; observations=[]
        def initialized(app):
            routes=[tuple(sorted(h.commands)) for h in app.handlers[-17391] if hasattr(h,'commands')]
            assert routes==[('trade',),('tradespot',)],routes
            assert len(app.handlers[-17391])==4
            observations.append(app)
            if len(observations)==1:raise OSError('force stock application replacement')
            raise Complete
        class Complete(BaseException):pass
        async def init(app): initialized(app)
        async def run():
            adapter=stock.TelegramAdapter(PlatformConfig(token='1:offline'))
            with patch.object(adapter,'_acquire_platform_lock',return_value=True),patch.object(adapter,'_build_ptb_requests',new=AsyncMock(return_value=(HTTPXRequest(),HTTPXRequest()))),patch.object(Application,'initialize',new=init),patch.object(Application,'shutdown',new=AsyncMock()):
                try:await adapter.connect()
                except Complete:pass
        with patch.object(runtime,'setup',return_value=(slots,lambda:None,lambda desk,msg:False)):
            plugin.register(ctx); asyncio.run(run())
        assert len(observations)==2 and observations[0] is not observations[1]
        print('PASS: stock startup and initialization retry each registered /trade and /tradespot exactly once; no polling.')

if __name__=='__main__':
    root=Path(sys.argv[1]).resolve(); sys.path.insert(0,str(root)); main(root)
