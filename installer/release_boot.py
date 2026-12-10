"""Product-selected boot; never accepts an execution route from request data."""
import importlib
import inspect
import json
import os
from pathlib import Path
import runpy
import sys
import sysconfig

ROOT=Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT/'installer'))
from release_payload import BASE,PRODUCT,attest,need,run,write


def boot(role):
    dest=ROOT.parent;rec=json.loads((BASE/'active.json').read_text());need(not (BASE/'pending.json').exists() and rec['rev']==dest.name and role in rec['units'] and Path(sys.prefix)==dest/'product','uncommitted, stale or unselected service');attest(dest)
    from release_custody import CFG
    for name in ('build.json','frontends.json','telegram_adapter.py','existing-hermes.json'):
        if name in rec['config']:need((CFG/name).read_text()==rec['config'][name],'boot configuration drift')
    need(not os.getenv('PYTHONPATH') and not os.getenv('PYTHONHOME') and sys.flags.isolated,'ambient import path');os.environ['TRADECORE_APEX_SDK_PYTHON']=str(dest/'worker/bin/python')
    if PRODUCT=='classic' or role=='backend':run(sys.executable,'-IB',ROOT/'installer/release_ready.py')
    if role=='telegram':
        from backtest_extension import check_layout, sealed
        check_layout(sealed(dest), serving=True)
        gateway=dest/'gateway-serving';need((gateway/'hermes_cli/main.py').is_file(),'locked gateway missing');sys.path.insert(0,str(gateway))
        from pin_trade_src import install_trade_finder
        install_trade_finder(str(ROOT))
        from release_custody import CFG
        overlay=CFG/'telegram_adapter.py';need(overlay.read_text()==rec['config']['telegram_adapter.py'],'Telegram overlay drift')
        actual=gateway/'plugins/platforms/telegram/adapter.py';need(actual.read_bytes()==overlay.read_bytes(),'serving adapter differs from measured routing configuration')
    else:sys.path.insert(0,str(ROOT))
    if role=='backend':
        from installer.release_namespace import capture
        capture()
        runpy.run_module('plugins.trade.backend_admin',run_name='__main__',alter_sys=True)
    else:
        os.environ.pop('TRADECORE_APEX_SDK_PYTHON',None)
        from run_trade_socket_frontend import main
        main([role])
    return

if __name__=='__main__':
    role,=sys.argv[1:];sys.argv=['backend_admin','serve'] if role=='backend' else [role];boot(role)
