"""Start one migrated frontend with a package-scoped pin; do not install units."""
from __future__ import annotations
import json
import os
from pathlib import Path
import runpy
import sys

from pin_trade_src import install_trade_finder


def main(argv):
    targets={'telegram':('hermes_cli.main',['gateway','run']),
             'webtrade':('plugins.trade.webtrade',[]),
             'webtrade2':('plugins.trade.webtrade2',[])}
    if len(argv)!=1 or argv[0] not in targets: raise SystemExit('expected telegram, webtrade or webtrade2')
    manifest=json.loads(Path('/etc/kam-trade-backend/build.json').read_text())
    release=Path(manifest['root']).resolve(strict=True)
    if release!=Path(__file__).resolve().parents[1]: raise SystemExit('launcher differs from pinned release')
    if any(name=='plugins.trade' or name.startswith('plugins.trade.') for name in sys.modules):
        raise SystemExit('trade package imported before scope pin')
    settings={'TRADE_BACKEND_SOCKET':'/run/kam-trade-backend/trade.sock',
              'TRADE_BACKEND_TOKEN':'/run/kam-trade-backend/token'}
    if any(os.environ.get(k)!=v for k,v in settings.items()): raise SystemExit('incomplete socket client settings')
    install_trade_finder(str(release))
    if argv[0] == 'telegram':
        # The adapter imports these registered command/callback/text exports
        # directly. Never start the gateway with a partial or unverified set.
        from plugins.trade import wizard, tradespot_wizard
        from plugins.trade.trade_runtime_identity import attest_serving_frontend
        wizard.register_serving()
        tradespot_wizard.register_serving()
        attest_serving_frontend('telegram-perp')
        attest_serving_frontend('telegram-spot')
    else:
        from release_web import serve
        return serve(argv[0])  # after socket-only origin pinning; no direct execution route
    target,args=targets[argv[0]]; sys.argv=[target,*args]
    runpy.run_module(target,run_name='__main__',alter_sys=True)


if __name__=='__main__': main(sys.argv[1:])
