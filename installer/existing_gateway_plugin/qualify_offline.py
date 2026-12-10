#!/usr/bin/env python3
"""Opt-in root-only offline qualification. All config, runtime and state writes are private mounts."""
import argparse
import asyncio
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import socketserver
import subprocess
import sys
import tarfile
import tempfile
import threading
from unittest.mock import AsyncMock, patch
import zipfile

HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[1]
REV='522e121e90a08d0705343c32665d4b9a7a2c07b3'
DB=Path('/var/lib/kam-trade-backend');CFG=Path('/etc/kam-trade-backend');RUN=Path('/run/kam-trade-backend')

def cmd(*args):return subprocess.check_output([str(x) for x in args])

def qualify(host,house,work):
    # Do not even read a credential file or create a socket until OVERMOUNTED in our namespaces.
    for target in (CFG,RUN,DB):
        private=work/target.parent.name; private.mkdir(mode=0o700); cmd('mount','--bind',private,target)
        assert os.path.samefile(target,private)
    runtime_home=work/'home';runtime_home.mkdir(); os.environ.update(HOME=str(runtime_home),HERMES_HOME=str(runtime_home),
        TRADE_BACKEND_SOCKET=str(RUN/'trade.sock'),TRADE_BACKEND_TOKEN=str(RUN/'token'))
    import stage
    # Locally committed test fixture, NOT a published product revision or production release.
    src=work/'src';cmd('git','clone','-q','--no-local',ROOT,src)
    pkg=src/'installer/existing_gateway_plugin/unitrade_gateway';pkg.mkdir(parents=True,exist_ok=True)
    for name in ('plugin.yaml','__init__.py','attach.py','contract.py','runtime.py'):shutil.copyfile(stage.SOURCE/name,pkg/name)
    cmd('git','-C',src,'add',pkg)
    cmd('git','-C',src,'-c','user.name=fixture','-c','user.email=test@invalid','commit','--allow-empty','-qm','private qualification fixture')
    rev=cmd('git','-C',src,'rev-parse','HEAD').decode().strip();release=work/rev;release.mkdir();src.rename(release/'source');src=release/'source'
    site=release/'product/lib/python3.11/site-packages';site.mkdir(parents=True)
    for file,sha in [('tradecore-0.1.0a6-py3-none-any.whl','f80187704a0306ce367d7f4265df6e60e582bd7adfe8aca3ebe210ca10bb68e7'),('python_telegram_bot-22.8-py3-none-any.whl','42373918097f1b837cc4e717d588c19ea79651497ec712bb5b0c76e5e63c50e1')]:
        raw=(house/file).read_bytes(); assert hashlib.sha256(raw).hexdigest()==sha
        with zipfile.ZipFile(io.BytesIO(raw)) as wheel:wheel.extractall(site)
    payload=stage.load('fixture_release_payload',ROOT/'installer/release_payload.py');seal=release/'seal.json';seal.write_text(json.dumps(payload.inventory(release)));seal.chmod(0o400)
    identity=stage.load('fixture_manifest_maker',src/'plugins/trade/trade_runtime_identity.py')
    (CFG/'build.json').write_text(json.dumps(identity.make_manifest(src,rev,src) | {'existing_hermes':{'executable_sha256':hashlib.sha256(Path('/proc/self/exe').read_bytes()).hexdigest()}}));(CFG/'frontends.json').write_text('{"roles":["telegram"]}');(RUN/'epoch').write_text('fixture');(RUN/'token').write_text('a'*64)
    gateway=work/'gateway';gateway.mkdir();archive=cmd('git','-C',host,'archive',REV,'--','hermes_cli','gateway','plugins/platforms','plugins/__init__.py');
    with tarfile.open(fileobj=io.BytesIO(archive)) as tar: tar.extractall(gateway,filter='data')
    # Model the precise independently supplied ABI revision, not an upstream availability claim.
    file=gateway/stage.contract.ADAPTER; raw=file.read_text(); assert stage.discover(gateway)['status']=='initial-application-only'
    rawfile=work/'stock_adapter.py';rawfile.write_text(raw)
    # Stage against the actual, unchanged stock adapter.
    out=stage.stage(gateway,release,work/'output');pkg=Path(out['plugin']);assert not out['activated']
    sys.path[:0]=[str(gateway),str(host)]  # isolated test harness only; not plugin behavior
    calls=[]; refused=[]; admission={"accept":True}
    class Peer(socketserver.StreamRequestHandler):
        def handle(self):
            req=json.loads(self.rfile.readline());method=req['method'];calls.append((method,req.get('name'),req.get('desk')))
            if req['token']!='a'*64:raise RuntimeError('bad fixture credential')
            if method=='health':reply=dict(ok=True,ready=True,mode='read-only',draining=False)
            elif method=='frontend_origin':reply=dict(ok=admission['accept'],frontend_origin=admission['accept'])
            elif method=='call' and req['name']=='list_exchanges':reply=dict(ok=True,result=['fixture'])
            else:refused.append(method);reply=dict(ok=False,error='offline scope')
            self.wfile.write(json.dumps(reply).encode()+b'\n')
    with socketserver.UnixStreamServer(str(RUN/'trade.sock'),Peer) as server:
        worker=threading.Thread(target=server.serve_forever,daemon=True);worker.start()
        local=[]
        def tripwire(frame,event,arg):
            if event=='call' and frame.f_code.co_qualname in {'TradeDesk.__init__','SpotDesk.__init__','InProcessTradeClient.__init__'}:
                local.append(frame.f_code.co_qualname)
        threading.setprofile(tripwire);sys.setprofile(tripwire)
        try:asyncio.run(dispatch(pkg,site,rev,calls,rawfile,admission))
        finally:sys.setprofile(None);threading.setprofile(None);server.shutdown();worker.join()
        assert not local,local
    assert not refused,refused
    assert {desk for method,name,desk in calls if (method,name)==('call','list_exchanges')}=={'perp','spot'}
    print('PASS offline: staged seal, Hermes admission, authorized six-slot PTB dispatch before/after retry, origin substitution refusal; scratch AF_UNIX peer only.')

async def stock_retry(manager,rawfile):
    # Probe exact archived code, through connect -> initialize -> actual rebuild, not an AST count.
    import importlib.util
    from gateway.config import PlatformConfig
    from hermes_cli.plugins import PluginContext
    from hermes_cli.plugins_manifest import PluginManifest
    from telegram import Update
    from telegram.ext import Application,TypeHandler
    from telegram.request import HTTPXRequest
    module_name='plugins.platforms.telegram._unitrade_stock_probe'
    spec=importlib.util.spec_from_file_location(module_name,rawfile);mod=importlib.util.module_from_spec(spec)
    sys.modules[module_name]=mod;spec.loader.exec_module(mod)
    ctx=PluginContext(PluginManifest(name='stock-abi-probe'),manager)
    ctx.register_telegram_handler(lambda app,adapter:app.add_handler(TypeHandler(Update,AsyncMock()),group=-917))
    a=mod.TelegramAdapter(PlatformConfig(token='1:offline'));seen=[]
    class ProbeComplete(BaseException):pass
    async def init(app):
        seen.append(-917 in app.handlers)
        if len(seen)==1:raise OSError('fixture rebuild')
        raise ProbeComplete
    with patch.object(a,'_acquire_platform_lock',return_value=True),patch.object(a,'_build_ptb_requests',new=AsyncMock(return_value=(HTTPXRequest(),HTTPXRequest()))),patch.object(Application,'initialize',new=init),patch.object(Application,'shutdown',new=AsyncMock()):
        try:await a.connect()
        except ProbeComplete:pass
    assert seen==[True,False],seen
    manager._platform_handler_factories['telegram'].clear()  # remove fixture probe, before plugin is admitted

async def dispatch(pkg,site,rev,calls,rawfile,admission):
    from hermes_cli.plugins import get_plugin_manager
    from hermes_cli.plugins_manifest import parse_manifest_file
    from hermes_cli.plugins_discovery import gate_manifest
    from gateway.config import PlatformConfig
    from plugins.platforms.telegram.adapter import TelegramAdapter
    from telegram import Update, User
    from telegram.ext import Application,ExtBot
    slug='unitrade-gateway';m=parse_manifest_file(pkg/'plugin.yaml',pkg,'user','');assert gate_manifest(m,set(),{slug}).action=='load' and gate_manifest(m,set(),set()).action=='placeholder'
    manager=get_plugin_manager();manager._load_plugin(m);assert [n for _,n in manager.get_telegram_handler_factories()]==[slug]
    adapter=TelegramAdapter(PlatformConfig(token='1:fixture'));adapter.set_authorization_check(lambda uid,*args,**kw:uid=='7');send=AsyncMock();adapter._handle_text_message=AsyncMock();adapter._on_platform_update=AsyncMock()
    initial_path=sys.path.copy();builder=Application.builder().token('1:fixture');app=builder.build();adapter._app=app;adapter._bot=app.bot;adapter._wire_plugin_handlers(app);adapter._register_handlers(app)
    assert sys.path==initial_path
    assert -17391 in app.handlers, 'factory refused; see underlying Hermes error'
    from plugins.trade import wizard,tradespot_wizard
    def update(app,i,text,uid=7,cb=False):
        actor=dict(id=uid,first_name='who',is_bot=False);msg={'chat':{'id':100,'type':'private'},'from':actor,'date':123,'message_id':1,'text':text}
        if text.startswith('/'):msg['entities']=[{'type':'bot_command','offset':0,'length':len(text)}]
        body={'callback_query':{'id':'cb','chat_instance':'topic','from':actor,'message':msg,'data':text}} if cb else {'message':msg}
        return Update.de_json(dict(update_id=i,**body),app.bot)
    async def exercise(app):
        app.bot._bot_user=User(42,'bot',True,username='ourbot');app._initialized=True
        for desk,module,surface in [('trade',wizard,'telegram-perp'),('tradespot',tradespot_wizard,'telegram-spot')]:
            receipt=json.loads((RUN/f'{surface}.{os.getpid()}.origins.json').read_text());assert (receipt['revision'],receipt['tradecore']['site'])==(rev,str(site));assert set(receipt['binding']['slots'])=={'command','callback','text'}
            bindings,_=module.resolve_registration();receiver=bindings['command'].__self__;codes={v.__func__.__code__:k for k,v in bindings.items()}; seen=set()
            prior=sys.getprofile()
            def trace(frame,event,arg):
                prior(frame,event,arg)
                if event=='call' and frame.f_code in codes:seen.add(codes[frame.f_code])
            sys.setprofile(trace)
            try:
                before=send.await_count
                await app.process_update(update(app,1,'/'+desk));assert send.await_count==before+1
                markup=send.await_args.kwargs['reply_markup'];assert all(b.callback_data.startswith(desk+':') for row in markup.inline_keyboard for b in row)
                with patch.object(ExtBot,'answer_callback_query',new=AsyncMock(return_value=True)),patch.object(ExtBot,'edit_message_text',new=AsyncMock(return_value=True)):
                    await app.process_update(update(app,2,desk+':home',cb=True))
                state=receiver._state_for(('100',('user',7)));state.state='awaiting_volume' if desk=='trade' else 'new_order_qty'
                before=send.await_count;await app.process_update(update(app,3,'not-a-number'));assert send.await_count==before+1
                state.state='select_exchange';assert seen=={'command','callback','text'},(desk,seen)
                seen.clear();await app.process_update(update(app,4,'/'+desk,uid=8));await app.process_update(update(app,5,desk+':home',uid=8,cb=True));assert not seen
            finally:sys.setprofile(prior)
        count=adapter._handle_text_message.await_count;await app.process_update(update(app,6,'ordinary'));assert adapter._handle_text_message.await_count==count+1
    with patch.object(ExtBot,'send_message',new=send):await exercise(app)
    with patch.object(Application,'initialize',new=AsyncMock(side_effect=[OSError('offline retry'),None])),patch.object(Application,'shutdown',new=AsyncMock()):
        await adapter._initialize_app_with_retries(builder)
    assert adapter._app is not app
    with patch.object(ExtBot,'send_message',new=send):await exercise(adapter._app)
    assert calls.count(('frontend_origin',None,'spot'))==2
    # Independently substitute the actual export (test-only bypass of ordinary immutable setattr).
    genuine=wizard.handle_trade_callback
    vars(wizard)['handle_trade_callback']=wizard.handle_trade_command
    from plugins.trade import trade_runtime_identity as identity
    from unitrade_gateway.runtime import observe
    try:observe(identity,json.loads(identity.MANIFEST.read_bytes()),site)
    except RuntimeError:pass
    else:raise AssertionError('shadowed serving export attested')
    assert not list(RUN.glob('*.origins.json'))
    vars(wizard)['handle_trade_callback']=genuine
    # A genuine pair of reports is still insufficient when the socket peer REFUSES.
    admission['accept']=False;app=builder.build();adapter._app=app;adapter._bot=app.bot
    factory,_=manager.get_telegram_handler_factories()[0]
    try:factory(app,adapter)
    except RuntimeError as exc:assert 'origin refused' in str(exc)
    else:raise AssertionError('backend refusal failed to inhibit routes')
    assert not list(RUN.glob('*.origins.json'))
    app.bot._bot_user=User(42,'bot',True,username='ourbot');app._initialized=True
    start=len(calls)
    await app.process_update(update(app,10,'/trade'));await app.process_update(update(app,11,'tradespot:home',cb=True))
    assert len(calls)==start


def main():
    args=argparse.ArgumentParser(description=__doc__);args.add_argument('--host',type=Path,required=True);args.add_argument('--house',type=Path,required=True);args.add_argument('--inside',nargs=2);a=args.parse_args()
    namespaces=[os.readlink('/proc/self/ns/'+kind) for kind in ('mnt','net')]
    if a.inside is None:
        env={k:os.environ[k] for k in ('PATH','TMPDIR')};env['PYTHONDONTWRITEBYTECODE']='1'
        return subprocess.call(['unshare','-mn','--propagation','private','--',sys.executable,'-B',__file__,'--host',str(a.host),'--house',str(a.house),'--inside',*namespaces],env=env)
    if sys.flags.optimize or os.geteuid()!=0 or any(x==y for x,y in zip(namespaces,a.inside)) or any(x==os.readlink('/proc/1/ns/'+kind) for x,kind in zip(namespaces,('mnt','net'))):raise RuntimeError('private mount AND network namespace required')
    with tempfile.TemporaryDirectory(dir=os.environ['TMPDIR']) as td:qualify(a.host,a.house,Path(td))
    return 0

if __name__=='__main__':raise SystemExit(main())
