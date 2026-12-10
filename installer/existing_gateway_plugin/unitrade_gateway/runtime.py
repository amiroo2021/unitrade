"""Exclusive source loading for two package prefixes; no changes to sys.path/site configuration."""
import importlib.machinery
import importlib.util
import json
import os
from pathlib import Path
import re
import stat
import sys
from .contract import ADAPTER, SITE, SLUG, discover, digest, product_origin

SURFACES = ('telegram-perp','telegram-spot')
FILES = ('plugin.yaml','__init__.py','attach.py','runtime.py','contract.py')


def require(ok, message):
    if not ok: raise RuntimeError(message)


def trusted(path):
    require(path.is_absolute() and path.resolve(strict=True)==path,'noncanonical binding path')
    for p in (path,*path.parents):
        st=p.lstat()
        require(st.st_uid==0 and not st.st_mode & 0o022,'binding path not admin controlled')
    return path


class CheckedSource(importlib.machinery.SourceFileLoader):
    def __init__(self,name,file,sha):
        super().__init__(name,str(file)); self.sha=sha

    def get_code(self,fullname):
        raw=Path(self.path).read_bytes()
        if digest(raw)!=self.sha: raise ImportError('sealed module digest differs: '+fullname)
        return self.source_to_code(raw,self.path)  # do not consume or emit cached bytecode


class ReleaseFinder:
    def __init__(self,release,index):
        self.release=release; self.index=index

    @staticmethod
    def owns(name):
        return name in ('plugins.trade','tradecore') or name.startswith(('plugins.trade.','tradecore.'))

    def find_spec(self,fullname,path=None,target=None):
        if not self.owns(fullname): return None
        root=Path('source') if fullname.startswith('plugins.') else SITE
        stem=root.joinpath(*fullname.split('.'))
        for name in (stem/'__init__.py',stem.with_suffix('.py')):
            entry=self.index.get(str(name))
            if entry:
                file=self.release/name
                if file.resolve(strict=True)!=file: raise ImportError('noncanonical sealed module path')
                return importlib.util.spec_from_file_location(fullname,file,loader=CheckedSource(fullname,file,entry[1]))
        raise ImportError('module missing from sealed inventory: '+fullname)


def setup(adapter):
    package=Path(__file__).parent; record=trusted(package/'host-binding.json')
    require(stat.S_IMODE(record.stat().st_mode)==0o400 and record.stat().st_nlink==1,'mutable host binding')
    row=json.loads(record.read_bytes()); require(set(row)=={'schema','slug','host','host_files','release','revision','seal_sha256'} and row['schema']==1 and row['slug']==SLUG,'unknown host binding')
    blocker = trusted(package/'__pycache__').lstat()
    require(stat.S_ISREG(blocker.st_mode) and stat.S_IMODE(blocker.st_mode)==0o400 and
            blocker.st_size==0 and blocker.st_nlink==1,'missing plugin bytecode barrier')
    host=trusted(Path(row['host'])); release=trusted(Path(row['release'])); seal=trusted(release/'seal.json')
    status=discover(host); require(status['supported'] and status['files']==row['host_files'],'host registration drift')
    for rel in status['files']:trusted(host/rel)
    from plugins.platforms.telegram.adapter import TelegramAdapter
    from telegram import __version__ as ptb_version
    require(type(adapter) is TelegramAdapter and not getattr(adapter,'_owner_profile',None),'unexpected/multiplexed adapter')
    require(callable(getattr(adapter,'_authorization_check',None)),'runner authorization not bound')
    for name,rel in [('plugins.platforms.telegram.adapter',ADAPTER),('hermes_cli.plugins','hermes_cli/plugins.py'),('gateway.platforms.base','gateway/platforms/base.py')]:
        require(Path(sys.modules[name].__file__).resolve()==host/rel,'serving gateway import differs')
    require(sys.implementation.name=='cpython' and sys.version_info[:2]==(3,11) and ptb_version=='22.8','unsupported gateway Python/PTB ABI')
    require(re.fullmatch('[0-9a-f]{40}',release.name) and row['revision']==release.name and digest(seal.read_bytes())==row['seal_sha256'],'release seal differs')
    index=json.loads(seal.read_bytes()); source=release/'source'; site=release/SITE
    require(stat.S_IMODE(package.stat().st_mode)==0o500 and {p.name for p in package.iterdir()}==set(FILES)|{'host-binding.json','__pycache__'},'unexpected installed plugin contents')
    for name in FILES:
        st=(package/name).lstat(); require(stat.S_ISREG(st.st_mode) and stat.S_IMODE(st.st_mode)==0o400 and st.st_nlink==1,'mutable deployed plugin')
        rel='source/installer/existing_gateway_plugin/unitrade_gateway/'+name
        require(digest(trusted(package/name).read_bytes())==index[rel][1],'serving plugin differs from sealed source')
    # The host PTB classes MUST interoperate with the sealed wheel. Do not replace them or
    # put a different distribution ahead of the host. Require the actual Telegram package bytes.
    ptb=Path(sys.modules['telegram'].__file__).resolve().parent
    prefix=str(SITE/'telegram')+'/'
    expected={name[len(prefix):]:v[1] for name,v in index.items() if name.startswith(prefix) and name.endswith('.py')}
    require(expected and expected=={str(p.relative_to(ptb)):digest(p.read_bytes()) for p in ptb.rglob('*.py')},'host Telegram implementation differs from sealed PTB')
    require(all(not ReleaseFinder.owns(k) for k in sys.modules),'trading packages already imported; exclusive fresh binding required')
    origin=product_origin(release,index)
    pin=ReleaseFinder(release,index); sys.meta_path.insert(0,pin)
    from plugins.trade import trade_runtime_identity as identity
    manifest=identity.origin_json(trusted(identity.MANIFEST).read_bytes())
    require(manifest['tradecore']==origin and manifest['root']==str(source) and manifest['revision']==release.name,'backend bound to another release')
    from plugins.trade import wizard, tradespot_wizard
    # Pass the actual client at the wheel's explicit constructor seam; leave
    # the host environment and the product's default providers untouched.
    from plugins.trade.trade_client import SocketTradeClient
    from tradecore.telegram.receiver import publish
    for module, receiver_type, desk in ((wizard, wizard.TradeWizard, 'perp'),
                                        (tradespot_wizard, tradespot_wizard.TradeSpotWizard, 'spot')):
        client = SocketTradeClient(identity.RUNTIME/'trade.sock', identity.RUNTIME/'token',
                                   desk=desk, require_ready=True)
        identity.attest_frontend('telegram', client)
        receiver = receiver_type(client)
        publish(module, receiver_type, lambda: receiver)
    modules={'trade':wizard,'tradespot':tradespot_wizard}
    from tradecore.telegram.receipt_keyboard import telegram_actor_key
    def has_session(desk,msg):
        module=modules[desk]; receiver=getattr(module,f'handle_{desk}_text').__self__
        key=telegram_actor_key(receiver,module._workflow._chat_key_from_message(msg),msg.from_user)
        return key in receiver._states  # never allocate wizard state for unrelated chat
    return modules, lambda: observe(identity,manifest,site), has_session


def observe(identity,manifest,site):
    """The existing product verifier accepts an explicit site; never lie about host sys.prefix.

    Publish the same schema-2 pair in the normal epoch, and require a positive socket
    peer observation using the measured client. No new identity/authority protocol.
    """
    runtime=identity.RUNTIME; epoch=(runtime/'epoch').read_text()
    outputs=[runtime/f'{name}.{os.getpid()}.origins.json' for name in SURFACES]
    try:
        for p in outputs:p.unlink(missing_ok=True)
        require(identity.origin_json(identity.MANIFEST.read_bytes())==manifest,'product build policy changed')
        require(digest(Path('/proc/self/exe').read_bytes())==manifest['existing_hermes']['executable_sha256'],
                'running gateway interpreter differs from the installed binding')
        require(set(SURFACES)<=identity.required_surfaces(identity.MANIFEST.with_name('frontends.json')),'Telegram not selected')
        core=identity.measure_core(manifest['tradecore'],site=site)
        reports=[]
        for surface in SURFACES:
            report=identity.measure(manifest,identity.SURFACES[surface]);binding,client=identity._registered_binding(manifest,surface,core)
            report.update(schema=2,surface=surface,epoch=epoch,tradecore=core,binding=binding); reports.append(report)
        require((runtime/'epoch').read_text()==epoch,'backend epoch changed')
        for target,report in zip(outputs,reports): identity.private_json(target,report)
        client.check_frontend_origin()
        require((runtime/'epoch').read_text()==epoch,'backend epoch changed during attachment')
    except BaseException:
        for p in outputs:p.unlink(missing_ok=True)
        raise
