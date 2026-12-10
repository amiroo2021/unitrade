"""Trusted-process origin snapshots; never dump environment or account data.

V2 composition: after registration, call ``attest_registered_frontend(surface)``.
The exact product commit pins ``installer/frontend-origin-v2.json`` with keys
schema=2, version, wheel_sha256 and surfaces. A surface is {resolver, slots};
its product resolver (module:function, no arguments) reads the immutable serving
registration and returns two dictionaries: slot -> actual wheel bound method,
wheel-relative resource path -> bytes actually served. Each slot pins the wheel
``target`` (module:Class.method) and the receiver's direct ``adapter_attr``.
Never synthesize an instance here or maintain a second evidence-only registry.
Registration or binding replacement requires a new process generation. This is
not protection against a dishonest service fabricating its own report.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile
from types import CodeType

RUNTIME = Path('/run/kam-trade-backend')
STATE = Path('/var/lib/kam-trade-backend')
MANIFEST = Path('/etc/kam-trade-backend/build.json')
COMMON = {'plugins.trade.trade_client': 'SocketTradeClient.execute', 'plugins.trade.execution_owner': 'desk_gate'}
PERP = {'plugins.trade.tradedesk':'TradeDesk.execute'}
SPOT = {'plugins.trade.spotdesk':'SpotDesk.execute'}
SURFACES = {
    # The transport and owner anchors remain product-owned. The actual serving
    # callbacks and adapter-to-receiver binding are mandatory separate evidence.
    'telegram-perp': {**COMMON, **PERP},
    'telegram-spot': {**COMMON, **SPOT},
    'webtrade': {**COMMON, **PERP},
    'webtrade2': {**COMMON, **PERP},
    'backend': {**PERP, **SPOT, 'plugins.trade.trade_backend':'TradeBackend._execute', 'plugins.trade.execution_owner':'desk_gate', 'plugins.trade.backend_admin':'serve'},
}


FRONTEND_SURFACES = {
    'telegram': ('telegram-perp', 'telegram-spot'),
    'webtrade': ('webtrade',),
    'webtrade2': ('webtrade2',),
}


def required_surfaces(path):
    """Read the root-controlled boot policy; only an absent file means full profile."""
    def checked(fd, is_expected_type):
        info = os.fstat(fd)
        if not is_expected_type(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            raise ValueError('unsafe frontend policy ownership, permissions or type')

    try:
        directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            checked(directory, stat.S_ISDIR)
            try:
                fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
            except FileNotFoundError:
                return frozenset(SURFACES)
            try:
                checked(fd, stat.S_ISREG)
                raw = os.read(fd, 4097)
            finally:
                os.close(fd)
        finally:
            os.close(directory)
    except OSError as exc:
        raise ValueError('cannot securely open frontend policy') from exc

    def unique(pairs):
        obj = dict(pairs)
        if len(pairs) != len(obj):
            raise ValueError('duplicate key')
        return obj

    try:
        if len(raw) > 4096:
            raise ValueError('oversized')
        config = json.loads(raw.decode('utf-8'), object_pairs_hook=unique)
        if not isinstance(config, dict) or set(config) != {'roles'}:
            raise ValueError('expected roles')
        roles = config['roles']
        if (not isinstance(roles, list) or any(not isinstance(role, str) or role not in FRONTEND_SURFACES
                                                for role in roles) or len(set(roles)) != len(roles)):
            raise ValueError('invalid roles')
    except (ValueError, RecursionError) as exc:
        raise ValueError('invalid frontend policy: expected a unique list of supported roles') from exc
    return frozenset({'backend'}.union(*(FRONTEND_SURFACES[r] for r in roles)))


def blob_id(data):
    return hashlib.sha1(b'blob '+str(len(data)).encode()+b'\0'+data).hexdigest()


def origin_json(raw):
    def unique(pairs):
        obj = dict(pairs)
        if len(pairs)!=len(obj): raise ValueError('duplicate origin field')
        return obj
    return json.loads(raw,object_pairs_hook=unique)


def make_manifest(repo, revision, release_root):
    if not re.fullmatch(r'[0-9a-f]{40}', revision):
        raise ValueError('exact commit required')
    raw = subprocess.check_output(['git','-C',str(repo),'ls-tree','-r','-z',revision,'--','plugins/trade'])
    modules = {}
    for record in raw.split(b'\0'):
        if not record: continue
        meta, path = record.decode().split('\t',1)
        if path.endswith('.py') and '/tests/' not in path:
            name = path[:-3].replace('/','.').removesuffix('.__init__')
            modules[name] = meta.split()[2]
    if not modules or not Path(release_root).is_absolute():
        raise ValueError('missing release source')
    # Source of trust is the reviewed product revision, not installed RECORD.
    def committed(path):
        return subprocess.check_output(['git','-C',str(repo),'show',revision+':installer/'+path])
    core = origin_json(committed('tradecore-origin.json'))
    # The package name, exact version and wheel digest must agree with the
    # reviewed install requirement; installed RECORD is not the trust root.
    requirements = [s.strip() for s in committed('tradecore-pilot.lock').decode().splitlines()
                    if s.strip() and not s.lstrip().startswith('#')]
    if requirements != [f"tradecore=={core['version']} --hash=sha256:{core['wheel_sha256']}"]:
        raise RuntimeError('TradeCore install pin differs from origin pin')
    contract = origin_json(committed('frontend-origin-v2.json'))
    manifest = {'schema':2, 'revision':revision,'root':str(Path(release_root).resolve()),
                'modules':modules,'tradecore':core,'frontend_contract':contract}
    validate_contract(manifest)
    return manifest


def private_json(path, data):
    # mkstemp creates mode 0600 before any bytes are written.
    fd, name = tempfile.mkstemp(dir=path.parent)
    try:
        with os.fdopen(fd,'w') as out:
            json.dump(data,out,sort_keys=True); out.flush(); os.fsync(out.fileno())
        os.replace(name,path)
    finally:
        Path(name).unlink(missing_ok=True)


def generation(pid):
    boot = Path('/proc/sys/kernel/random/boot_id').read_text().strip()
    ticks = Path(f'/proc/{int(pid)}/stat').read_text().rsplit(')',1)[1].split()[19]
    return f'{boot}:{ticks}'


def _codes(code):
    yield code
    for value in code.co_consts:
        if isinstance(value,CodeType): yield from _codes(value)


def measure(manifest, anchors):
    root = Path(manifest['root']).resolve(strict=True)
    result = {}
    for name, anchor in anchors.items():
        # Module executed via -m has __spec__.name but lives in __main__.
        mod = sys.modules.get(name)
        if mod is None and getattr(getattr(sys.modules['__main__'],'__spec__',None),'name',None)==name:
            mod = sys.modules['__main__']
        if mod is None: raise RuntimeError('module not loaded: '+name)
        file = Path(mod.__file__).resolve(strict=True)
        expected = root.joinpath(*name.split('.')).with_suffix('.py')
        if file != expected: raise RuntimeError('unexpected import origin: '+name)
        data=file.read_bytes(); digest=blob_id(data)
        if digest != manifest['modules'].get(name): raise RuntimeError('release blob differs: '+name)
        func=mod
        for part in anchor.split('.'): func=getattr(func,part)
        if name=='plugins.trade.execution_owner' and anchor=='desk_gate':
            from contextlib import contextmanager
            if func.__code__ is not contextmanager(lambda: None).__code__: raise RuntimeError('unknown authority wrapper')
            func=func.__wrapped__
        live=getattr(func,'__code__',None)
        if live is None or live.co_qualname!=anchor or Path(live.co_filename).resolve()!=file or not any(
            c.co_qualname==anchor and c==live for c in _codes(compile(data,str(file),'exec',dont_inherit=True,optimize=sys.flags.optimize))
        ): raise RuntimeError('loaded code differs: '+name+'.'+anchor)
        result[name]={'path':str(file),'blob':digest,'anchor':anchor}
    return {'revision':manifest['revision'],'modules':result,'pid':os.getpid(),'generation':generation(os.getpid())}


def measure_core(lock, site=None, loaded=None):
    """Bind wheel sources and loaded top-level functions to the reviewed product pin."""
    import ast
    from importlib.metadata import Distribution
    import sysconfig
    site=Path(sysconfig.get_path('purelib') if site is None else site).resolve(strict=True)
    if not isinstance(lock,dict) or not re.fullmatch('[0-9a-f]{64}',str(lock.get('wheel_sha256',''))):
        raise RuntimeError('missing pinned TradeCore build')
    dists = list(Distribution.discover(name='tradecore', path=[str(site)]))
    if (len(dists)!=1 or dists[0].metadata['Name']!='tradecore' or
        dists[0].version!=lock.get('version') or not dists[0].version):
        raise RuntimeError('installed TradeCore distribution version differs')
    files=lock.get('files'); pkg=site/'tradecore'
    if not isinstance(files,dict) or not files or 'tradecore/__init__.py' not in files or pkg.is_symlink() or not pkg.is_dir():
        raise RuntimeError('invalid core installation')
    # Only generated bytecode for a pinned Python source may be outside the
    # reviewed inventory. Never skip arbitrary payloads under __pycache__.
    actual=set()
    for p in pkg.rglob('*'):
        if p.is_symlink(): raise RuntimeError('unexpected core payload link')
        if p.is_dir(): continue
        if not p.is_file(): raise RuntimeError('unexpected core payload type')
        if p.parent.name == '__pycache__' and p.suffix == '.pyc':
            from importlib.util import source_from_cache
            try: source = Path(source_from_cache(str(p))).relative_to(site).as_posix()
            except ValueError: source = None
            if source in files: continue
        actual.add(p.relative_to(site).as_posix())
    if actual!=set(files): raise RuntimeError('unexpected TradeCore installation contents')
    sources={}
    for rel,sha in files.items():
        p=site/rel
        asset = (rel.startswith('tradecore/browser_assets/') and p.suffix in {'.css','.js','.html','.png','.svg','.ico','.woff','.woff2','.json'})
        if p.resolve()!=p or not (rel.endswith('.py') or asset): raise RuntimeError('unexpected core payload path')
        raw=p.read_bytes()
        if hashlib.sha256(raw).hexdigest()!=sha: raise RuntimeError('TradeCore payload digest mismatch')
        if rel.endswith('.py'): sources[p]=raw
    loaded=sys.modules.copy() if loaded is None else loaded
    count=0
    for name,mod in loaded.items():
        if name!='tradecore' and not name.startswith('tradecore.'):continue
        count+=1
        base=site.joinpath(*name.split('.')); p=base/'__init__.py' if (base/'__init__.py') in sources else base.with_suffix('.py')
        if p not in sources or not mod or Path(getattr(mod,'__file__','') or '').resolve()!=p:raise RuntimeError('unexpected loaded TradeCore origin: '+name)
        compiled=compile(sources[p],str(p),'exec',dont_inherit=True,optimize=sys.flags.optimize)
        expected={c.co_qualname:c for c in _codes(compiled)}
        for node in ast.parse(sources[p]).body:
            if not isinstance(node,(ast.FunctionDef,ast.AsyncFunctionDef,ast.ClassDef)):continue
            cls=isinstance(node,ast.ClassDef);obj=getattr(mod,node.name,None)
            if obj is None or getattr(obj,'__module__',None)!=name: raise RuntimeError('unexpected core binding: '+node.name)
            fields=[(node.name+'.'+m.name,vars(obj).get(m.name)) for m in node.body if isinstance(m,(ast.FunctionDef,ast.AsyncFunctionDef))] if cls else [(node.name,obj)]
            for qual,fn in fields:
                if isinstance(fn,(staticmethod,classmethod)):fn=fn.__func__
                if isinstance(fn,property):fn=fn.fget
                code=getattr(fn,'__code__',None)
                if code is None or code!=expected.get(qual) or Path(code.co_filename).resolve()!=p:
                    raise RuntimeError('unexpected loaded TradeCore implementation: '+qual)
    if not count:raise RuntimeError('TradeCore not loaded')
    return {'wheel_sha256':lock['wheel_sha256'],'version':lock['version'],'site':str(site)}


_SLOTS = {'telegram-perp': {'callback'}, 'telegram-spot': {'callback'},
          'webtrade': {'request'}, 'webtrade2': {'request', 'execute_preview'}}
_ID = r'[A-Za-z_][A-Za-z0-9_]*'


def validate_contract(manifest):
    """Validate the operator manifest and explicit ABI, never infer an old schema."""
    try:
        c = manifest['frontend_contract']; lock = manifest['tradecore']
        if (type(manifest['schema']) is not int or manifest['schema'] != 2 or
            type(c['schema']) is not int or c['schema'] != 2 or
            set(c) != {'schema','surfaces','version','wheel_sha256'} or
            not re.fullmatch('[0-9a-f]{40}', manifest['revision']) or
            not re.fullmatch('[0-9a-f]{64}', lock['wheel_sha256']) or
            not re.fullmatch(r'[0-9][A-Za-z0-9.!+_-]*', lock['version']) or
            (c['version'],c['wheel_sha256']) != (lock['version'],lock['wheel_sha256']) or
            not isinstance(c['surfaces'],dict) or not c['surfaces'].keys() <= _SLOTS.keys()):
            raise ValueError
        for surface, spec in c['surfaces'].items():
            if (set(spec) != {'resolver','slots'} or not re.fullmatch(rf'plugins\.trade(?:\.{_ID})+:{_ID}', spec['resolver'])
                or not _SLOTS[surface] <= spec['slots'].keys()): raise ValueError
            for slot, binding in spec['slots'].items():
                if (not re.fullmatch(_ID,slot) or set(binding) != {'target','adapter_attr'} or
                    not re.fullmatch(rf'tradecore(?:\.{_ID})+:{_ID}\.{_ID}', binding['target']) or
                    not re.fullmatch(_ID,binding['adapter_attr'])): raise ValueError
    except (KeyError, TypeError, ValueError, AttributeError) as exc:
        raise RuntimeError('incompatible origin schema, role contract or wheel pin') from exc
    return c['surfaces']


def _pin(path, digest, hash_bytes, qual):
    if path.resolve(strict=True) != path: raise RuntimeError('unexpected origin path')
    raw = path.read_bytes()
    if hash_bytes(raw) != digest: raise RuntimeError('origin pin differs: '+str(path))
    matches = [c for c in _codes(compile(raw,str(path),'exec',dont_inherit=True,optimize=sys.flags.optimize)) if c.co_qualname == qual]
    if len(matches) != 1: raise RuntimeError('ambiguous or absent origin anchor: '+qual)
    return matches[0]


def expected_binding(manifest, surface, core):
    """Backend builds the expectation from its own policy and files, not the report."""
    surfaces = validate_contract(manifest)
    if surface == 'backend': return None
    if surface not in surfaces: raise RuntimeError('no approved frontend binding: '+surface)
    spec = surfaces[surface]; root = Path(manifest['root']); site = Path(core['site'])
    resolver, function = spec['resolver'].split(':'); product = root.joinpath(*resolver.split('.')).with_suffix('.py')
    blob = manifest['modules'][resolver]; _pin(product, blob, blob_id, function)
    files = manifest['tradecore']['files']; slots = {}
    for slot, binding in spec['slots'].items():
        module, method = binding['target'].split(':'); rel = module.replace('.','/')+'.py'
        digest = files[rel]; p = site/rel
        _pin(p,digest,lambda raw: hashlib.sha256(raw).hexdigest(),method)
        slots[slot] = dict(binding, path=str(p), sha256=digest)
    prefix = 'tradecore/browser_assets/'+surface+'/'
    assets = {k:v for k,v in files.items() if k.startswith(prefix)}
    return dict(resolver=dict(target=spec['resolver'],path=str(product),blob=blob), slots=slots, assets=assets,
                adapter='plugins.trade.trade_client:SocketTradeClient.execute', desk='spot' if surface=='telegram-spot' else 'perp')


def _registered_binding(manifest, surface, core):
    from types import MethodType
    from .trade_client import SocketTradeClient
    expected = expected_binding(manifest,surface,core); resolver, function = expected['resolver']['target'].split(':')
    measure(manifest,{resolver:function})
    # Only the reviewed product resolver can read the actual serving registry.
    # Callers cannot submit an unrelated imported wheel method or adapter.
    handlers, bodies = getattr(sys.modules[resolver],function)()
    if type(handlers) is not dict or handlers.keys() != expected['slots'].keys():
        raise RuntimeError('registered frontend slots differ')
    if (type(bodies) is not dict or bodies.keys() != expected['assets'].keys() or
        any(type(body) is not bytes or hashlib.sha256(body).hexdigest() != expected['assets'][key]
            for key,body in bodies.items())): raise RuntimeError('served browser resources differ')
    client = None
    for slot, binding in expected['slots'].items():
        module, qual = binding['target'].split(':'); cls, method = qual.split('.')
        receiver_class = getattr(sys.modules.get(module),cls,None); bound = handlers[slot]
        if (type(bound) is not MethodType or type(bound.__self__) is not receiver_class or
            bound.__func__ is not vars(receiver_class).get(method)):
            raise RuntimeError('registered wheel method differs: '+slot)
        # The resolver might have loaded its target lazily, after the first
        # whole-wheel measurement. Check THIS returned callable independently.
        p = Path(binding['path']); code = bound.__func__.__code__
        if (Path(sys.modules[module].__file__).resolve()!=p or Path(code.co_filename).resolve()!=p or
            code != _pin(p,binding['sha256'],lambda raw: hashlib.sha256(raw).hexdigest(),qual)):
            raise RuntimeError('registered wheel implementation differs: '+slot)
        actual = vars(bound.__self__).get(binding['adapter_attr'])
        if (type(actual) is not SocketTradeClient or (client is not None and actual is not client) or
            vars(actual).keys() & vars(SocketTradeClient).keys() or
            actual.execute.__self__ is not actual or actual.execute.__func__ is not SocketTradeClient.execute):
            raise RuntimeError('registered adapter differs: '+slot)
        client = actual
    _check_client(client, expected['desk'])
    return expected,client


def record(surface, manifest_path, runtime, *, epoch, serving=False):
    manifest=origin_json(manifest_path.read_text()); validate_contract(manifest)
    observed=measure(manifest,SURFACES[surface])
    observed['tradecore']=measure_core(manifest.get('tradecore'))
    observed['binding'],client = (None,None) if surface=='backend' else _registered_binding(manifest,surface,observed['tradecore'])
    if (runtime/'epoch').read_text() != epoch:
        raise RuntimeError('backend epoch changed during attestation; rebind required')
    observed.update(schema=2,surface=surface,epoch=epoch)
    path=runtime/f'{surface}.{os.getpid()}.origins.json';private_json(path,observed)
    if serving and surface!='telegram-perp':
        # Telegram must publish both reports before its one process can be checked.
        # Use the actual measured serving receiver, never construct a parallel client.
        try:
            if client is None:raise RuntimeError('missing serving adapter')
            client.check_frontend_origin()
            if (runtime/'epoch').read_text()!=epoch:raise RuntimeError('backend epoch changed during observation')
        except BaseException:path.unlink(missing_ok=True);raise
        print('native serving peer observed: '+surface,flush=True)
    return observed


def _check_client(client, desk):
    from .trade_client import SocketTradeClient
    from .execution_owner import owner_path
    if owner_path() != STATE/'owner.json': raise RuntimeError('unexpected local ownership gate')
    if type(client) is not SocketTradeClient or client.desk != desk: raise RuntimeError('wrong frontend socket adapter')
    if (Path(client.socket_path) != RUNTIME/'trade.sock' or Path(client.token_path) != RUNTIME/'token'):
        raise RuntimeError('frontend transport points to a different backend')
    if client.health().get('ok') is not True: raise RuntimeError('backend not reachable during frontend binding')


def attest_frontend(name, client):
    """Early socket health check ONLY. A constructor cannot attest a serving route."""
    if not MANIFEST.is_file(): raise RuntimeError('frontend build manifest required')
    epoch = (RUNTIME/'epoch').read_text()
    pins = validate_contract(origin_json(MANIFEST.read_bytes()))
    desk = client.desk if name=='telegram' else 'perp'
    surface = f'telegram-{desk}' if name=='telegram' else name
    if surface not in required_surfaces(MANIFEST.with_name('frontends.json')):
        raise RuntimeError('frontend role not selected')
    if surface not in pins: raise RuntimeError('frontend surface not pinned')
    _check_client(client, desk)
    if (RUNTIME/'epoch').read_text()!=epoch: raise RuntimeError('backend epoch changed during frontend binding')


def attest_registered_frontend(surface,*,serving=False):
    """After immutable production registration, measure its actual bound endpoints."""
    if surface not in _SLOTS: raise ValueError('unknown frontend surface')
    (RUNTIME/f'{surface}.{os.getpid()}.origins.json').unlink(missing_ok=True)
    return record(surface,MANIFEST,RUNTIME,epoch=(RUNTIME/'epoch').read_text(),serving=serving)


def attest_serving_frontend(surface):
    """Measure the real registration, then identify this serving process on its own socket."""
    attest_registered_frontend(surface,serving=True)
