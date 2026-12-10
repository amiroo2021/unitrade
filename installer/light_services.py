"""Product service plan: no shell, package installation, or service manager mutations."""
from pathlib import Path
import re

PRODUCT = 'unitrade'
WEBS = ('webtrade','webtrade2')

def roles(ctx):
    value = tuple(ctx.roles)
    if ctx.product != PRODUCT or len(set(value)) != len(value) or set(value)-{'telegram',*WEBS}:
        raise ValueError('invalid product or frontend selection')
    return value

def name(role):
    if role == 'backend' and PRODUCT == 'unitrade': return 'kam-trade-backend.service'
    if role not in WEBS: raise ValueError('not a product service')
    return ('kam-socket-' if PRODUCT=='unitrade' else 'kam-classic-') + role + '.service'

def selected(ctx):
    enabled = roles(ctx)
    return (['backend'] if PRODUCT=='unitrade' else []) + [r for r in WEBS if r in enabled]

def service_names(ctx):
    return [name(r) for r in selected(ctx)]

def render(ctx,role):
    if role not in selected(ctx): raise ValueError('role not selected')
    root,release,home=ctx.source,ctx.release,ctx.hermes_home
    for path in (root,release,home):
        if not path.is_absolute() or '..' in path.parts or not re.fullmatch(r'/[a-zA-Z0-9/_.+@-]+',str(path)):
            raise ValueError('invalid unit path')
    ordering='After=local-fs.target'
    extras=''
    if PRODUCT=='unitrade' and role!='backend':
        ordering='After=kam-trade-backend.service\nRequires=kam-trade-backend.service'
        extras='Environment=TRADE_BACKEND_SOCKET=/run/kam-trade-backend/trade.sock TRADE_BACKEND_TOKEN=/run/kam-trade-backend/token\n'
    if role=='backend':
        extras=('RuntimeDirectory=kam-trade-backend\nRuntimeDirectoryMode=0700\n'
                'TimeoutStopSec=infinity\nKillMode=mixed\nCapabilityBoundingSet=\n')
    return (f'[Unit]\nDescription={PRODUCT} {role}\n{ordering}\n\n[Service]\nType=simple\n'
            f'UMask=0077\nNoNewPrivileges=yes\nWorkingDirectory={root}\nEnvironment=HERMES_HOME={home}\n'
            f'{extras}ExecStart={release}/product/bin/python -IB {root}/installer/light_runtime.py {role}\n'
            'Restart=no\n\n[Install]\nWantedBy=multi-user.target\n')

def run(ctx,*args):
    import subprocess
    return subprocess.run([str(ctx.release/'product/bin/python'),'-IB',str(ctx.source/'installer/light_runtime.py'),*args],
                          check=True, timeout=120, cwd='/',stdin=subprocess.DEVNULL,
                          env={'HOME':'/root','PATH':'/usr/bin:/bin','HERMES_HOME':str(ctx.hermes_home)})

def plan(ctx):
    files={ctx.unit_dir/name(r):render(ctx,r).encode() for r in selected(ctx)}
    from plugins.trade import trade_runtime_identity as identity
    import json, hashlib
    from .light_admission import properties
    cfg=identity.MANIFEST.parent
    manifest=identity.make_manifest(getattr(ctx,'repo',ctx.source),ctx.revision,ctx.source)
    units={r:{'scope':'system','name':name(r),'fragment':str(ctx.unit_dir/name(r)),
              'sha256':hashlib.sha256(files[ctx.unit_dir/name(r)]).hexdigest()} for r in selected(ctx)}
    light={'units':units,'profile':str(ctx.hermes_home)}
    if 'telegram' in roles(ctx):
        if ctx.gateway_unit!='hermes-gateway.service' or ctx.gateway_scope not in ('system','user'):
            raise ValueError('unsupported gateway unit identity')
        frag=getattr(ctx,'gateway_fragment',None) or properties(ctx.gateway_scope,ctx.gateway_unit,'FragmentPath')['FragmentPath']
        path=Path(frag)
        if path.name!=ctx.gateway_unit or path.resolve(strict=True)!=path: raise ValueError('invalid gateway unit fragment')
        units['telegram']={'scope':ctx.gateway_scope,'name':ctx.gateway_unit,'fragment':str(path),
                           'sha256':hashlib.sha256(path.read_bytes()).hexdigest()}
        light.update(gateway_executable_sha256=hashlib.sha256(ctx.gateway_python.read_bytes()).hexdigest(),
                     host=str(ctx.hermes_root), gateway_python=str(ctx.gateway_python))
    manifest['light_runtime']=light
    files[cfg/'build.json']=(json.dumps(manifest,sort_keys=True)+'\n').encode()
    files[cfg/'frontends.json']=(json.dumps({'roles':list(roles(ctx))})+'\n').encode()
    return files

def preflight(ctx):
    for role in roles(ctx):
        if role in WEBS: run(ctx,'check-web',role)
    run(ctx,'check-backend-host')

def verify(ctx):
    run(ctx,'verify-origins')
    for role in roles(ctx):
        if role in WEBS: run(ctx,'verify-web',role)

from contextlib import contextmanager

@contextmanager
def maintenance(ctx):
    from plugins.trade import execution_owner as authority
    import os
    # Never create a new lock over old custody. Refuse ongoing venue dispatch.
    lock=authority.owner_path().with_name('transition.lock')
    os.close(authority.open_private(lock,os.O_RDONLY))
    with authority.transition(authority.owner_path()):
        quiesce(ctx)
        yield

def quiesce(ctx):
    run(ctx,'quiesce')

def verify_backend(ctx):
    run(ctx,'verify-backend')

def prepare_custody(ctx, *, fresh):
    run(ctx,'init-pristine' if fresh else 'check-custody')
