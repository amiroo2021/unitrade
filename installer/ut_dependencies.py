"""Validate distribution metadata in the selected interpreter; do not contact venues."""
import json
import os
from pathlib import Path
import subprocess


def requirements(release, roles):
    base = [s.strip() for s in (release/'installer/requirements.txt').read_text().splitlines() if s.strip() and not s.lstrip().startswith('#')]
    base += ['hyperliquid-python-sdk==0.24.0', 'packaging', 'PyYAML']
    if 'webtrade' in roles or 'webtrade2' in roles:
        base += ['uvicorn', 'itsdangerous', 'jinja2']
    if 'telegram' in roles: base.append('python-telegram-bot')
    for ex in json.loads((release/'installer/sdk_dependencies.json').read_text())['exchanges']:
        for sdk in ex['sdks']:
            base.append(sdk['package']+'=='+sdk['version'])
            base += [d['package']+d.get('version_spec','') for d in sdk['runtime_dependencies']]
    return sorted(set(base))


PROBE = """
import sys, json
from importlib.metadata import version, PackageNotFoundError
from packaging.requirements import Requirement
assert sys.prefix != sys.base_prefix and sys.version_info >= (3,11)
bad=[]
for spec in json.loads(sys.argv[1]):
    req=Requirement(spec)
    try: ok=req.specifier.contains(version(req.name),prereleases=True)
    except PackageNotFoundError: ok=False
    if not ok: bad.append(req.name)
print(json.dumps(bad))
"""


def check(python, release, hermes, roles):
    if not (python.parent.parent/'pyvenv.cfg').is_file() or not os.access(python,os.X_OK):
        raise RuntimeError('supply an executable --python in a dedicated, provisioned venv')
    p=subprocess.run([python,'-IB','-c',PROBE,json.dumps(requirements(release,roles))],cwd='/',env={'PATH':'/usr/bin:/bin'},stdin=subprocess.DEVNULL,capture_output=True,text=True,timeout=45)
    if p.returncode: raise RuntimeError('dependency metadata probe failed (Python >=3.11, packaging, dedicated venv required)')
    bad=json.loads(p.stdout)
    if bad: raise RuntimeError('missing/incompatible distributions: '+', '.join(bad))
    if 'telegram' in roles and hermes is not None and not (hermes/'hermes_cli/main.py').is_file():
        raise RuntimeError('Telegram requires a compatible Hermes source tree')

def provision(args,release):
    """Offline only. The operator supplies a reviewed JSON wheel-name -> SHA256 lock."""
    import re
    import tempfile
    from installer.ut_system import run,safe_path
    venv=safe_path(args.venv)
    selected=args.frontends or []
    plan=dict(venv=str(venv),requirements=requirements(release,selected),network=False)
    if args.dry_run: return plan
    if not args.wheelhouse or not args.lock: raise ValueError('provide --wheelhouse and --lock (wheel filenames mapped to SHA256)')
    wheels=safe_path(args.wheelhouse); lock=json.loads(args.lock.read_text())
    if not isinstance(lock,dict) or not lock: raise ValueError('empty or invalid wheel lock')
    lines=[]
    for name,sha in lock.items():
        if not re.fullmatch(r'[A-Za-z0-9_.+-]+\.whl',name) or not isinstance(sha,str) or not re.fullmatch(r'[0-9a-f]{64}',sha): raise ValueError('invalid wheel lock entry')
        wheel=wheels/name
        if wheel.resolve()!=wheel or not wheel.is_file(): raise ValueError('missing or linked wheel')
        lines.append(wheel.as_uri()+' --hash=sha256:'+sha)
    if venv.resolve()!=venv: raise ValueError('unsafe venv destination')
    venv.mkdir(mode=0o700)  # exclusive; never change an existing Hermes interpreter
    run(['/usr/bin/python3','-IB','-m','venv',str(venv)],timeout=180)
    python=venv/'bin/python'
    with tempfile.NamedTemporaryFile(mode='w',dir=venv) as pins:
        pins.write('\n'.join(lines)+'\n'); pins.flush()
        run([str(python),'-IB','-m','pip','--isolated','--disable-pip-version-check','install','--no-index','--no-cache-dir','--no-deps','--only-binary=:all:','--require-hashes','-r',pins.name],timeout=600,env={'PIP_CONFIG_FILE':'/dev/null'})
    # Hermes sources are independently checked when actually selecting Telegram on install.
    check(python,release,None,selected)
    return plan

