"""Read-only registration ABI inspection; unknown code is never executed."""
import ast
import hashlib
import json
from pathlib import Path

SLUG = 'unitrade-gateway'
ADAPTER = 'plugins/platforms/telegram/adapter.py'
RAW = '42cf457e2de698458b5296c74bf18f993c59e8b67be887a2c0037097e6a8f447'
# Exact locked adapter with the single factory call moved into _register_handlers.
RETRY_SAFE = 'f625ebd1f3bc46e7e38e7240c4c02b030a30f1dc4c44fea08346327c937d033c'
HOST_FILES = {
    'gateway/platforms/base.py': 'd2c568f15262aa7df5afbc90348e7247c5683759e2d0b04d4008f73b116b5d88',
    'gateway/run_adapters.py': '097b5b07cd6e468764b887000820efc306d05036f28ee9689c499cff0935d22d',
    'gateway/run_startup.py': 'cc81321c37a1112163cbce2fb53136154a4fbf61475636450f383d6bd6e532ac',
    'hermes_cli/plugins.py': '0e2d82b1abcbda95d4c96c40daef0887d728bfd12a1e0c9bc155d0ebd335fc70',
    'hermes_cli/plugins_discovery.py': '53455c08695e1422fc53e0240abb0724f8c20571775a0b81033cf647a02f3a1c',
    'hermes_cli/plugins_loader.py': '2f686848b181448fda0f5b3c45fbdf0201a8890568773d00d7b31be2a91aaad3',
    'hermes_cli/plugins_manifest.py': '30554b9054c9bf3b97f9cd706aa2abb17d8c3edc8bc22dbe5940d6299b170170',
    'hermes_cli/plugins_state.py': '8769736eef903c9c68060d1775c5f2c6638567d3a6d2aca18c9297c26cb3bd3c',
}

def digest(data): return hashlib.sha256(data).hexdigest()

WHEEL = 'f80187704a0306ce367d7f4265df6e60e582bd7adfe8aca3ebe210ca10bb68e7'
VERSION = '0.1.0a6'
SITE = Path('product/lib/python3.11/site-packages')


def product_origin(release,index):
    source=release/'source'
    def read(name):
        p=source/name; body=p.read_bytes()
        if p.resolve()!=p or digest(body)!=index['source/'+name][1]:raise ValueError('product metadata is not sealed')
        return body
    product=json.loads(read('RELEASE.json'));origin=json.loads(read('installer/tradecore-origin.json'))
    pin=read('installer/tradecore-pilot.lock').decode().strip()
    prefix=str(SITE)+'/'
    inventory={name[len(prefix):]:entry[1] for name,entry in index.items() if name.startswith(prefix+'tradecore/') and entry[1]!='dir'}
    if (product['product']!='unitrade' or product['wheel_sha256']!=WHEEL or origin['version']!=VERSION or
            origin['wheel_sha256']!=WHEEL or pin!=f'tradecore=={VERSION} --hash=sha256:{WHEEL}' or
            inventory!=origin['files'] or 'tradecore/__init__.py' not in inventory):
        raise ValueError('unsupported product or sealed wheel inventory')
    return origin


def discover(host):
    files = {}
    for name in (*HOST_FILES, ADAPTER):
        path = host/name
        files[name] = digest(path.read_bytes()) if path.is_file() and path.resolve()==path.absolute() else None
    methods = set()
    candidates = [str(rel) for rel in (ADAPTER, 'gateway/platforms/telegram.py',
                  'gateway/platforms/telegram/adapter.py') if (host/rel).is_file()]
    for rel in ('hermes_cli/plugins.py','hermes_cli/plugins/context.py','hermes_cli/plugins/__init__.py'):
        manager = host/rel
        if not manager.is_file() or manager.resolve()!=manager.absolute():continue
        try: tree = ast.parse(manager.read_bytes())
        except (SyntaxError, ValueError):continue
        for node in ast.walk(tree):
            if isinstance(node, ast.ClassDef) and node.name == 'PluginContext':
                methods.update(n.name for n in node.body if isinstance(n, ast.FunctionDef) and n.name.startswith('register_'))
    status = 'unknown-gateway-registration'
    if all(files[k] == v for k,v in HOST_FILES.items()):
        status = {RAW:'initial-application-only',RETRY_SAFE:'per-application-factory',
                  '6d36bddc8c5d65619aee06d0ed7950879b7278c18496260780a3ef2b15ceb969':'legacy-trade-routes-present'}.get(files[ADAPTER],status)
    return dict(schema=1,status=status,supported=status in ('per-application-factory','initial-application-only'),factories=sorted(methods),adapter_candidates=candidates,files=files)
