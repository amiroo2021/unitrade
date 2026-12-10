"""A root-selected, offline Telegram extension. No discovery or executable installer hooks."""
import hashlib
import json
import os
from pathlib import Path
import re
import stat

from release_payload import need, trusted

# Deliberately outside the checkout, managed profiles and backup/configuration trees.
SELECTION = Path('/etc/unitrade-telegram-extension')
RECEIPT = 'telegram-extension.json'


def regular(path):
    st = trusted(path).lstat()
    need(stat.S_ISREG(st.st_mode) and st.st_nlink == 1, 'unsafe extension file')
    return path


def selection(root=SELECTION):
    try: root.lstat()
    except FileNotFoundError:
        return None
    st = trusted(root).stat()
    need(stat.S_ISDIR(st.st_mode) and stat.S_IMODE(st.st_mode) == 0o700, 'unsafe extension directory')
    return regular(root / 'manifest.json').read_bytes()


def stage_members(root, served, members, locked):
    """Never merge an extension into an upstream Python package or replace a file."""
    namespaces = {n.removesuffix('.py') if '/' not in n else '/'.join(n.split('/')[:2]) for n in members}
    for ns in namespaces:
        need(not any(n == ns or n == ns + '.py' or n.startswith(ns + '/') for n in locked),
             'extension overlaps locked gateway namespace')
    for name, digest in members.items():
        body = regular(root / name).read_bytes()
        need(hashlib.sha256(body).hexdigest() == digest, 'extension file hash mismatch')
        out = served / name
        out.parent.mkdir(parents=True, exist_ok=True)
        with out.open('xb') as stream:
            stream.write(body)


def parse(raw):
    def unique(pairs):
        obj = dict(pairs); need(len(obj) == len(pairs), 'duplicate manifest key'); return obj
    m = json.loads(raw, object_pairs_hook=unique)
    need(isinstance(m, dict) and set(m) == {'schema','plugin','gateway_lock','wired','adapter','members','storage'}
         and type(m['schema']) is int and m['schema'] == 1, 'invalid extension manifest')
    plugin = m['plugin']; members = m['members']
    need(re.fullmatch(r'[a-z][a-z0-9-]{0,62}', plugin) and plugin != 'trade' and isinstance(members, dict), 'invalid extension package')
    prefix = 'plugins/' + plugin + '/'
    need({prefix+'__init__.py', prefix+'plugin.yaml'} <= members.keys(), 'incomplete extension package')
    for n in members:
        need(re.fullmatch(r'[a-z][a-z0-9_]*_intake\.py', n) or n == prefix+'plugin.yaml' or
             (n.startswith(prefix) and re.fullmatch(r'(?:[A-Za-z_]\w*/)*[A-Za-z_]\w*\.py', n[len(prefix):], re.ASCII)),
             'invalid extension member')
    for h in [m['gateway_lock'],m['wired'],m['adapter'],*members.values()]:
        need(isinstance(h,str) and re.fullmatch('[a-f0-9]{64}', h), 'invalid extension digest')
    storage(m['storage']); return m


_UNSPECIFIED = object()


def sealed(dest, *, selected=_UNSPECIFIED):
    path = dest / RECEIPT
    raw = regular(path).read_bytes() if os.path.lexists(path) else None
    if selected is not _UNSPECIFIED:
        need(raw == selected, 'release was staged with a different Telegram extension selection')
    return None if raw is None else parse(raw)


def storage(s):
    need(isinstance(s, dict) and set(s) == {'data', 'report', 'caches', 'readonly', 'report_env'}, 'invalid storage contract')
    paths = []
    for k in ('data', 'report'):
        p = Path(s[k]); paths.append(p)
        need(str(p) == s[k] and p.anchor == '/' and len(p.parts) >= 4 and p.parts[1] in ('root', 'srv')
             and all(re.fullmatch(r'[A-Za-z0-9_.-]+', part) and part not in ('.','..') for part in p.parts[1:]),
             'unsafe storage directory')
    a, b = paths
    need(not a.is_relative_to(b) and not b.is_relative_to(a), 'overlapping storage directories')
    c = s['caches']; need(isinstance(c, dict) and 1 <= len(c) <= 16, 'invalid cache selection')
    need(all(re.fullmatch(r'[A-Z][A-Z0-9_]*_CACHE_PATH', k) for k in c)
         and re.fullmatch(r'[A-Z][A-Z0-9_]*_REPORT_PATH', s['report_env']), 'unsafe storage variable')
    names = [*c.values(), s['readonly']]
    need(len(set(names)) == len(names) and all(re.fullmatch(r'[A-Za-z0-9_-]+\.sqlite', n) for n in names),
         'unsafe or overlapping cache basename')
    return s


def directives(ext):
    if ext is None: return []
    s = ext['storage']; data = Path(s['data'])
    return [*(f'Environment={k}={data/n}' for k,n in sorted(s['caches'].items())),
            f"Environment={s['report_env']}={s['report']}", f'ReadWritePaths={data}',
            f"ReadOnlyPaths={data/s['readonly']}", f"ReadWritePaths={s['report']}"]


def check_layout(ext, *, serving):
    if ext is None: return
    s = ext['storage']; data, report = trusted(s['data']), trusted(s['report'])
    need(data.is_dir() and report.is_dir(), 'missing extension storage directories')
    caches = set(s['caches'].values()); protected = s['readonly']; names = set(os.listdir(data))
    required = caches | {protected}
    allowed = required | {n+suffix for n in caches for suffix in ('-journal', '-wal', '-shm')}
    need(required <= names <= allowed, 'unreviewed extension cache layout')
    for n in names: regular(data/n)
    if serving:
        def ro(p): return bool(os.statvfs(p).f_flag & os.ST_RDONLY)
        need(all(ro(p) for p in (data.parent, data.parent.parent, report.parent, data/protected)),
             'missing extension read-only boundary')
        need(not any(ro(p) for p in (data, report, *(data/n for n in names-{protected}))),
             'extension storage not writable')
        env = {k:str(data/n) for k,n in s['caches'].items()}; env[s['report_env']] = str(report)
        need(all(os.environ.get(k) == v for k,v in env.items()), 'unexpected extension storage environment')
