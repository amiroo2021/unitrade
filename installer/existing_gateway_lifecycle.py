"""Filesystem part of existing-gateway publication; not a CLI or authority gate.

Caller holds the deployment lock and authenticates the serving home, scoped
backend binding and both revision inventories *before* entering. Staged and
installed bytes are checked independently; placement is not gateway readiness.
"""
from contextlib import contextmanager
import ctypes
import hashlib
import json
import os
from pathlib import Path
import re
import stat

from release_payload import need, syncdir, trusted

SLUG = 'unitrade-gateway'
FILES = {'plugin.yaml', '__init__.py', 'attach.py', 'contract.py', 'runtime.py', 'host-binding.json', '__pycache__'}


def inventory(directory):
    need(trusted(directory).is_dir() and stat.S_IMODE(directory.stat().st_mode) == 0o500,
         'expected sealed gateway plugin directory')
    need({p.name for p in directory.iterdir()} == FILES, 'unexpected gateway plugin files')
    result = {}
    for name in sorted(FILES):
        path = trusted(directory/name); st = path.stat()
        need(stat.S_ISREG(st.st_mode) and st.st_nlink == 1 and stat.S_IMODE(st.st_mode) == 0o400,
             'unsafe gateway plugin file')
        with path.open('rb') as stream:
            result[name] = hashlib.file_digest(stream, 'sha256').hexdigest()
    return result


def _rename(src, dst, *, exchange):
    # Both names stay valid in an update; on first install even an empty
    # concurrently created destination cannot be replaced. No copy fallback.
    rename = ctypes.CDLL(None, use_errno=True).renameat2
    rename.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
    if rename(-100, os.fsencode(src), -100, os.fsencode(dst), 2 if exchange else 1):
        err = ctypes.get_errno(); raise OSError(err, os.strerror(err))


@contextmanager
def place_plugin(home, staged, *, expected, previous=None):
    """Scoped file exchange only. On successful update staged holds the old bundle.

    `expected` / `previous` are authenticated inventories, never learned from
    the destination. Keep staging outside the discovery tree (including after
    success); do not discard it on ambiguous drift or interrupted maintenance.
    """
    need(trusted(home).is_dir(), 'missing reviewed Hermes home')
    plugins = home/'plugins'; dst = plugins/SLUG
    need(staged.name == SLUG and not staged.is_relative_to(home) and not home.is_relative_to(staged),
         'stage outside the serving home')
    need(inventory(staged) == expected, 'staged gateway plugin drift')
    created = not os.path.lexists(plugins)
    if not created: need(trusted(plugins).is_dir(), 'unsafe gateway plugins directory')
    if previous is None: need(not os.path.lexists(dst), 'unowned existing gateway plugin')
    else: need(inventory(dst) == previous, 'installed gateway plugin drift')
    need(staged.stat().st_dev == (home if created else plugins).stat().st_dev, 'atomic plugin publication requires one filesystem')
    if created: plugins.mkdir(mode=0o700)
    switched = False
    try:
        _rename(staged, dst, exchange=previous is not None); switched = True
        syncdir(staged.parent); syncdir(plugins); syncdir(home)
        if previous is not None: need(inventory(staged) == previous, 'displaced gateway plugin drift')
        need(inventory(dst) == expected, 'published gateway plugin drift')
        yield dst
        need(inventory(dst) == expected, 'published gateway plugin changed during validation')
    except BaseException:
        if switched:
            need(inventory(dst) == expected and (previous is None or inventory(staged) == previous),
                 'gateway plugin changed; both sides preserved for recovery')
            _rename(dst, staged, exchange=previous is not None)
            syncdir(staged.parent); syncdir(plugins)
        if created and not any(plugins.iterdir()): plugins.rmdir(); syncdir(home)
        raise


@contextmanager
def place_update(active, release, reviewed, output):
    """Update one already-bound plugin under the public lifecycle lock.

    `reviewed` is the release/operator-approved target binding, **not** host
    discovery output. Caller supplies fresh nondiscoverable private staging,
    retains the displaced bundle for recovery, and must run normal backend
    read-only readiness and BOTH serving origins before leaving this context.
    This function never enrolls a fresh gateway or requests authority.
    """
    try:
        from installer.existing_hermes_admission import verify_existing_gateway
    except ImportError as exc:
        raise ValueError('existing gateway backend admission unavailable') from exc
    from installer.existing_gateway_plugin.stage import stage
    import release_manage as m
    from installer.existing_gateway_activation import process_layout
    need(active and active == m.load(m.ACTIVE) and active.get('channel') == 'public' and
         active['roles'] == ['telegram'] and set(active['units']) == {'backend'},
         'existing gateway update requires its active backend-only deployment')
    prior = active['existing_hermes']
    need(prior == json.loads(active['config']['existing-hermes.json']) == m.load(m.CFG/'existing-hermes.json') and
         type(reviewed) is dict and set(reviewed) == set(prior) and
         all(reviewed[k] == v for k,v in prior.items() if k != 'plugin_binding_sha256') and
         isinstance(reviewed['plugin_binding_sha256'],str) and re.fullmatch('[0-9a-f]{64}',reviewed['plugin_binding_sha256']),
         'cannot change gateway manager/launch binding during update')
    need(release == m.BASE/'releases'/m.revision(release.name),
         'expected sealed revision and staging outside serving home')
    m.attest(release); m.attest(m.source(active))
    before = verify_existing_gateway(prior)
    home = process_layout(before.pid).home
    need(str(home)==prior['home'] and not output.is_relative_to(home), 'staging/profile binding mismatch')
    old = home/'plugins'/SLUG; previous = inventory(old)
    row = json.loads((old/'host-binding.json').read_bytes())
    need(row['release'] == str(m.source(active)) and previous['host-binding.json'] == prior['plugin_binding_sha256'],
         'installed plugin differs from active deployment')
    staged = stage(Path(row['host']), release, output)
    path = output/SLUG
    need(staged['activated'] is False and staged['plugin'] == str(path) and
         staged['binding_sha256'] == reviewed['plugin_binding_sha256'], 'staged plugin binding not approved')
    expected = {n: m.hashfile(release/'source/installer/existing_gateway_plugin/unitrade_gateway'/n)
                for n in FILES - {'host-binding.json','__pycache__'}}
    expected['__pycache__'] = hashlib.sha256(b'').hexdigest()
    expected['host-binding.json'] = reviewed['plugin_binding_sha256']
    need(verify_existing_gateway(prior) == before, 'gateway changed before placement')
    with place_plugin(home,path,expected=expected,previous=previous) as installed:
        need(verify_existing_gateway(reviewed) == before, 'gateway changed during placement')
        yield installed
        # The bootstrap observer inventories a stopped backend, so it is not
        # a post-start readiness check. Require the committed backend record,
        # native read-only status and evidence for both enrolled Telegram desks.
        after = m.load(m.ACTIVE) or {}
        need(after.get('rev') == release.name and after.get('existing_hermes') == reviewed and
             after.get('roles') == ['telegram'] and set(after.get('units', {})) == {'backend'},
             'existing gateway deployment did not commit the reviewed backend')
        from installer.ut_system import Host
        backend = Host(); status = backend.admin('status')
        need(status['mode'] == 'read-only' and status['live_writes'] is False and status['active'] == [] and
             status['unresolved'] == [] and status['journal_fault'] is False, 'backend not safely read-only')
        need(set(backend.admin('origins')) == {'backend','telegram-perp','telegram-spot'},
             'missing authenticated backend or Telegram serving origins')
