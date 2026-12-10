"""Verify a reviewed installed gateway and bind its actual accepted socket.

No unmanaged/operator data-plane exception. Ownership is never granted at startup.
"""
from contextlib import nullcontext
import hashlib
import os
from pathlib import Path
import re
import stat
import subprocess
from threading import Lock

from . import existing_hermes_peer as peer, release_namespace
from .release_payload import trusted, BASE, hashfile, revision
from plugins.trade import backend_admin as admin

SURFACES = frozenset({'telegram-perp', 'telegram-spot', 'backend'})
_PINS = ('fragment_sha256', 'executable_sha256', 'plugin_binding_sha256')


def _check_binding(binding):
    if (type(binding) is not dict or set(binding) != {'schema','scope','unit','home',*_PINS} or
            type(binding['schema']) is not int or binding['schema'] != 1 or binding['unit'] != peer._GATEWAY or
            not isinstance(binding['home'],str) or not Path(binding['home']).is_absolute() or
            binding['scope'] not in ('system','user') or not all(isinstance(binding[k],str) and
            re.fullmatch('[0-9a-f]{64}',binding[k]) for k in _PINS)):
        raise ValueError('invalid existing gateway binding')


def _installed(binding, managed):
    # Only the release's reviewed discovery code, never installed plugin code.
    try:
        from .existing_gateway_plugin.unitrade_gateway import contract
    except ImportError as exc:
        raise ValueError('release lacks reviewed gateway registration contract') from exc
    _verify_plugin_files(binding, managed, contract)


def _verify_plugin_files(binding, managed, contract):
    files = {'plugin.yaml','__init__.py','attach.py','runtime.py','contract.py'}
    package = trusted(Path(binding['home'])/'plugins'/'unitrade-gateway')
    if stat.S_IMODE(package.stat().st_mode)!=0o500: raise ValueError('mutable installed plugin directory')
    if {p.name for p in package.iterdir()} != files|{'host-binding.json','__pycache__'}:
        raise ValueError('unexpected installed plugin contents')
    for p in package.iterdir():
        st = trusted(p).stat()
        if not stat.S_ISREG(st.st_mode) or stat.S_IMODE(st.st_mode)!=0o400 or st.st_nlink!=1:
            raise ValueError('mutable installed plugin')
        if p.name == '__pycache__' and st.st_size != 0:
            raise ValueError('invalid plugin bytecode barrier')
    raw = (package/'host-binding.json').read_bytes()
    if hashlib.sha256(raw).hexdigest() != binding['plugin_binding_sha256']: raise ValueError('plugin binding drift')
    row = admin.identity.origin_json(raw)
    if (set(row) != {'schema','slug','host','host_files','release','revision','seal_sha256'} or
            type(row['schema']) is not int or row['schema'] != 1 or row['slug'] != package.name):
        raise ValueError('invalid installed plugin binding')
    release = trusted(BASE/'releases'/revision(row['revision']))
    if str(release) != row['release'] or managed and release != Path(__file__).resolve().parents[2]:
        raise ValueError('plugin belongs to a different release')
    seal = trusted(release/'seal.json')
    if hashfile(seal) != row['seal_sha256']: raise ValueError('release seal drift')
    index = admin.identity.origin_json(seal.read_bytes())
    for name in files:
        rel = 'source/installer/existing_gateway_plugin/unitrade_gateway/'+name
        if hashfile(package/name) != index[rel][1] or hashfile(trusted(release/rel)) != index[rel][1]:
            raise ValueError('installed plugin differs from sealed source')
    host = trusted(Path(row['host']))
    for name in (*contract.HOST_FILES,contract.ADAPTER): trusted(host/name)
    status = contract.discover(host)
    if not status['supported'] or status['files'] != row['host_files']: raise ValueError('unapproved host dispatch')


def _inspect(binding, managed, *, live=False):
    # Keep distro python3-dbus outside the sealed interpreter. No inherited
    # environment/site initialization, client-selectable helper or bus address.
    helper = Path(__file__).with_name('existing_hermes_inventory.py')
    result = subprocess.run(['/usr/bin/python3', '-ISB', str(helper), 'live' if live else 'backend' if managed else 'bootstrap',
                             binding['scope'], binding['fragment_sha256'], binding['executable_sha256']],
                            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                            env={'PATH':'/usr/bin:/bin','LC_ALL':'C'}, cwd='/', timeout=15, check=True)
    row = admin.identity.origin_json(result.stdout)
    row['dropins'] = tuple(row['dropins'])
    observation = peer.Observation(**row)
    if observation.scope != binding['scope'] or observation.dropins:
        raise ValueError('unexpected existing gateway observation')
    from .existing_hermes_inventory import check_groups
    from .ut_system import standalone
    backend_pid = os.getpid() if managed else None
    groups = admin._cgroup_tree(admin.CGROUP_ROOT, admin.MOUNTINFO)
    check_groups(admin.CGROUP_ROOT, groups, observation, backend_pid, live=live)
    standalone(Path('/proc'), {backend_pid, observation.pid, os.getpid()})
    return observation


def verify_existing_gateway(binding, *, conn=None, installed=True, live=False):
    """Pre-placement may skip plugin bytes; no observation alone grants authority."""
    _check_binding(binding)
    managed = release_namespace.captured()
    if managed: release_namespace.verify()
    with peer._peer(conn) if conn is not None else nullcontext(None) as pid:
        if not installed and (managed or conn is not None or live):
            raise ValueError('pre-placement inventory only permitted offline')
        if live and not managed: raise ValueError('live inventory requires the serving backend')
        row = _inspect(binding, managed, live=live)
        if pid is not None and pid != row.pid: raise ValueError('peer is not selected gateway MainPID')
        home = trusted(Path(binding['home']))
        if not managed:
            from .existing_gateway_activation import process_layout
            if process_layout(row.pid).home != home: raise ValueError('gateway profile differs')
        else:
            # No cross-process environment access in the stripped backend.
            # Correlate the selected profile's stock PID record with the manager.
            record = admin.identity.origin_json(trusted(home/'gateway.pid').read_bytes())
            if (record.get('kind'),record.get('pid'),record.get('start_time'),record.get('hermes_home')) != (
                    'hermes-gateway',row.pid,int(row.generation.split(':')[-1]),str(home)):
                raise ValueError('gateway profile differs')
        if installed: _installed(binding, managed)
        return row


class Admission:
    def __init__(self, binding, manifest, manifest_path, runtime, epoch):
        _check_binding(binding)
        self.binding = binding
        self.manifest = manifest
        self.manifest_path = manifest_path
        self.runtime = runtime
        self.epoch = epoch
        self._registered = None
        self._reports = {}
        self._lock = Lock()

    def _configuration(self):
        path = trusted(self.manifest_path.with_name('existing-hermes.json'))
        st = path.stat()
        if (not stat.S_ISREG(st.st_mode) or stat.S_IMODE(st.st_mode)!=0o600 or st.st_nlink!=1 or
                admin.identity.origin_json(path.read_bytes()) != self.binding or
                admin.identity.origin_json(self.manifest_path.read_bytes()) != self.manifest or
                admin.identity.required_surfaces(self.manifest_path.with_name('frontends.json')) != SURFACES):
            raise RuntimeError('existing gateway selection or build changed')

    def _measure(self, row, *, live=False):
        self._configuration()
        reports = admin.verify_migrated(self.manifest, self.runtime, existing_gateway=row,
                                        surfaces=SURFACES, epoch=self.epoch)
        if set(reports) != SURFACES or any((reports[s]['pid'], reports[s]['generation']) != (row.pid, row.generation)
                                          for s in SURFACES - {'backend'}):
            raise RuntimeError('missing current existing gateway routes')
        self._configuration()
        if verify_existing_gateway(self.binding, live=live) != row:
            raise RuntimeError('existing gateway or writer inventory changed')
        return reports

    def ready(self):
        with self._lock:
            if self._registered is None: raise RuntimeError('current existing gateway not registered')
            return self._measure(self._registered)

    def fenced(self):
        # Called under the existing operator transition, never during bootstrap.
        # A missing manager or legacy mask is NOT a usable live writer fence.
        with self._lock:
            if any(os.path.lexists(BASE/name) for name in ('first-install.json','pending.json')):
                raise RuntimeError('installation or maintenance not committed')
            if self._registered is None: raise RuntimeError('current existing gateway not registered')
            self._measure(self._registered, live=True)
        return True

    def admit(self, conn, desk, *, frontend_only=False, live_write=False, refresh=False):
        if desk not in ('spot', 'perp'): return False
        with peer._peer(conn) as pid, self._lock:
            if frontend_only:
                row = verify_existing_gateway(self.binding, conn=conn)
                # Stock PTB can rebuild the application in the same process.
                # Never enroll a new process/manager generation while acquired.
                if refresh and self._registered != row: return False
                self._reports = self._measure(row, live=refresh)
                self._registered = row
            else:
                # Reads/status use the already registered, socket-bound process
                # generation. No repeated cold wheel measurement per progress poll.
                row = self._registered
                if (row is None or pid != row.pid or admin.identity.generation(pid) != row.generation or
                        peer._group(pid) != row.cgroup or (self.runtime/'epoch').read_text() != self.epoch):
                    return False
                if live_write: self._measure(row, live=True)
                else:
                    for surface in SURFACES - {'backend'}:
                        path = self.runtime/f'{surface}.{pid}.origins.json'
                        if admin.identity.origin_json(path.read_bytes()) != self._reports[surface]: return False
        return True
