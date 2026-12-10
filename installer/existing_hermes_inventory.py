"""Read-only inventory helper for the sealed backend. Never start/mask a unit."""
from dataclasses import asdict
import hashlib
import json
import os
from pathlib import Path
import stat
import sys

if __name__ == '__main__':
    if not (sys.flags.isolated and sys.flags.no_site):
        raise SystemExit('isolated distro interpreter required')
    sys.path.extend((str(Path(__file__).resolve().parents[1]), '/usr/lib/python3/dist-packages'))

from installer import existing_hermes_peer as peer
from installer.release_payload import trusted
from installer.ut_system import BACK, MIGRATED, UNITS


NAMES = {unit for _,unit in (*UNITS.values(), *MIGRATED.values(), BACK)} | {
    'trade-web.service', *('kam-classic-'+r+'.service' for r in MIGRATED)}


def check_groups(root, groups, row, backend_pid, *, live=True):
    gateway = root/row.cgroup.lstrip('/')
    backend = root/'system.slice'/BACK[1]
    if backend_pid is not None and backend not in groups:
        raise ValueError('missing backend cgroup')
    members = (gateway/'cgroup.procs').read_text().splitlines()
    if gateway not in groups or str(row.pid) not in members or live and members != [str(row.pid)]:
        raise ValueError('gateway cgroup is not exclusive')
    for group in groups:
        if group == gateway: continue
        if group == backend and backend_pid is not None:
            if str(backend_pid) not in (group/'cgroup.procs').read_text().splitlines():
                raise ValueError('unexpected backend cgroup')
            continue
        if group.name in NAMES or live and gateway in group.parents:
            entries = [x.split() for x in (group/'cgroup.events').read_text().splitlines()]
            if [x for x in entries if x[:1]==['populated']] != [['populated','0']]:
                raise ValueError('competing writer cgroup')


def inactive(conn, name, persistent_mask, *, allow_dormant_gateway=False):
    from dbus.exceptions import DBusException
    def rpc(method):
        return conn.call_blocking(peer._SYSTEMD, '/org/freedesktop/systemd1', peer._SYSTEMD+'.Manager',
                                  method, 's', (name,), timeout=3)
    try: state = str(rpc('GetUnitFileState'))
    except DBusException as e:
        if e.get_dbus_name() not in ('org.freedesktop.DBus.Error.FileNotFound',
                                     'org.freedesktop.systemd1.NoSuchUnitFile'): raise
        state = 'not-found'
    dormant = allow_dormant_gateway and name == peer._GATEWAY and state == 'disabled' and not persistent_mask
    if not dormant and state not in (('masked',) if persistent_mask else ('masked','not-found')):
        raise ValueError('competing writer file is not fenced')
    try: path = rpc('GetUnit')
    except DBusException as e:
        if e.get_dbus_name() == 'org.freedesktop.systemd1.NoSuchUnit': return
        raise
    for iface,key,expected in [('Unit','Id',name),('Unit','LoadState','loaded' if dormant else state),('Unit','ActiveState','inactive'),
                              ('Unit','SubState','dead'),('Service','MainPID',0),('Unit','NeedDaemonReload',False)]:
        value = conn.call_blocking(peer._SYSTEMD,path,'org.freedesktop.DBus.Properties','Get','ss',
                                   (peer._SYSTEMD+'.'+iface,key),timeout=3)
        if value != expected: raise ValueError('competing writer is not fenced')


def digest(path):
    with path.open('rb') as f:
        st = os.fstat(f.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_uid != 0 or st.st_mode & 0o022:
            raise ValueError('untrusted gateway artifact')
        h = hashlib.sha256()
        for chunk in iter(lambda: f.read(1 << 20), b''): h.update(chunk)
        return h.hexdigest()


def user_manager_absent(system):
    """PID 1 must confirm absence; a failed user-bus connection is not evidence."""
    from dbus.exceptions import DBusException
    try:
        path = system.call_blocking(peer._SYSTEMD, '/org/freedesktop/systemd1', peer._SYSTEMD+'.Manager',
                                    'GetUnit', 's', ('user@0.service',), timeout=3)
    except DBusException as exc:
        if exc.get_dbus_name() != 'org.freedesktop.systemd1.NoSuchUnit': raise
    else:
        for iface, key, expected in [('Unit','ActiveState','inactive'), ('Unit','SubState','dead'), ('Service','MainPID',0)]:
            value = system.call_blocking(peer._SYSTEMD, path, 'org.freedesktop.DBus.Properties', 'Get',
                                         'ss', (peer._SYSTEMD+'.'+iface, key), timeout=3)
            if value != expected: return False
    return all(not os.path.lexists(x) for x in ('/run/user/0/systemd/private','/run/user/0/bus'))


def inspect(mode, scope, fragment_hash, exe_hash):
    if mode not in ('bootstrap','backend','live'): raise ValueError('unexpected inventory context')
    backend_pid = None if mode == 'bootstrap' else os.getppid()
    if backend_pid is not None and peer._group(backend_pid) != '/system.slice/'+BACK[1]:
        raise ValueError('backend parent required')
    row = peer.observe(scope)
    fragment = trusted(Path(row.fragment))
    if fragment.name != peer._GATEWAY or row.dropins or digest(fragment) != fragment_hash:
        raise ValueError('gateway fragment differs')
    # The sealed backend has no ptrace capability. A fresh install checks the
    # actual process image here; the registered gateway checks its own image
    # before publishing the backend-epoch reports (not an ambient PATH lookup).
    if mode == 'bootstrap' and digest(Path(f'/proc/{row.pid}/exe')) != exe_hash:
        raise ValueError('gateway executable differs')
    def inventory(domain, conn):
        for name in sorted(NAMES):
            unit = domain,name
            if unit == (scope,peer._GATEWAY) or unit == BACK and backend_pid is not None: continue
            inactive(conn,name,persistent_mask=mode == 'live' and unit in UNITS.values(),
                     allow_dormant_gateway=mode != 'live' and domain != scope and name == peer._GATEWAY)
    with peer._manager('unix:path=/run/systemd/private',1) as system:
        inventory('system',system)
        if scope == 'system' and user_manager_absent(system):
            if mode == 'live': raise ValueError('cannot verify persistent root-user writer fences without its manager')
        else:
            with peer._unit(system,'user@0.service',{peer._USER},manager=True) as controller:
                with peer._manager('unix:path=/run/user/0/systemd/private',int(controller['MainPID'])) as user:
                    inventory('user',user)
    if peer.observe(scope) != row: raise ValueError('existing gateway changed')
    return row


if __name__ == '__main__':
    print(json.dumps(asdict(inspect(*sys.argv[1:]))))
