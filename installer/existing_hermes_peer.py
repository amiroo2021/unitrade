"""Observation only. Never grants origin, writer authority, or lifecycle ownership."""
from contextlib import contextmanager
from dataclasses import dataclass
import os
from pathlib import Path
import select
import socket
import struct
import sys


def _require(ok, message):
    if not ok:
        raise ValueError(message)


@contextmanager
def _peer(sock):
    pid, uid, _ = struct.unpack('3i', sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
    _require(pid > 0 and uid == 0, 'unexpected socket credentials')
    fd = sock.getsockopt(socket.SOL_SOCKET, getattr(socket, 'SO_PEERPIDFD', 77))
    try:
        poll = select.poll(); poll.register(fd, select.POLLIN)
        _require(not poll.poll(0), 'socket peer exited')
        yield pid
        _require(not poll.poll(0), 'socket peer exited')
    finally:
        os.close(fd)


@contextmanager
def _direct(address, expected_pid):
    # Distro python3-dbus, run in an isolated trusted interpreter. No bus daemon
    # routing, address from the environment, or second connection for the RPCs.
    _require(sys.flags.isolated, 'isolated, trusted observer interpreter required')
    from dbus.connection import Connection
    conn = Connection(address)
    try:
        with socket.fromfd(conn.get_unix_fd(), socket.AF_UNIX, socket.SOCK_STREAM) as sock:
            with _peer(sock) as pid:
                _require(pid == expected_pid, 'unexpected manager peer')
                yield conn
    finally:
        conn.close()


def _systemd_executable(pid):
    installed = os.stat('/usr/lib/systemd/systemd')
    if installed.st_uid != 0 or installed.st_mode & 0o022: return False
    try: return os.path.samestat(installed, os.stat(f'/proc/{pid}/exe'))
    except PermissionError:
        # In the capability-stripped backend the kernel can hide other root
        # executable links. Trust PID1's own socket and only its authenticated
        # user@0.service MainPID on the fixed private user-manager connection.
        # A different listener is rejected by the held socket peer pidfd.
        return _group(os.getppid()) == '/system.slice/kam-trade-backend.service'


@contextmanager
def _manager(address, pid):
    with _direct(address, pid) as conn:
        _require(_systemd_executable(pid), 'unexpected manager executable')
        yield conn
        _require(_systemd_executable(pid), 'manager executable changed')


_GATEWAY = 'hermes-gateway.service'
_USER = '/user.slice/user-0.slice/user@0.service'
_SYSTEMD = 'org.freedesktop.systemd1'


@dataclass(frozen=True)
class Observation:
    scope: str
    pid: int
    generation: str
    invocation_id: str
    cgroup: str
    fragment: str
    dropins: tuple[str, ...]


def _record(conn, name):
    path = conn.call_blocking(_SYSTEMD, '/org/freedesktop/systemd1', _SYSTEMD+'.Manager',
                              'GetUnit', 's', (name,), timeout=3)
    # No GetAll: service properties may include environment values or secret arguments.
    def field(iface, key):
        return conn.call_blocking(_SYSTEMD, path, 'org.freedesktop.DBus.Properties',
                                  'Get', 'ss', (_SYSTEMD+'.'+iface, key), timeout=3)
    keys = 'Id ActiveState LoadState SubState NeedDaemonReload FragmentPath DropInPaths UnitFileState InvocationID'
    row = {k: field('Unit', k) for k in keys.split()}
    row.update({k: field('Service', k) for k in ('MainPID', 'ControlGroup')})
    _require((row['Id'],row['LoadState'],row['ActiveState'],row['SubState']) ==
             (name,'loaded','active','running'), 'unit is not running')
    _require(not row['NeedDaemonReload'] and Path(row['FragmentPath']).is_absolute(), 'stale or transient unit')
    _require(row['MainPID'] > 1 and len(row['InvocationID']) == 16 and any(row['InvocationID']),
             'missing manager generation')
    return row


def _group(pid):
    lines = Path(f'/proc/{pid}/cgroup').read_text().splitlines()
    _require(len(lines) == 1 and lines[0].startswith('0::/'), 'expected unified cgroup')
    return lines[0][3:]


@contextmanager
def _unit(conn, name, groups, *, manager=False):
    row = _record(conn, name)
    cg, pid = str(row['ControlGroup']), int(row['MainPID'])
    _require(cg in groups and (manager or row['UnitFileState']=='enabled'), 'unexpected unit placement or state')
    if manager:
        # PID 1 supplies the effective launch program. This does not depend on
        # the cap-stripped backend having ptrace access to the user manager.
        path = conn.call_blocking(_SYSTEMD, '/org/freedesktop/systemd1', _SYSTEMD+'.Manager',
                                  'GetUnit', 's', (name,), timeout=3)
        launch = conn.call_blocking(_SYSTEMD, path, 'org.freedesktop.DBus.Properties',
                                    'Get', 'ss', (_SYSTEMD+'.Service','ExecStart'), timeout=3)
        _require(len(launch)==1 and os.path.samefile(str(launch[0][0]), '/usr/lib/systemd/systemd')
                 and list(launch[0][1][1:]) == ['--user'], 'unexpected root-user manager launch')
    expected = cg+'/init.scope' if manager else cg
    fd = os.pidfd_open(pid)
    try:
        poll = select.poll(); poll.register(fd, select.POLLIN)
        _require(not poll.poll(0) and _group(pid)==expected, 'MainPID/cgroup mismatch')
        yield row
        _require(row == _record(conn, name) and _group(pid)==expected and not poll.poll(0),
                 'unit changed during observation')
    finally:
        os.close(fd)


def observe(scope):
    """Read one named scope. Does not assert the opposite scope is absent/fenced."""
    from .release_namespace import initial_namespaces
    _require(scope in ('system','user'), 'explicit system or root-user scope required')
    initial_namespaces()
    def gateway(conn, groups):
        with _unit(conn, _GATEWAY, groups) as row:
            pid = int(row['MainPID'])
            boot = Path('/proc/sys/kernel/random/boot_id').read_text().strip()
            ticks = int(Path(f'/proc/{pid}/stat').read_text().rsplit(')',1)[1].split()[19])
            return Observation(scope, pid, f'{boot}:{ticks}', bytes(row['InvocationID']).hex(),
                               str(row['ControlGroup']), str(row['FragmentPath']), tuple(map(str,row['DropInPaths'])))
    with _manager('unix:path=/run/systemd/private', 1) as system:
        if scope == 'system':
            return gateway(system, {'/system.slice/'+_GATEWAY})
        with _unit(system, 'user@0.service', {_USER}, manager=True) as user:
            with _manager('unix:path=/run/user/0/systemd/private', int(user['MainPID'])) as conn:
                return gateway(conn, {_USER+'/'+_GATEWAY, _USER+'/app.slice/'+_GATEWAY})


def observe_connected_gateway(scope, conn):
    """Correlate an accepted UNIX socket, not a PID or identity in its payload.

    A point-in-time process observation only; retain the normal per-operation
    pidfd, origin, registration, cgroup, epoch and custody checks at admission.
    """
    with _peer(conn) as pid:
        row = observe(scope)
        _require(row.pid == pid, 'socket peer is not gateway MainPID')
        return row
