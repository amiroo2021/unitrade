"""Read-only public bootstrap diagnostics. No venue clients, tokens or admin RPCs.

Run with /usr/bin/python3 -IB installer/host_capabilities.py in the public checkout.
This is a prerequisite check, never a substitute for the managed runtime fences.
"""
import errno
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import select
import socket
import struct
import subprocess
import sys

PRODUCT = 'unitrade'
CG = Path('/sys/fs/cgroup')
ENV = {'PATH': '/usr/bin:/bin', 'HOME': '/root', 'XDG_RUNTIME_DIR': '/run/user/0', 'LC_ALL': 'C'}
# Tagged empty_groups (both products) and release_namespace (UniTrade). Upstream
# v6.8/v6.12 include/linux/proc_ns.h; v6.18+ include/uapi/linux/nsfs.h has
# the same two reserved values. v6.8 fs/proc/generic.c allocates dynamic inums
# starting at 0xf0000000. Never learn initial IDs from local /proc/1 or uname.
NS = {'pid': (0x20000000, 0xeffffffc), 'cgroup': (0x02000000, 0xeffffffb)}


def command(*args):
    return subprocess.run(args, env=ENV, cwd='/', stdin=subprocess.DEVNULL,
                          capture_output=True, text=True, timeout=8, check=False)


class ProbeFailure(ValueError):
    """Deliberately safe operator diagnostic (no raw subprocess output)."""


def need(ok, detail):
    if not ok:
        raise ProbeFailure(detail)


def check(label, fn, remedy) -> tuple[str, str, str]:
    try:
        return ('OK', label, fn())
    except (OSError, ValueError, subprocess.TimeoutExpired) as exc:
        reason = (errno.errorcode.get(exc.errno or 0, 'OSERROR') if isinstance(exc, OSError)
                  else str(exc) if isinstance(exc, ProbeFailure) else type(exc).__name__)
        return ('BLOCK', label, reason + '; ' + remedy)


def context():
    need(os.geteuid() == 0, 'not running as root')
    need(Path('/proc/1/comm').read_text().strip() == 'systemd', 'PID 1 is not systemd')
    need(os.uname().machine == 'x86_64', 'locked wheels are for Linux x86_64')
    return 'x86_64, UID 0, systemd PID 1'


def check_inode(name, kind, ino):
    expected_kind, expected_ino = NS[name]
    need((kind, ino) == (expected_kind, expected_ino),
         f'observed type={kind:#x} inode={ino:#x}; release expected type={expected_kind:#x} inode={expected_ino:#x}')


def namespace(name):
    fd = os.open('/proc/thread-self/ns/' + name, os.O_RDONLY | os.O_CLOEXEC)
    try:
        st = os.fstat(fd)
        check_inode(name, fcntl.ioctl(fd, 0xb703), st.st_ino)  # NS_GET_NSTYPE
        need(os.path.samestat(st, os.stat('/proc/1/ns/' + name)), 'PID 1 namespace differs')
        return f'type and reserved inode {st.st_ino:#x} match PID 1'
    finally:
        os.close(fd)


def mount_id(text):
    rows = [r for r in (line.split() for line in text.splitlines()) if len(r) > 5 and
            (r[4] == str(CG) or r[4].startswith(str(CG) + '/'))]
    need(len(rows) == 1 and rows[0][3:5] == ['/', str(CG)] and
         '-' in rows[0] and rows[0][rows[0].index('-')+1:][:1] == ['cgroup2'],
         'missing, partial, or overmounted cgroup2 hierarchy')
    return rows[0][0]


def hierarchy():
    mid = mount_id(Path('/proc/self/mountinfo').read_text())
    fd = os.open(CG, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        info = dict(l.split(':', 1) for l in Path(f'/proc/self/fdinfo/{fd}').read_text().splitlines())
        need(info.get('mnt_id', '').strip() == mid, 'visible mount differs from mountinfo')
    finally:
        os.close(fd)
    for name in ('cgroup.procs', 'cgroup.controllers'):
        (CG/name).read_bytes()
    def failed(exc): raise exc
    for _ in os.walk(CG, onerror=failed): pass
    return 'whole v2 root visible and traversable'


def bound_peer(sock, expected):
    peer = struct.unpack('3i', sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
    need(peer[:2] == expected, 'unexpected socket peer PID/UID')
    fd = sock.getsockopt(socket.SOL_SOCKET, getattr(socket, 'SO_PEERPIDFD', 77))
    try:
        poll = select.poll(); poll.register(fd, select.POLLIN)
        need(not poll.poll(0), 'peer pidfd not live')
        # Works with anon_inode pidfds on 6.8 and pidfs on newer kernels;
        # do not assume two descriptors for the same process share an inode.
        info = Path(f'/proc/self/fdinfo/{fd}').read_text().splitlines()
        need([l.split() for l in info if l.startswith('Pid:')] == [['Pid:', str(expected[0])]],
             'peer pidfd not bound to SO_PEERCRED PID in this procfs view')
        need(not poll.poll(0), 'peer exited during observation')
        return 'SO_PEERCRED matches live, pollable SO_PEERPIDFD'
    finally:
        os.close(fd)


def socketpair():
    left, right = socket.socketpair()
    with left, right:
        return bound_peer(left, (os.getpid(), os.geteuid()))


def manager_peer():
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
        sock.settimeout(2); sock.connect('/run/systemd/private')
        return bound_peer(sock, (1, 0))  # connect only; send no messages


def unit(scope, name, fields):
    p = command('/usr/bin/systemctl', '--'+scope, 'show', '--all', *['--property='+k for k in fields], name)
    d = dict(l.split('=', 1) for l in p.stdout.splitlines() if '=' in l)
    need(p.returncode in (0, 4) and set(fields) <= d.keys(),
         f'cannot read {scope} unit properties (systemctl rc={p.returncode})')
    return d


def endpoints_absent():
    for path in ('/run/user/0/systemd/private', '/run/user/0/bus'):
        try: os.lstat(path)
        except FileNotFoundError: continue
        return False
    return True


def manager_check(scope, product, *, identify_gateway=False):
    label = ('system manager' if scope == 'system' else 'root user manager') + ': hermes-gateway.service'
    fields = ('LoadState','ActiveState','SubState','MainPID')
    try:
        if scope == 'user': need(os.geteuid() == 0, 'root user manager must be observed as root')
        d = unit(scope, 'hermes-gateway.service', (*fields,'UnitFileState'))
    except (OSError, ValueError, subprocess.TimeoutExpired):
        # A bus failure alone does not mean there is no manager or no legacy unit.
        if scope == 'user' and os.geteuid() == 0:
            try:
                u = unit('system', 'user@0.service', fields)
                if u['LoadState'] in ('loaded','masked','not-found') and (u['ActiveState'],u['SubState'],u['MainPID']) == ('inactive','dead','0') and endpoints_absent():
                    return ('NO MANAGER', label, 'user@0.service inactive and standard root user bus/private endpoints absent. Not a kernel failure; this release needs live root-user unit observations for writer fencing even with system-only frontends. Offline unit files are not proof of a fence.')
            except (OSError, ValueError, subprocess.TimeoutExpired): pass
        return ('UNOBSERVED', label, 'cannot read live unit properties; bus failure does not prove absence. Inspect systemctl --'+scope+' show hermes-gateway.service as root (XDG_RUNTIME_DIR=/run/user/0). Writer fence not established.')
    names = ('LoadState','ActiveState','SubState','UnitFileState')
    state = '/'.join((d[k] or 'unset') if re.fullmatch('[a-z0-9-]{0,32}', d[k]) else '?' for k in names)
    if (identify_gateway and product == 'unitrade' and
            tuple(d[k] for k in names) == ('loaded','active','running','enabled') and
            re.fullmatch('[1-9][0-9]*', d['MainPID']) and int(d['MainPID']) > 1):
        return ('RUNNING GATEWAY', label, state)
    if (identify_gateway and product == 'unitrade' and tuple(d[k] for k in names) ==
            ('loaded','inactive','dead','disabled') and d['MainPID'] == '0'):
        return ('DORMANT', label, state+'; no main process')
    if product == 'unitrade' and scope == 'user' and d['LoadState'] == 'masked' and d['UnitFileState'] != 'masked':
        return ('CONFLICT', label, state+'; the UniTrade legacy gateway fence requires a boot-persistent mask. No units were changed.')
    if not (d['LoadState'] in ('not-found','masked') and d['ActiveState'] == 'inactive' and d['MainPID'] == '0'
            and (product == 'kam' or d['SubState'] == 'dead')):
        return ('CONFLICT', label, state+'; existing Hermes gateway is not fenced; use a dedicated host or independent writer inventory/handoff even without Telegram. No automatic takeover.')
    return ('OK', label, state+'; this gateway unit only')


def sandbox(*args):
    p = command(*args)
    reason = 'permission denied' if any(x in p.stderr.lower() for x in ('not permitted','permission denied')) else 'sandbox failed'
    need(p.returncode == 0, f'{reason} (exit {p.returncode})')
    return 'isolated /usr/bin/true exited 0'


def build_checks():
    remedy = 'check the executable, namespace policy and AppArmor/audit denials on this host; do not disable host protections globally'
    return [check('unshare --net', lambda: sandbox('/usr/bin/unshare','--net','--','/usr/bin/true'), remedy),
            # Mirror build_sdist isolation and library layout, using inert payload
            # and disposable sandbox mounts; no host source, HOME or writable tree.
            check('bwrap --unshare-all', lambda: sandbox('/usr/bin/bwrap','--unshare-all','--new-session',
                  '--die-with-parent','--clearenv','--cap-drop','ALL','--proc','/proc','--dev','/dev',
                  '--tmpfs','/tmp','--dir','/home/build','--ro-bind','/usr/lib','/usr/lib',
                  '--ro-bind','/usr/lib64','/usr/lib64','--symlink','usr/lib','/lib',
                  '--symlink','usr/lib64','/lib64','--ro-bind','/usr/bin/true','/probe',
                  '--bind','/dev/null','/rw-bind-probe','--dir','/src','--chdir','/src','--','/probe'), remedy)]


def gateway_selection(product):
    """Locate one *candidate*, not an authenticated process or writer fence."""
    scopes = ('system', 'user')
    rows = [manager_check(s, product, identify_gateway=True) for s in scopes]
    running = [i for i,row in enumerate(rows) if row[0] == 'RUNNING GATEWAY']
    if len(running) == 1:
        i = running[0]; other = rows[1-i][0]
        if other == 'DORMANT':
            rows[1-i] = ('OK', *rows[1-i][1:])  # Candidate only; enrollment checks residual writers.
            return scopes[i], rows
        if other == 'OK' or (i == 0 and other == 'NO MANAGER'):
            return scopes[i], rows
    return None, rows


def enrollment(product):
    """Read-only pre-acquisition inventory. Never call the installed-plugin verifier here."""
    from portable_bootstrap import gateway_snapshot, digest, trusted
    scope, _ = gateway_selection(product)
    identity = gateway_snapshot(sys.modules[__name__])
    if identity is None:
        need(scope is None, 'gateway changed during selection')
        return None
    need(scope and scope == identity[0] and identity[4] == 'hermes-gateway.service',
         'cannot select one enabled canonical Hermes gateway across both managers')
    _, pid, group, invocation, name = identity
    fragment = Path(unit(scope,name,('FragmentPath',))['FragmentPath'])
    need(fragment.name==name, 'unexpected existing gateway fragment')
    fragment_hash = digest(trusted(fragment)); exe_hash = digest(Path('/proc') / pid / 'exe')
    helper = trusted(Path(__file__).resolve().with_name('existing_hermes_inventory.py'))
    result = subprocess.run(['/usr/bin/python3', '-ISB', str(helper), 'bootstrap', scope, fragment_hash, exe_hash],
                            stdin=subprocess.DEVNULL, capture_output=True, env=ENV, cwd='/', timeout=30)
    need(result.returncode == 0, 'existing gateway manager, process or competing-writer inventory refused; check distro python3-dbus and writer fences')
    row = json.loads(result.stdout)
    need((row['scope'], row['pid'], row['cgroup'], row['invocation_id'], row['fragment'], row['dropins']) ==
         (scope, int(pid), group, invocation, str(fragment), []) and gateway_snapshot(sys.modules[__name__]) == identity,
         'gateway changed during inventory')
    # Inspect the selected launch, reviewed ABI, and competing writers. No host code is
    # executed, no plugin is staged and the product backend does not need to exist.
    from existing_gateway_activation import process_layout, _connected
    from existing_gateway_plugin.stage import discover
    root = str(Path(__file__).resolve().parents[1]); sys.path.insert(0,root)
    try:
        from installer.existing_hermes_inventory import check_groups
        from installer.existing_hermes_peer import Observation
        from installer.ut_system import standalone
        from plugins.trade import backend_admin as admin
    finally: sys.path.remove(root)
    group_path = Path(group)
    own = Path('/proc/self/cgroup').read_text().splitlines()
    need(len(own)==1 and own[0].startswith('0::/') and not Path(own[0][3:]).is_relative_to(group_path),
         'install from an independent root terminal outside the gateway service')
    check_groups(admin.CGROUP_ROOT, admin._cgroup_tree(admin.CGROUP_ROOT,admin.MOUNTINFO), Observation(**row), None, live=False)
    standalone(Path('/proc'), {int(pid),os.getpid()})
    layout = process_layout(int(pid)); _connected(layout,row)
    abi=discover(layout.host)
    need(abi['supported'], 'unsupported existing Hermes Telegram plugin registration ABI')
    need(not os.path.lexists(layout.home/'plugins'/'unitrade-gateway'), 'unowned existing gateway plugin; no adoption')
    need(gateway_snapshot(sys.modules[__name__]) == identity, 'gateway changed during profile inventory')
    return {k:v for k,v in row.items() if k != 'dropins'} | dict(unit=name, fragment_sha256=fragment_hash,
           executable_sha256=exe_hash,home=str(layout.home),host=str(layout.host),python=str(layout.python))


def enrollment_id(selection):
    return hashlib.sha256(json.dumps(selection, separators=(',', ':'), sort_keys=True).encode()).hexdigest() if selection else 'none'


def runtime_checks(product, *, existing_scope=None):
    need(product in ('unitrade', 'kam'), 'unknown product')
    rows = [check('host', context, 'run as root on a dedicated Linux systemd host')]
    for name in NS:
        rows.append(check('initial-'+name, lambda: namespace(name),
                          'use the host namespaces; unknown kernel layouts need independent review, not an inode override'))
    rows.append(check('cgroup-v2', hierarchy, 'expose the complete, readable unified hierarchy on the host'))
    scope, managers = gateway_selection(product)
    if existing_scope is not None and scope != existing_scope:
        rows.append(('CONFLICT','selected gateway','manager scope changed during preflight'))
    if scope:
        for status,label,detail in managers:
            if status == 'RUNNING GATEWAY':
                if scope == existing_scope:
                    rows.append(('OK', label, 'selected existing gateway; enrollment still requires independent writer inventory and native origins'))
                else:
                    rows.append(('CONFLICT', label, 'existing gateway not selected by this operation'))
            elif status == 'NO MANAGER':
                rows.append(('INFO', label, 'inactive user@0.service; no root user bus/private endpoints. Not a requirement for detecting the system gateway.'))
            else: rows.append((status,label,detail))
    else:
        rows.extend(managers)
    if product == 'unitrade':
        rows.append(check('SO_PEERPIDFD socketpair', socketpair, 'use a kernel and policy supporting Unix socket peer pidfds'))
        rows.append(check('system manager peer', manager_peer, 'require the real /run/systemd/private peer (PID 1, UID 0)'))
    else:
        rows.append(('N/A', 'SO_PEERPIDFD', 'Classic direct execution does not require backend socket admission'))
    return rows


def hermes_presence():
    paths = ('/usr/local/lib/hermes-agent', '/root/.hermes', '/root/.local/bin/hermes', '/usr/local/bin/hermes')
    seen = [p for p in paths if os.path.lexists(p)]
    return ('INFO', 'Hermes installation markers', (', '.join(seen) or 'none at checked locations') +
            '; presence is not provenance. No profile contents read; inventory standalone, other-user and remote gateways separately.')


def blockers(rows):
    return ['%s [%s]: %s' % (label, status, detail) for status, label, detail in rows if status not in ('OK','N/A','INFO','OPTIONAL')]


def telegram_linger():
    result = command('/usr/bin/loginctl', 'show-user', '0', '--property=Linger', '--value')
    need(result.returncode == 0 and result.stdout.strip() == 'yes', 'root linger is off or unobservable')
    return 'root linger enabled'


def linger_check():
    return check('Telegram root linger', telegram_linger, 'UniTrade Telegram requires a persistent root user manager; inspect loginctl show-user 0 -p Linger')


def preflight(product, *, runtime=True, build=False, telegram=False, existing_scope=None):
    from release_lifecycle import LifecycleRefusal
    rows = runtime_checks(product, existing_scope=existing_scope) if runtime else []
    if build: rows.extend(build_checks())
    if telegram and product == 'unitrade' and existing_scope is None: rows.append(linger_check())
    failed = blockers(rows)
    if failed:
        raise LifecycleRefusal('host preflight: ' + '; '.join(failed) + '. Read-only report: /usr/bin/python3 -IB installer/host_capabilities.py')


def main():
    rows = [('INFO', 'kernel / diagnostic Python', os.uname().release + ' / ' + sys.version.split()[0] + ' (informational; no kernel-version gate)')]
    scope, _ = gateway_selection(PRODUCT)
    rows.extend(runtime_checks(PRODUCT, existing_scope=scope) + build_checks() + [hermes_presence()])
    if scope:
        rows.append(('INFO','existing gateway enrollment','candidate only; install separately checks writer inventory, active profile and registration ABI before provisioning'))
    if PRODUCT == 'unitrade':
        state, label, detail = linger_check()
        rows.append(('OPTIONAL' if state == 'BLOCK' else state, label, detail + ' (required only if selected)'))
    print(PRODUCT + ' host prerequisites (read-only; not authorization to install or enable writes)')
    for status, label, detail in rows: print(f'[{status}] {label}: {detail}')
    return int(bool(blockers(rows)))


if __name__ == '__main__':
    sys.exit(main())
