"""Fixed, root-owned service layout shared with the backend authority verifier."""
import json
import os
import subprocess
import time
from pathlib import Path
import re

# Shared with the distro-Python observer; keep this module product-import-free.
UNITS = {'telegram':('user','hermes-gateway.service'), 'webtrade':('system','webtrade.service'), 'webtrade2':('system','webtrade2.service')}
MIGRATED = {role:(scope,'kam-socket-'+unit) for role,(scope,unit) in UNITS.items()}

BACK = ('system', 'kam-trade-backend.service')


def safe_path(path):
    if (not isinstance(path, Path) or not path.is_absolute() or '..' in path.parts
            or not re.fullmatch(r'/[A-Za-z0-9_./+-]+', str(path))):
        raise ValueError('expected absolute path without expansion or special characters')
    return path


def render_units(release, python, home, hermes, roles):
    for path in (release, python, home, hermes):
        safe_path(path)
    backend = (release/'installer/systemd/kam-trade-backend.service').read_text()
    units: dict[tuple[str, str], str] = {BACK: backend.replace('__TRADE_RELEASE_ROOT__', str(release)).replace('__TRADE_PYTHON__', str(python)).replace('%h/.hermes', str(home))}
    for role in roles:
        scope, name = MIGRATED[role]
        web = scope == 'system'
        ordering = 'After=kam-trade-backend.service\nRequires=kam-trade-backend.service' if web else 'After=basic.target'
        # Cross-manager ordering is not available; frontend readiness waits for the socket.

        safety = ('Environment=WEBTRADE2_WRITE_ENABLED=0 WEBTRADE2_DRY_RUN=1 WEBTRADE2_LADDER_ENABLED=0 WEBTRADE2_HOST=127.0.0.1' if role == 'webtrade2' else '')
        units[(scope,name)] = f"""[Unit]
Description=UniTrade socket client ({role})
{ordering}

[Service]
Type=simple
UMask=0077
NoNewPrivileges=yes
WorkingDirectory={hermes}
Environment=PYTHONNOUSERSITE=1 PYTHONDONTWRITEBYTECODE=1
Environment=HERMES_HOME={home}
Environment=PYTHONPATH={hermes}
Environment=TRADE_BACKEND_SOCKET=/run/kam-trade-backend/trade.sock
Environment=TRADE_BACKEND_TOKEN=/run/kam-trade-backend/token
{safety}
{f'BindReadOnlyPaths=/etc/kam-trade-backend/telegram_adapter.py:{hermes}/plugins/platforms/telegram/adapter.py' if role=='telegram' else 'IPAddressDeny=any' + chr(10) + 'IPAddressAllow=localhost'}
ExecStartPre=/usr/bin/timeout 60 /bin/sh -c 'until test -S /run/kam-trade-backend/admin.sock; do sleep 1; done'
ExecStart={python} {release}/installer/run_trade_socket_frontend.py {role}
Restart=on-failure
RestartSec=5

[Install]
WantedBy={'multi-user.target' if web else 'default.target'}
"""
    return units


def run(command, *, cwd='/', timeout=30, env=None, codes=(0,)):
    env = {'PATH':'/usr/bin:/bin', 'HOME':'/root', 'LC_ALL':'C', 'XDG_RUNTIME_DIR':'/run/user/0', **(env or {})}
    p = subprocess.run(command, cwd=cwd, env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=timeout)
    if p.returncode not in codes:
        raise RuntimeError(f'{Path(command[0]).name} {command[1]} failed ({p.returncode}); inspect locally')
    return p.stdout.strip()


def standalone(proc, allowed):
    """Detect known standalone writer entrypoints, without reading env or disclosing argv.

    Not proof about disguised binaries, other PID namespaces or other hosts; an
    independent operator inventory is mandatory even when this check is clear.
    """
    for entry in proc.iterdir():
        if not entry.name.isdecimal() or int(entry.name) in allowed: continue
        try: argv=(entry/'cmdline').read_bytes().split(b'\0')
        except (FileNotFoundError,ProcessLookupError): continue
        except OSError: raise RuntimeError('cannot inspect local writer processes') from None
        markers=(b'plugins.trade.webtrade', b'plugins.trade.backend_admin', b'/plugins/trade/',b'run_trade_socket_frontend.py')
        if any(any(m in a for m in markers) for a in argv) or (b'gateway' in argv and any(b'hermes' in a for a in argv)):
            raise RuntimeError('unmanaged trading/gateway process; inventory before proceeding (pid '+entry.name+')')


class Host:
    def __init__(self, base=Path('/')):
        self.base = base
        self.cfg = base/'etc/kam-trade-backend'
        self.state = base/'var/lib/kam-trade-backend'
        self.runtime = base/'run/kam-trade-backend'

    def unitfile(self, unit):
        scope, name = unit
        return self.base / ('etc/systemd/system' if scope=='system' else 'root/.config/systemd/user') / name

    def ctl(self, scope, *args):
        return run(['/usr/bin/systemctl', *(['--user'] if scope=='user' else []), *args], timeout=120)

    def probe(self, unit):
        scope, name = unit
        from plugins.trade import backend_admin as admin_api
        keys = (*admin_api.PROPS, 'DropInPaths','FragmentPath','UnitFileState','NeedDaemonReload')
        cmd = ['/usr/bin/systemctl', *(['--user'] if scope=='user' else []), 'show', '--all', name, *['--property='+k for k in keys]]
        data = dict(line.split('=',1) for line in run(cmd,codes=(0,4)).splitlines() if '=' in line)
        if not set(keys)<=data.keys(): raise RuntimeError('unobservable unit: '+name)
        return data

    def fences(self, *, create=False, inspect_pristine=False):
        missing = []
        canonical = set(UNITS.values())
        known = canonical | set(MIGRATED.values()) | {BACK, ('system','trade-web.service')}
        others = {(s,n) for _,n in known for s in ('system','user')} - set(MIGRATED.values()) - {BACK}
        for unit in sorted(others):
            d = self.probe(unit)
            if d['LoadState'] not in ('masked','not-found') or (d['ActiveState'],d['SubState'],d['MainPID']) != ('inactive','dead','0'):
                from release_lifecycle import LifecycleRefusal, gateway_conflict
                if unit[1]=='hermes-gateway.service': raise gateway_conflict(unit[0])
                raise LifecycleRefusal('uncontrolled writer unit; inventory and fence first: '+':'.join(unit))
            if unit in canonical:
                if d['LoadState']=='not-found': missing.append(unit)
                elif d['UnitFileState'] != 'masked': raise RuntimeError('legacy mask not boot-persistent: '+unit[1])
        allowed={int(self.probe(u)['MainPID']) for u in [BACK,*MIGRATED.values()]} - {0}
        standalone(self.base/'proc',allowed)
        if inspect_pristine:
            from release_lifecycle import empty_groups
            empty_groups({name for _, name in known}, set())
            return  # Read-only inventory. The locked fresh installation establishes and rechecks persistent masks.
        if missing and not create: raise RuntimeError('legacy boot fence missing')
        for scope,name in missing:
            self.ctl(scope,'mask',name)  # never stop or replace an existing service
        if missing: self.fences(); return
        from plugins.trade import backend_admin as admin_api
        admin_api.verify_stopped()

    def admin(self, action):
        from plugins.trade import backend_admin as admin_api
        return admin_api.admin_call({'command':action}, self.runtime)

    def deps(self, python, release, hermes, selected):
        from installer.ut_dependencies import check
        check(python, release, hermes, selected)

    def linger(self):
        if run(['/usr/bin/loginctl','show-user','0','--property=Linger','--value']) != 'yes':
            raise RuntimeError('root user service needs persistent user manager: loginctl enable-linger root')

    def ready(self):
        for attempt in range(51):
            try: return self.admin('status')
            except (ConnectionRefusedError, FileNotFoundError):
                if attempt == 50: raise RuntimeError('backend admin socket did not become ready')
                time.sleep(.2)

