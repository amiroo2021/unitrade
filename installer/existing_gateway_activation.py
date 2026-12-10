"""Enroll one already-running, explicitly selected stock Hermes Telegram gateway.

Called under the installer's deployment lock. No service creation, environment
migration, profile cloning or credential/custody backup. Only plugin settings,
the owned plugin directory, and the selected unit's running state are changed.
"""
from contextlib import contextmanager
from dataclasses import dataclass
import hashlib
import json
import os
import pwd
from pathlib import Path
import re
import subprocess
import tempfile
import time

try:
    from .release_payload import BASE, hashfile, need, revision, trusted
except ImportError:  # installer entrypoints also put installer/ on sys.path
    from release_payload import BASE, hashfile, need, revision, trusted

SLUG = 'unitrade-gateway'
UNIT = 'hermes-gateway.service'
ENV = {'PATH':'/usr/bin:/bin','LC_ALL':'C','XDG_RUNTIME_DIR':'/run/user/0'}


@dataclass(frozen=True)
class Layout:
    home: Path
    account_home: Path
    cwd: Path
    python: Path
    host: Path


def process_layout(pid):
    """Resolve only launch paths; corroborate the profile with Hermes' own PID record.

    procfs environ is the launch environment, not necessarily the post--profile
    home. Never log, persist or pass the incumbent's environment/argv to children.
    The caller binds the PID to the selected manager before and after this read.
    """
    need(type(pid) is int and pid > 1, 'invalid gateway PID')
    proc = Path('/proc')/str(pid)
    cwd = trusted(Path(os.readlink(proc/'cwd')))
    args = [os.fsdecode(a) for a in (proc/'cmdline').read_bytes().split(b'\0') if a]
    keys = (b'HOME', b'HERMES_HOME', b'VIRTUAL_ENV', b'PYTHONPATH')
    env = {k:os.fsdecode(v) for s in (proc/'environ').read_bytes().split(b'\0')
           for k,_,v in [s.partition(b'=')] if k in keys}
    need(args and 'gateway' in args and 'run' in args, 'unsupported gateway launch form')
    account = trusted(Path(env[b'HOME']) if b'HOME' in env else Path(pwd.getpwuid(0).pw_dir))
    home = Path(env.get(b'HERMES_HOME') or account/'.hermes')
    prefix = home.parent.parent if home.parent.name == 'profiles' else home
    named = []
    for i, arg in enumerate(args):
        if arg in ('--profile','-p'):
            need(i+1<len(args), 'missing gateway profile argument'); named.append(args[i+1])
        elif arg.startswith('--profile='): named.append(arg.split('=',1)[1])
    if named:
        need(len(named)==1 and re.fullmatch('[a-z0-9][a-z0-9_-]*',named[0]), 'ambiguous gateway profile')
        home = prefix if named[0]=='default' else prefix/'profiles'/named[0]
    trusted(home)
    record = json.loads(trusted(home/'gateway.pid').read_bytes())
    ticks = int((proc/'stat').read_text().rsplit(')',1)[1].split()[19])
    need((record.get('kind'),record.get('pid'),record.get('start_time'),record.get('hermes_home')) ==
         ('hermes-gateway',pid,ticks,str(home)), 'gateway PID record does not confirm launch profile')
    # Preserve the venv path rather than resolving the final python symlink:
    # invoking /usr/bin/python instead would discard the host's Hermes/PTB site.
    python = Path(args[0]); python = python if python.is_absolute() else cwd/python
    if not python.is_file() and b'VIRTUAL_ENV' in env:
        python = Path(env[b'VIRTUAL_ENV'])/'bin'/python.name
    trusted(python.parent); trusted(python.resolve(strict=True))
    need(python.samefile(proc/'exe') and re.fullmatch(r'python(?:[23](?:\.\d+)?)?',python.name),
         'cannot identify existing gateway interpreter')
    candidates = [cwd, python.parent.parent.parent]
    candidates += [(cwd/path) for path in env.get(b'PYTHONPATH','').split(os.pathsep) if path]
    if len(args)>1 and not args[1].startswith('-'): candidates.append((cwd/args[1]).parent)
    roots = {trusted(p) for p in candidates if (p/'hermes_cli/plugins.py').is_file()}
    need(len(roots)==1, 'cannot identify one gateway registration tree from launch paths')
    host=roots.pop()
    for path in (home, cwd, host, python):
        need(path.samefile(proc/'root'/path.relative_to('/')), 'gateway launch paths differ in its mount namespace')
    return Layout(home, account, cwd, python, host)


def _observation(scope):
    # Only distro Python has dbus; never import plugins or inspect profile secrets.
    script = ("import sys,json,dataclasses;sys.path.extend([sys.argv[1],'/usr/lib/python3/dist-packages']);"
              "from installer.existing_hermes_peer import observe;print(json.dumps(dataclasses.asdict(observe(sys.argv[2]))))")
    p = subprocess.run(['/usr/bin/python3','-ISB','-c',script,str(Path(__file__).resolve().parents[1]),scope],
                       env=ENV,cwd='/',stdin=subprocess.DEVNULL,capture_output=True,timeout=20)
    need(p.returncode==0,'selected gateway manager did not confirm a running unit')
    return json.loads(p.stdout)


def _connected(layout, row):
    info = json.loads(trusted(layout.home/'gateway_state.json').read_bytes())
    telegram = info.get('platforms',{}).get('telegram',{})
    ticks = int(row['generation'].split(':')[-1]); pid = row['pid']
    need((info.get('pid'),info.get('start_time'),telegram.get('state'),telegram.get('writer_pid'),
          telegram.get('writer_start_time'))==(pid,ticks,'connected',pid,ticks),
         'selected primary Telegram adapter is not connected')


def _registry(layout, release, action, saved=None):
    helper = trusted(release/'source/installer/existing_gateway_plugin/profile_registry.py')
    p = subprocess.run([layout.python,'-IB',helper,layout.host,layout.home,action],
                       env=ENV|{'HOME':str(layout.account_home),'HERMES_HOME':str(layout.home)},
                       cwd=layout.cwd,input=json.dumps(saved).encode() if saved else b'',
                       stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=60)
    need(p.returncode==0,'selected Hermes plugin CLI or registry refused')
    if action in ('state','settings'):
        rows=[l for l in p.stdout.splitlines() if l.startswith(b'UNITRADE_PLUGIN_STATE=')]
        need(len(rows)==1,'invalid stock registry state')
        result=json.loads(rows[0].split(b'=',1)[1])
        need(isinstance(result,dict) and set(result)=={'section','lists','effective'},'invalid stock plugin selection')
        return result
    return {}


class Registration:
    def __init__(self, selection, layout, binding, release):
        self.selection=dict(selection); self.layout=layout; self.binding=binding; self.release=release
        self.restarted=False; self.confirmed=False

    def _same_launch(self, row):
        sel=self.selection
        need(row['scope']==sel['scope'] and row['fragment']==sel['fragment'] and not row['dropins'] and
             row['cgroup']==sel['cgroup'] and hashfile(trusted(Path(row['fragment'])))==sel['fragment_sha256'] and
             hashfile(Path('/proc')/str(row['pid'])/'exe')==sel['executable_sha256'], 'gateway launch changed')

    def _restart(self):
        sel=self.selection
        # In rollback the unit might be failed; still authenticate the fragment
        # and refuse any new effective unit/drop-in before submitting a restart.
        cmd=['/usr/bin/systemctl','--'+sel['scope']]
        p=subprocess.run([*cmd,'show','--all','-p','Id,FragmentPath,DropInPaths,NeedDaemonReload,UnitFileState',UNIT],
                         env=ENV,cwd='/',stdin=subprocess.DEVNULL,capture_output=True,text=True,timeout=15,check=True)
        fields=dict(line.split('=',1) for line in p.stdout.splitlines() if '=' in line)
        need(fields==dict(Id=UNIT,FragmentPath=sel['fragment'],DropInPaths='',NeedDaemonReload='no',UnitFileState='enabled') and
             hashfile(trusted(Path(sel['fragment'])))==sel['fragment_sha256'],'effective gateway changed; restart refused')
        subprocess.run([*cmd,'restart',UNIT],env=ENV,cwd='/',stdin=subprocess.DEVNULL,
                       stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=240,check=True)

    def _wait(self, require_origins):
        deadline=time.monotonic()+180
        while True:
            try:
                row=_observation(self.selection['scope']); self._same_launch(row)
                need(row['invocation_id']!=self.selection['invocation_id'],'gateway did not restart')
                need(process_layout(row['pid'])==self.layout,'gateway profile, interpreter or working directory changed')
                _connected(self.layout,row)
                if require_origins:
                    from installer.ut_system import Host
                    host=Host(); status=host.admin('status')
                    need(status['mode']=='read-only' and status['live_writes'] is False and status['journal_fault'] is False and
                         not status['active'] and not status['unresolved'],'backend not safely read-only')
                    reports=host.admin('origins')
                    need(set(reports)=={'backend','telegram-perp','telegram-spot'},'missing Telegram registrations')
                    for desk in ('telegram-perp','telegram-spot'):
                        report=reports[desk]
                        need((report['pid'],report['generation'],report['revision'])==
                             (row['pid'],row['generation'],self.release.name),'stale gateway registration')
                need(_observation(self.selection['scope'])==row,'gateway changed during readiness')
                return
            except (ValueError, RuntimeError, OSError, KeyError, subprocess.TimeoutExpired):
                if time.monotonic()>=deadline: raise RuntimeError('gateway failed connected registration/readiness check') from None
                time.sleep(1)

    def restart_confirmed(self):
        need(not self.restarted,'gateway restart already requested')
        with open('/dev/tty','w',encoding='utf-8') as tty, open('/dev/tty','r',encoding='utf-8') as reply:
            tty.write(f"Restart the existing {self.selection['scope']} {UNIT} for profile {self.layout.home}? Type RESTART: "); tty.flush()
            need(reply.readline().rstrip('\n')=='RESTART','operator declined existing gateway restart')
        row=_observation(self.selection['scope']); self._same_launch(row)
        need(all(row[k]==self.selection[k] for k in ('pid','generation','invocation_id')) and
             process_layout(row['pid'])==self.layout,'gateway changed before restart')
        self.restarted=True
        self._restart(); self._wait(require_origins=True); self.confirmed=True


@contextmanager
def registered_gateway(selection, release):
    """Fresh only: publish/enable, yield binding, then verify or compensate."""
    from host_capabilities import enrollment
    from installer.existing_gateway_plugin.stage import stage
    from installer.existing_gateway_lifecycle import FILES, place_plugin
    from installer.existing_hermes_admission import verify_existing_gateway
    need(type(selection) is dict and selection['scope'] in ('system','user') and selection['unit']==UNIT and
         enrollment('unitrade')==selection,'gateway selection changed before registration')
    release=Path(release); need(release==BASE/'releases'/revision(release.name),'expected exact sealed release')
    layout=process_layout(selection['pid']); _connected(layout, selection)
    root=layout.home.parent.parent if layout.home.parent.name=='profiles' else layout.home
    # Nondiscoverable, same-filesystem staging. Never move another owner's plugin.
    with tempfile.TemporaryDirectory(prefix='.unitrade-plugin-',dir=trusted(root.parent)) as temp:
        output=Path(temp)/'bundle'; built=stage(layout.host,release,output); bundle=output/SLUG
        expected={n:hashfile(trusted(release/'source/installer/existing_gateway_plugin/unitrade_gateway'/n))
                  for n in FILES-{'host-binding.json','__pycache__'}}
        expected['host-binding.json']=str(built['binding_sha256'])
        expected['__pycache__']=hashlib.sha256(b'').hexdigest()
        binding={k:selection[k] for k in ('scope','unit','fragment_sha256','executable_sha256')}
        binding.update(schema=1,home=str(layout.home),plugin_binding_sha256=built['binding_sha256'])
        handle=Registration(selection,layout,binding,release)
        before=verify_existing_gateway(binding,installed=False)
        need(all(getattr(before,k)==selection[k] for k in ('scope','pid','invocation_id','generation')) and
             process_layout(before.pid)==layout,'gateway changed before profile publication')
        old=None
        try:
            with place_plugin(layout.home,bundle,expected=expected):
                row=verify_existing_gateway(binding)
                need(all(getattr(row,k)==selection[k] for k in ('scope','pid','generation','invocation_id')),
                     'gateway changed during plugin placement')
                trusted(layout.home/'config.yaml'); old=_registry(layout,release,'state')
                _registry(layout,release,'enable')
                now=_registry(layout,release,'state')['effective']
                need(set(now['enabled'])==set(old['effective']['enabled'])|{SLUG} and
                     set(now['disabled'])==set(old['effective']['disabled'])-{SLUG}, 'stock plugin enable was not confirmed')
                yield handle
                need(handle.confirmed,'existing gateway not restarted and verified')
        except BaseException:
            if old is not None and _registry(layout,release,'settings')!=old:
                _registry(layout,release,'restore',old)
                need(_registry(layout,release,'settings')==old,'original plugin selections not restored')
            if handle.restarted:
                need(not os.path.lexists(layout.home/'plugins'/SLUG),'plugin rollback incomplete; restart refused')
                handle._restart(); handle._wait(require_origins=False)
            raise
