"""Public bootstrap. Runs on the distro Python; never modifies its executable or packages."""
import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path
import platform
import posixpath
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile

HERE = Path(__file__).absolute().parent
ENV = {'HOME': '/nonexistent', 'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LC_ALL': 'C'}
SYSTEM = (Path('/usr/bin/python3.11'), Path('/usr/local/bin/python3.11'), Path('/usr/bin/python3'))
TOOLS = {'/usr/bin/bwrap': 'bubblewrap', '/usr/bin/git': 'git', '/usr/bin/unshare': 'util-linux',
         '/usr/bin/timeout': 'coreutils', '/etc/ssl/certs/ca-certificates.crt': 'ca-certificates'}
# No daemon packages, Python, systemd or libc. Refuse unusual dependency closures instead of repairing the OS.
ADDITIONS = set(TOOLS.values()) | {'git-man', 'liberror-perl', 'libcurl3-gnutls', 'libcurl3t64-gnutls',
    'libcurl4-gnutls', 'libcurl4t64-gnutls', 'libexpat1', 'libpcre2-8-0', 'libcap2', 'libselinux1',
    'libnghttp2-14', 'libpsl5', 'libpsl5t64', 'librtmp1', 'libssh2-1', 'libssh2-1t64', 'libidn2-0'}


def need(ok, message):
    if not ok:
        raise ValueError(message)


def trusted(p):
    p = Path(p)
    need(p.is_absolute() and p == p.resolve(strict=True), 'indirect bootstrap path: '+str(p))
    for component in (p, *p.parents):
        info = component.lstat()
        need(info.st_uid == 0 and not info.st_mode & 0o022, 'non-root-controlled path: '+str(component))
    return p


def executable(path):
    # A distro symlink (e.g. /usr/bin/python3) is valid only from a trusted directory to a trusted file.
    path = Path(path)
    trusted(path.parent)
    if not path.exists():
        need(not path.is_symlink(), 'dangling tool symlink: '+str(path)); return None
    if path.is_symlink():
        link = Path(os.readlink(path))
        # Leading '..' is common on usr-merged hosts. The starting directory and all
        # its ancestors are already trusted; never collapse an unchecked interior segment.
        parts=list(link.parts)
        while parts and parts[0]=='..': parts.pop(0)
        need('..' not in parts, 'ambiguous tool symlink: '+str(path))
        path = Path(os.path.normpath(link if link.is_absolute() else path.parent/link))
    p = trusted(path)
    need(p.is_file() and os.access(p, os.X_OK), 'not an executable: '+str(p))
    return p


def target(system, machine, release):
    ids = re.findall(r'^ID=(?:"([a-z0-9_-]+)"|([a-z0-9_-]+))$', release, re.M)
    need(system == 'linux' and machine == 'x86_64', 'require Linux x86_64 (cp311 wheel target)')
    need(len(ids) == 1 and ''.join(ids[0]) in ('debian', 'ubuntu'), 'automatic provisioning supports Debian and Ubuntu only')


def digest(p):
    h = hashlib.sha256()
    with p.open('rb') as f:
        for data in iter(lambda: f.read(1<<20), b''): h.update(data)
    return h.hexdigest()


def extract(archive, out):
    """Private empty destination. Write ordinary files first; links can only name an extracted ordinary file."""
    need(not any(out.iterdir()), 'nonempty extraction directory')
    links, regular, seen, total = {}, set(), set(), 0
    with tarfile.open(archive, 'r|gz') as tar:
        for row in tar:
            name = row.name
            parts = name.split('/')
            need(parts[0] == 'python' and all(v not in ('', '.', '..') for v in parts)
                 and name not in seen and len(seen) < 20000, 'invalid or duplicate runtime member')
            seen.add(name); path = out/name
            path.parent.mkdir(parents=True, exist_ok=True)
            if row.isdir():
                path.mkdir(exist_ok=True)
            elif row.issym():
                dest = posixpath.normpath(posixpath.join(posixpath.dirname(name), row.linkname))
                need(not row.linkname.startswith('/') and dest.startswith('python/'), 'escaping runtime symlink')
                links[name] = (row.linkname, dest)
            else:
                total += row.size
                need(row.type in (tarfile.REGTYPE, tarfile.AREGTYPE) and 0 <= row.size <= (64<<20)
                     and total <= (256<<20), 'unsupported runtime archive member')
                src=tar.extractfile(row)
                if src is None: raise ValueError('runtime file has no contents')
                with src, path.open('xb') as dst: shutil.copyfileobj(src, dst)
                path.chmod(0o555 if row.mode & 0o111 else 0o444); regular.add(name)
    for name, (link, dest) in links.items():
        # Never create directory links or traverse a symlink embedded in e.g. a/../file.
        need(dest in regular and (out/name).parent.joinpath(link).resolve(strict=True) == out/dest,
             'runtime symlink must resolve directly to an extracted file')
        (out/name).symlink_to(link)
    for base, dirs, _ in os.walk(out/'python', topdown=False): Path(base).chmod(0o555)


def inventory(root):
    """Verify seal without following unmeasured links or executing any runtime code."""
    need(trusted(root).is_dir() and stat.S_IMODE(root.stat().st_mode)==0o555, 'runtime directory seal missing')
    h = hashlib.sha256()
    for base, dirs, files in os.walk(root, followlinks=False):
        dirs.sort(); files.sort()
        for name in [*dirs, *files]:
            p=Path(base)/name; s=p.lstat(); mode=stat.S_IMODE(s.st_mode)
            need(s.st_uid==0, 'runtime ownership drift')
            if stat.S_ISLNK(s.st_mode):
                resolved=p.resolve(strict=True)
                need(root in resolved.parents and resolved.is_file(), 'unsafe cached symlink'); val=os.readlink(p)
            elif stat.S_ISDIR(s.st_mode):
                need(mode==0o555, 'runtime directory mode drift'); val='dir'
            else:
                need(stat.S_ISREG(s.st_mode) and s.st_nlink==1 and mode in (0o444,0o555), 'runtime file mode/type drift'); val=digest(p)
            h.update(json.dumps([str(p.relative_to(root)),mode,val],ensure_ascii=True).encode()+b'\n')
    return h.hexdigest()


PROBE = ('import sys,sysconfig,ssl,sqlite3,ctypes,hashlib,zlib,bz2,lzma,venv,platform,struct;'
         'assert sys.implementation.name=="cpython" and sys.version_info[:2]==(3,11) and '
         'sysconfig.get_config_var("SOABI")=="cpython-311-x86_64-linux-gnu" and '
         'platform.machine()=="x86_64" and struct.calcsize("P")==8;')


# python-build-standalone ships this setuptools hook. Other executable or
# path-extending .pth files require review, even when the hook itself is 0644.
SETUPTOOLS_PTH = (b"import os; var = 'SETUPTOOLS_USE_DISTUTILS'; enabled = os.environ.get(var, 'local') "
                  b"== 'local'; enabled and __import__('_distutils_hack').add_shim();")


def audit_base(p):
    """Before *any* execution, check the on-disk inputs to CPython startup.

    Accept conventional installed 3.11 layouts, not build directories, copied
    venv executables, redirected imports or an unknown relocated distribution.
    An unusual but legitimate layout can always use the pinned fallback.
    """
    p = trusted(p); prefix = p.parents[1]; lib = prefix/'lib'; std = lib/'python3.11'
    need(p.name == 'python3.11' and p.parent.name == 'bin' and p.is_file() and os.access(p, os.X_OK), 'not a base executable')
    for directory in (p.parent, prefix, trusted(lib)):
        need(not any(directory.glob('*._pth')), 'redirected Python import path')
        for name in ('pyvenv.cfg', 'pybuilddir.txt'):
            need(not os.path.lexists(directory/name), 'redirected Python layout')
    need(not os.path.lexists(p.parent/'Modules') and not os.path.lexists(p.parent/'Lib'), 'build-tree Python layout')
    need(trusted(std/'os.py').is_file() and trusted(std/'lib-dynload').is_dir(), 'missing base stdlib')

    def inspect(path):
        st = path.lstat()
        need(path.name.split('.',1)[0] not in ('sitecustomize', 'usercustomize'), 'unreviewed site startup hook')
        if stat.S_ISLNK(st.st_mode) and path.parent in (lib, lib/'pkgconfig'):
            # Standalone builds ship sibling aliases for libpython and pkg-config.
            link = os.readlink(path)
            need('/' not in link and trusted(path.parent/link).is_file(), 'indirect base library')
            return
        need(st.st_uid == 0 and not st.st_mode & 0o022, 'writable Python import input')
        if stat.S_ISDIR(st.st_mode):
            for entry in path.iterdir(): inspect(entry)
        else:
            need(stat.S_ISREG(st.st_mode), 'indirect or special Python import input')
            if path.suffix == '.pth':
                need(st.st_size < 8192 and all(line.startswith(b'#') or not line.strip() or
                     line.rstrip() == SETUPTOOLS_PTH for line in path.read_bytes().splitlines()), 'unknown .pth hook')

    if prefix in (Path('/usr'), Path('/usr/local')):
        # Debian site.py can add local and distro packages even in isolated mode.
        for site in (std, Path('/usr/lib/python3/dist-packages'), Path('/usr/lib/python3.11/dist-packages'),
                     Path('/usr/local/lib/python3.11/dist-packages'), Path('/usr/local/lib/python3.11/site-packages')):
            ancestor = site
            while not os.path.lexists(ancestor): ancestor = ancestor.parent
            trusted(ancestor)
            if ancestor == site: inspect(site)
        need(not os.path.lexists(lib/'python311.zip'), 'unreviewed stdlib zip')
    else:
        need(not os.path.lexists(prefix/'lib64') and not os.path.lexists(lib/'python311.zip'), 'alternate Python library path')
        inspect(trusted(lib))


def usable(p, pinned=False):
    check = PROBE + ('assert sys.version_info[:3]==(3,11,16);' if pinned else '')
    def run(*args):
        subprocess.run(args, check=True, cwd='/', env=ENV, stdin=subprocess.DEVNULL,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=45)
    try:
        # Pinned archives have already passed digest, extraction and inventory.
        if not pinned: audit_base(p)
        prefix = str(p.parents[1]); lib = p.parents[1]/'lib'
        paths = [str(lib/'python311.zip'), str(lib/'python3.11'), str(lib/'python3.11/lib-dynload')]
        run(p,'-ISB','-c','import sys; assert sys.prefix==sys.base_prefix==sys.exec_prefix=='+repr(prefix)+
            ' and sys.path=='+repr(paths)+';'+check)
        with tempfile.TemporaryDirectory() as d:
            v=Path(d)/'v'; run(p,'-IB','-m','venv','--copies','--without-pip',v)
            run(v/'bin/python','-IB','-c',check+'assert sys.prefix!=sys.base_prefix')
        return True
    except (OSError, ValueError, subprocess.SubprocessError): return False


def isolated(base, record, transfer):
    pin=record['sha256']; need(re.fullmatch('[0-9a-f]{64}',pin), 'invalid runtime archive digest')
    trusted(base.parent); base.mkdir(mode=0o700,exist_ok=True)
    need(trusted(base).is_dir() and stat.S_IMODE(base.stat().st_mode)==0o700, 'private runtime parent required')
    fd=os.open(base,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        dest=base/pin
        if not os.path.lexists(dest):
            with tempfile.TemporaryDirectory(prefix='.build-',dir=base) as stage:
                work=Path(stage); arc=work/'download'; tree=work/'tree';tree.mkdir()
                with arc.open('xb') as f: transfer(record['url'],f)
                need(digest(arc)==pin,'standalone CPython archive SHA-256 mismatch')
                extract(arc,tree)
                seal=tree/'seal'; seal.write_text(inventory(tree/'python')+'\n');seal.chmod(0o444)
                need(usable(tree/'python/bin/python3.11',True), 'pinned CPython or copied venv is unusable')
                tree.chmod(0o555);tree.rename(dest)
        need(trusted(dest).is_dir() and stat.S_IMODE(dest.stat().st_mode)==0o555
             and {p.name for p in dest.iterdir()}=={'seal','python'}, 'unexpected cached runtime contents')
        seal=trusted(dest/'seal'); s=seal.stat()
        need(stat.S_ISREG(s.st_mode) and s.st_size==65 and s.st_nlink==1 and stat.S_IMODE(s.st_mode)==0o444
             and seal.read_text()==inventory(dest/'python')+'\n','cached runtime seal mismatch; refusing to replace it')
        p=trusted(dest/'python/bin/python3.11');need(usable(p,True), 'published runtime or copied venv is unusable')
        return p
    finally: os.close(fd)


def check_plan(text, missing):
    installs={}; configs=set()
    for line in text.splitlines():
        fields=line.split()
        if not fields: continue
        if fields[0] in ('Inst','Conf'):
            need(len(fields)>=3 and fields[1] in ADDITIONS and fields[2].startswith('('), 'apt would change existing/unapproved packages')
            if fields[0]=='Inst': installs[fields[1]]=fields[2][1:].rstrip(')')
            else: configs.add(fields[1])
        else: need(fields[0] not in ('Remv','Purg'), 'apt would remove packages')
    need(set(missing)<=installs.keys() and configs<=installs.keys(), 'apt plan is incomplete or would configure existing packages')
    return installs


def guard(protocol, plan):
    # Runs under apt's dpkg lock immediately before dpkg. Do not trust an earlier simulation alone.
    header,sep,actions=protocol.partition('\n\n')
    need(header.splitlines()[:1]==['VERSION 2'] and sep and actions.strip(), 'apt guard protocol unavailable')
    for line in actions.splitlines():
        name,old,direction,new,action=line.split()
        need(name in ADDITIONS and plan.get(name)==new and old=='-' and direction=='<' and
             (action=='**CONFIGURE**' or action.endswith('.deb')), 'apt transaction changed; refusing dpkg')


def packages(stage_parent=Path('/opt')):
    def missing():
        result=[]
        for path,pkg in TOOLS.items():
            p=Path(path)
            if pkg=='ca-certificates': present=p.is_file() and trusted(p).stat().st_size>0
            else: present=bool(executable(p))
            if not present: result.append(pkg)
        return sorted(set(result))
    absent=missing()
    if not absent: return
    apt=executable('/usr/bin/apt-get');dpkg=executable('/usr/bin/dpkg')
    need(apt and dpkg,'missing '+', '.join(absent)+'; trusted apt-get and dpkg required')
    env=dict(ENV, DEBIAN_FRONTEND='noninteractive', NEEDRESTART_SUSPEND='1', SYSTEMD_OFFLINE='1', RUNLEVEL='1')
    def run(args):
        return subprocess.run(args,check=True,env=env,cwd='/',stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,text=True,timeout=600).stdout
    need(not run([dpkg,'--audit']).strip(), 'dpkg has unfinished work; bootstrap will not repair it')
    # Root-private config excludes global apt hooks (notably needrestart/packagekit). Keep signed system sources and keys.
    with tempfile.TemporaryDirectory(dir=trusted(stage_parent),prefix='bootstrap-apt-') as d:
        work=Path(d);empty=work/'empty';empty.mkdir();cfg=work/'apt.conf'
        cfg.write_text('Dir::Etc::parts "'+str(empty)+'";\nDir::Etc::main "/dev/null";\n')
        env['APT_CONFIG']=str(cfg); options=['--no-install-recommends','--no-upgrade','--no-remove']
        try: text=run([apt,'-s',*options,'install',*absent])
        except subprocess.CalledProcessError:
            run([apt,'update']); text=run([apt,'-s',*options,'install',*absent])
        plan=check_plan(text,absent); (work/'plan').write_text(json.dumps(plan))
        # Apt uses a shell for hooks. Keep the command name fixed, with no checkout paths interpolated.
        shutil.copyfile(__file__,work/'guard.py'); hook=work/'guard'; hook.write_text('#!/bin/sh\nexec /usr/bin/python3 -ISB '+str(work/'guard.py')+' --apt-guard '+str(work/'plan')+'\n');hook.chmod(0o700)
        with cfg.open('a') as f: f.write('DPkg::Pre-Install-Pkgs { "'+str(hook)+'"; };\nDPkg::Tools::Options::'+str(hook)+'::Version "2";\n')
        run([apt,'-y',*options,'install',*[k+'='+v for k,v in sorted(plan.items())]])
    need(not missing(), 'required tools still missing after apt')


class GatewayConflict(ValueError):
    pass


def gateway_snapshot(caps):
    fields = ('LoadState', 'ActiveState', 'SubState', 'MainPID', 'ControlGroup', 'InvocationID', 'Id')
    def gateways(scope):
        # The glob is expanded by the manager, not a shell. Request only
        # identity/liveness properties, never ExecStart, Environment or logs.
        result = caps.command('/usr/bin/systemctl', '--'+scope, '--no-pager', 'show', '--all',
                              *['--property='+k for k in fields], 'hermes-gateway*.service')
        need(result.returncode == 0, 'unobserved gateway manager')
        rows = []
        for record in result.stdout.strip().split('\n\n') if result.stdout.strip() else ():
            lines = record.splitlines(); row = dict(line.split('=',1) for line in lines)
            need(len(lines) == len(fields) and set(row) == set(fields) and
                 re.fullmatch(r'hermes-gateway(?:[-@][A-Za-z0-9_.@:-]+)?\.service', row['Id']), 'ambiguous gateway inventory')
            rows.append((scope,row))
        return rows
    rows = gateways('system')
    # Do not require a user bus when the system manager confirms it is absent.
    manager = caps.unit('system', 'user@0.service', fields[:4])
    if not (manager['LoadState'] in ('not-found', 'masked', 'loaded') and
            (manager['ActiveState'], manager['SubState'], manager['MainPID']) == ('inactive', 'dead', '0') and
            caps.endpoints_absent()):
        rows.extend(gateways('user'))
    active = [(s, d) for s, d in rows if d['ActiveState'] == 'active']
    if len(active) > 1:
        raise GatewayConflict('multiple active Hermes gateways; refusing interpreter selection')
    for _, row in rows:
        if row['ActiveState'] != 'active':
            need(row['ActiveState'] in ('inactive', 'failed') and row['MainPID'] == '0', 'gateway in transition')
    if not active: return None
    scope, row = active[0]
    need(row['LoadState'] == 'loaded' and row['SubState'] == 'running' and
         re.fullmatch('[1-9][0-9]{0,9}', row['MainPID']) and
         re.fullmatch('[0-9a-f]{32}', row['InvocationID']) and row['ControlGroup'].startswith('/'),
         'incomplete gateway identity')
    return scope, row['MainPID'], row['ControlGroup'], row['InvocationID'], row['Id']


def base_for_process(image):
    cfg = image.parents[1]/'pyvenv.cfg'
    if not os.path.lexists(cfg): return image
    # Only a trusted copied venv may point us back to its base. Read its
    # bounded metadata, never import the gateway's own site or run its image.
    st = trusted(cfg).stat()
    need(stat.S_ISREG(st.st_mode) and st.st_size <= 16384, 'invalid pyvenv.cfg')
    home = re.findall(r'^home\s*=\s*(/[^\r\n]+)$', cfg.read_text(), re.M)
    need(len(home) == 1, 'ambiguous venv home')
    p = trusted(Path(home[0])/'python3.11')
    need(p.is_file() and p.stat().st_size == image.stat().st_size and digest(p) == digest(image),
         'venv image does not match base')
    return p


def running_runtime(caps=None, proc=Path('/proc')):
    if caps is None: import host_capabilities as caps
    try:
        identity = gateway_snapshot(caps)
        if not identity: return None
        _, pid, group, _, _ = identity
        # Opening the process directory pins the procfs identity: relative reads
        # fail on exit instead of following a recycled numeric PID.
        fd = os.open(proc/pid, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            def observed():
                with os.fdopen(os.open('cgroup', os.O_RDONLY, dir_fd=fd)) as f:
                    need('0::'+group in f.read().splitlines(), 'gateway cgroup changed')
                path = Path(os.readlink('exe', dir_fd=fd))
                need(path.name in ('python', 'python3', 'python3.11') and path.parent.name == 'bin', 'not a supported CPython image')
                trusted(path)
                st = os.stat('exe', dir_fd=fd)
                need(os.path.samestat(path.stat(), st) and os.path.samestat(os.fstat(fd), (proc/pid).stat()),
                     'gateway process or executable replaced')
                return path, st.st_dev, st.st_ino
            original = observed()
            if gateway_snapshot(caps) != identity or observed() != original: return None
            base = base_for_process(original[0])
            if usable(base) and gateway_snapshot(caps) == identity and observed() == original:
                return base
        finally: os.close(fd)
    except GatewayConflict: raise
    except (ValueError, OSError, subprocess.SubprocessError): pass
    return None


def select_runtime(product):
    need(product in ('unitrade','kam'), 'unknown product runtime')
    running = running_runtime()
    if running is not None: return running
    for candidate in SYSTEM:
        if not candidate.parent.exists(): continue
        p=executable(candidate)
        # A known alias must not redirect our sealed venv into HOME, a managed venv or a temporary mount.
        if p in SYSTEM and usable(p): return p
    from public_inputs import transfer
    record=json.loads(trusted(HERE/'public-catalog.json').read_text())['build_python']
    return isolated(Path('/opt')/(product+'-bootstrap-runtime'),record,transfer)


def published_checkout():
    from public_inputs import git, git_tags
    manifest=json.loads(trusted(HERE.parent/'RELEASE.json').read_text())
    series=manifest['release_series']
    need(manifest['product']=='unitrade' and re.fullmatch(r'0\.1\.0a[1-9][0-9]*',series), 'invalid public release series')
    need(git_tags('unitrade').get('v'+series)==git('-C',HERE.parent,'rev-parse','HEAD'),
         'this checkout has not been published as its declared release; no fallback to an older tag')


def prepare(caps, rollback, frontends, *, existing_scope=None, fresh=False):
    rows=caps.runtime_checks(caps.PRODUCT, existing_scope=existing_scope)
    if caps.PRODUCT=='unitrade' and existing_scope is None and frontends and (frontends=='all' or 'telegram' in frontends.split(',')):
        rows.append(caps.linger_check())
    errors=caps.blockers(rows); need(not errors,'; '.join(errors))
    if not rollback:
        # Typical clones already have git. Refuse dirty/tampered checkout before apt as well as before downloading code.
        git_present=bool(executable('/usr/bin/git'))
        if git_present:
            clean_checkout()
            if fresh: published_checkout()
        packages()
        if not git_present:
            clean_checkout()
            if fresh: published_checkout()
        errors=caps.blockers(caps.build_checks()); need(not errors,'; '.join(errors))
    else: clean_checkout()
    return select_runtime(caps.PRODUCT)


def clean_checkout():
    from public_inputs import clean, git
    root=HERE.parent; clean(root,git('-C',root,'rev-parse','HEAD'))


def main(argv):
    if len(argv)==2 and argv[0]=='--apt-guard':
        guard(sys.stdin.read(),json.loads(trusted(Path(argv[1])).read_text())); return
    p=argparse.ArgumentParser(allow_abbrev=False)
    p.add_argument('action',choices=('install','update'));p.add_argument('--frontends');p.add_argument('--rollback',action='store_true')
    a=p.parse_args(argv)
    need(not a.rollback or a.action=='update','--rollback requires update.sh')
    need(os.geteuid()==0 and sys.stdin.isatty() and sys.stderr.isatty(),'interactive root terminal required; nothing changed')
    need(sys.version_info[:2]>=(3,9),'distro bootstrap Python 3.9+ with its standard library required')
    os.umask(0o077); os.chdir('/')
    # Do not let TMPDIR, loader/Python settings, proxies or caller PATH select executable input.
    env=dict(ENV)
    if os.environ.get('SSH_AUTH_SOCK'): env['SSH_AUTH_SOCK']=os.environ['SSH_AUTH_SOCK']
    os.environ.clear(); os.environ.update(env); tempfile.tempdir=None
    target(sys.platform,platform.machine(),Path('/etc/os-release').read_text())
    for name in ('portable_bootstrap.py','host_capabilities.py','public_inputs.py','public_lifecycle.py','public-catalog.json'): trusted(HERE/name)
    sys.path.insert(0,str(HERE))
    import host_capabilities as caps
    if a.frontends is not None and a.frontends!='all':
        roles=a.frontends.split(',')
        need((caps.PRODUCT=='unitrade' and roles==['none']) or len(set(roles))==len(roles) and set(roles)<={'telegram','webtrade','webtrade2'},'invalid frontend selection')
    base = Path('/opt/kam-unitrade-private')
    active = base/'active.json'
    need(not any(os.path.lexists(base/n) for n in ('first-install.json','pending.json')), 'unfinished deployment; manual review required')
    scope = None
    fresh=caps.PRODUCT=='unitrade' and a.action=='install' and not os.path.lexists(active)
    need(a.action!='update' or os.path.lexists(active), 'no installed public deployment to update')
    if fresh:
        # The enrollment inspector imports release-owned code, never the running gateway's tree.
        if executable('/usr/bin/git'): clean_checkout()
        need(not any(os.path.lexists(base/n) for n in ('previous.json','epoch.json','rollback.json')),
             'existing deployment history without an active release; do not initialize')
        for path in map(Path, ('/etc/kam-trade-backend','/run/kam-trade-backend','/var/lib/kam-trade-backend')):
            need(not os.path.lexists(path) or trusted(path).is_dir() and not any(path.iterdir()),
                 'existing backend configuration, runtime or custody; do not initialize')
        selection = caps.enrollment(caps.PRODUCT)
        if selection:
            scope = selection['scope']
            need(a.frontends in (None,'telegram'), 'existing Hermes supports Telegram only; no second frontend is installed')
        argv = [*argv, '--gateway-inventory', caps.enrollment_id(selection)]
    elif caps.PRODUCT == 'unitrade' and os.path.lexists(active):
        record = json.loads(trusted(active).read_text())
        if 'existing_hermes' in record:
            need(a.action == 'install' and not a.rollback, 'existing gateway updates require a separately reviewed handoff; nothing changed')
            scope = record['existing_hermes']['scope']
    py=prepare(caps,a.rollback,a.frontends,existing_scope=scope,fresh=fresh)
    print('Validated public installer CPython: '+str(py),file=sys.stderr,flush=True)
    os.execve(py,[str(py),'-IB',str(HERE/'public_lifecycle.py'),*argv],env)


if __name__=='__main__':
    try: main(sys.argv[1:])
    except BlockingIOError: sys.exit('refused: another bootstrap holds the persistent runtime lock')
    except subprocess.CalledProcessError as exc: sys.exit('refused: '+str(exc.cmd[0])+' exited '+str(exc.returncode)+'; check dependency availability and signed apt sources')
    except RuntimeError:
        sys.exit('refused: existing gateway or competing writer inventory unavailable; nothing authorized')
    except (OSError,ValueError,ImportError,subprocess.TimeoutExpired,tarfile.TarError) as exc:
        sys.exit('refused: '+str(exc))
