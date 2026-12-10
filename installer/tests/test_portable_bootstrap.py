import importlib.util
import io
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import Mock, patch

HERE = Path(__file__).resolve().parents[1]


class PortableTests(unittest.TestCase):
    def setUp(self):
        spec = importlib.util.spec_from_file_location('bootstrap_under_test', HERE/'portable_bootstrap.py')
        self.assertTrue((HERE/'portable_bootstrap.py').is_file(), 'portable bootstrap missing')
        assert spec is not None and spec.loader is not None
        self.b = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.b)

    def test_target(self):
        for distro in ('debian', 'ubuntu'):
            self.b.target('linux', 'x86_64', 'ID="%s"\n' % distro)
        for args in [('linux','aarch64','ID=ubuntu'), ('linux','x86_64','ID=fedora\nID_LIKE=debian'), ('darwin','x86_64','ID=debian')]:
            with self.assertRaises(ValueError): self.b.target(*args)

    def test_wrappers_help_without_python_or_network(self):
        for action in ('install', 'update'):
            script = HERE.parent/(action+'.sh')
            with tempfile.TemporaryDirectory() as tmp:
                standalone = Path(tmp)/script.name
                standalone.write_bytes(script.read_bytes())
                result = subprocess.run(['/bin/sh',standalone,'--help'],capture_output=True,text=True)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn('--frontends',result.stdout)

    def test_extract_confined_links(self):
        for target,ok in [('real',True), ('../../outside',False), ('/etc/shadow',False),('absent',False)]:
            with self.subTest(target=target), tempfile.TemporaryDirectory() as tmp:
                d=Path(tmp); archive=d/'a'; out=d/'out';out.mkdir()
                with tarfile.open(archive,'w:gz') as t:
                    link=tarfile.TarInfo('python/bin/link');link.type=tarfile.SYMTYPE;link.linkname=target;t.addfile(link)
                    f=tarfile.TarInfo('python/bin/real');f.size=1;f.mode=0o6777;t.addfile(f,io.BytesIO(b'x'))
                if ok:
                    self.b.extract(archive,out)
                    self.assertEqual((out/'python/bin/link').read_bytes(),b'x')
                    self.assertFalse((out/'python/bin/real').stat().st_mode & 0o6022)
                else:
                    with self.assertRaises(ValueError): self.b.extract(archive,out)

    @unittest.skipUnless(os.environ.get('PORTABLE_TEST_ARCHIVE'),'set PORTABLE_TEST_ARCHIVE for retained-archive rehearsal')
    def test_real_pinned_archive_and_clean_env_venvs(self):
        import json, shutil
        archive=Path(os.environ['PORTABLE_TEST_ARCHIVE']); pin=json.loads((HERE/'public-catalog.json').read_text())['build_python']
        def transfer(url,dst):
            with archive.open('rb') as src: shutil.copyfileobj(src,dst)
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp); base=root/'runtime'; p=self.b.isolated(base,pin,transfer)
            self.assertEqual(self.b.isolated(base,pin,Mock(side_effect=AssertionError('download during reuse'))),p)
            for role in ('product','worker'):
                dest=root/role; env={'HOME':'/nonexistent','PATH':'/usr/bin:/bin'}
                subprocess.run([p,'-IB','-m','venv','--copies','--without-pip',dest],env=env,cwd='/',check=True)
                exe=dest/'bin/python'; self.assertFalse(exe.is_symlink())
                output=subprocess.check_output([exe,'-IB','-c','import sys,ctypes,ssl,sqlite3,zlib;print(sys.base_prefix,sys.version_info[:3])'],env=env,cwd='/',text=True)
                self.assertEqual(output.strip(),str(p.parents[1])+' (3, 11, 16)')
            changed=p.parents[1]/'lib/python3.11/colorsys.py'; changed.chmod(0o644); changed.write_bytes(changed.read_bytes()+b'\n'); changed.chmod(0o444)
            with self.assertRaisesRegex(ValueError,'seal mismatch'): self.b.isolated(base,pin,transfer)

    def test_apt_plan_only_adds_inert_dependencies(self):
        self.b.check_plan('Inst bubblewrap (1.0 Debian:stable [amd64])\nConf bubblewrap (1.0 Debian:stable [amd64])', ['bubblewrap'])
        for plan in ['Inst bubblewrap [1] (2 Debian [amd64])', 'Remv git [1]', 'Inst python3.14 (1 Debian [amd64])', 'Inst openssh-server (1 Debian [amd64])', 'Conf orphan (1 Debian [amd64])', '']:
            with self.subTest(plan=plan),self.assertRaises(ValueError): self.b.check_plan(plan,['bubblewrap'])

    def test_gate_before_install_and_download(self):
        caps=Mock(); caps.runtime_checks.return_value=[]; caps.blockers.return_value=['existing gateway']
        with patch.object(self.b,'packages') as pkgs, patch.object(self.b,'select_runtime') as choose:
            with self.assertRaisesRegex(ValueError,'existing gateway'): self.b.prepare(caps,False,None)
            pkgs.assert_not_called(); choose.assert_not_called()

    def test_mocked_apt_transaction(self):
        # No apt executable or /opt writes: exercise policy production from private scratch.
        with tempfile.TemporaryDirectory() as tmp:
            calls=[]; installed=False
            def tool(path):
                return None if str(path)=='/missing/bwrap' and not installed else Path(path)
            def run(argv,**kw):
                nonlocal installed
                calls.append(argv); text=''
                if '-s' in argv: text='Inst bubblewrap (1 Debian [amd64])\nConf bubblewrap (1 Debian [amd64])'
                elif '-y' in argv:
                    config=Path(kw['env']['APT_CONFIG']).read_text();self.assertIn('DPkg::Pre-Install-Pkgs',config)
                    self.assertIn('::Version "2"',config);self.assertIn('--no-remove',argv); self.assertIn('bubblewrap=1',argv)
                    self.assertEqual(kw['env']['SYSTEMD_OFFLINE'],'1');installed=True
                return subprocess.CompletedProcess(argv,0,text)
            with patch.object(self.b,'trusted',side_effect=lambda p:p),patch.object(self.b,'TOOLS',{'/missing/bwrap':'bubblewrap'}),patch.object(self.b,'executable',side_effect=tool),patch.object(self.b.subprocess,'run',side_effect=run):
                self.b.packages(stage_parent=Path(tmp)); self.b.packages(stage_parent=Path(tmp))
            self.assertEqual(len(calls),3); self.assertEqual(list(Path(tmp).iterdir()),[])

    def test_apt_guard_aborts_if_transaction_changes(self):
        plan={'git':'1'}; hdr='VERSION 2\nAPT=1\n\n'
        self.b.guard(hdr+'git - < 1 /a.deb\ngit - < 1 **CONFIGURE**',plan)
        for action in ['git 1 = 1 /a.deb','git - < 2 /a.deb','git - < 1 **REMOVE**','python3 - < 1 /a.deb']:
            with self.subTest(action=action),self.assertRaises(ValueError): self.b.guard(hdr+action,plan)

    @unittest.skipUnless(os.getuid()==0,'private root-owned scratch required')
    def test_pin_lock_and_existing_cache_fail_closed(self):
        import fcntl
        with tempfile.TemporaryDirectory() as tmp:
            d=Path(tmp); base=d/'base'; base.mkdir(mode=0o700)
            # Only the real install calls with /opt; use the test runner's private scratch tree.
            if any(x.stat().st_mode & 0o022 for x in (d,*d.parents)): self.skipTest('requires trusted scratch')
            rec={'sha256':'0'*64,'url':'unused'}; fetch=Mock(side_effect=lambda u,f:f.write(b'wrong archive'))
            fd=os.open(base,os.O_DIRECTORY)
            try:
                fcntl.flock(fd,fcntl.LOCK_EX)
                with self.assertRaises(BlockingIOError): self.b.isolated(base,rec,fetch)
                fetch.assert_not_called()
            finally: os.close(fd)
            with self.assertRaisesRegex(ValueError,'SHA-256'): self.b.isolated(base,rec,fetch)
            self.assertEqual(list(base.iterdir()),[])
            (base/rec['sha256']).symlink_to(d)
            with self.assertRaises(ValueError): self.b.isolated(base,rec,fetch)
            self.assertEqual(fetch.call_count,1)

    def test_insecure_import_input_never_probed(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); p = root/'bin/python3.11'; p.parent.mkdir(); p.touch(mode=0o755)
            lib = root/'lib/python3.11'; site = lib/'site-packages'; site.mkdir(parents=True)
            (lib/'os.py').touch(); (lib/'lib-dynload').mkdir()
            if any(x.stat().st_uid or x.stat().st_mode & 0o022 for x in (root,*root.parents)):
                self.skipTest('requires trusted root-owned scratch')
            self.b.audit_base(p)  # avoid a vacuous refusal from an already-invalid fixture
            for target in (lib/'os.py', site, site/'startup.pth', site/'mod.py'):
                with self.subTest(target=target.name), patch.object(self.b.subprocess, 'run') as run:
                    if not target.exists(): target.touch()
                    mode = target.stat().st_mode; target.chmod(mode | 0o002)
                    self.assertFalse(self.b.usable(p)); run.assert_not_called(); target.chmod(mode)
            (site/'startup.pth').write_text('/somewhere/outside\n')
            with patch.object(self.b.subprocess, 'run') as run:
                self.assertFalse(self.b.usable(p)); run.assert_not_called()
            (site/'startup.pth').unlink()
            (site/'sitecustomize.py').touch()
            with patch.object(self.b.subprocess, 'run') as run:
                self.assertFalse(self.b.usable(p)); run.assert_not_called()

    @staticmethod
    def managers(pid, group, system=True, user=False, bus=True):
        dead = dict(LoadState='not-found', ActiveState='inactive', SubState='dead', MainPID='0', ControlGroup='', InvocationID='')
        live = dict(LoadState='loaded', ActiveState='active', SubState='running', MainPID=str(pid), ControlGroup=group, InvocationID='a'*32)
        rows = {('system','hermes-gateway.service'):live if system else dead,
                ('system','user@0.service'):live if bus else dead}
        if bus: rows['user','hermes-gateway.service'] = live if user else dead
        caps = Mock(); caps.endpoints_absent.return_value = not bus
        caps.unit.side_effect = lambda s,n,fields: {k: rows[s,n][k] for k in fields}
        def show(*args):
            scope = 'user' if '--user' in args else 'system'
            assert bus or scope == 'system', 'discovery tried a nonexistent user manager'
            assert args[-1] == 'hermes-gateway*.service' and 'show' in args
            fields = [x.split('=',1)[1] for x in args if x.startswith('--property=')]
            assert set(fields) == {'LoadState','ActiveState','SubState','MainPID','ControlGroup','Id','InvocationID'}
            entries = [dict(Id=n, **d) for (s,n),d in rows.items() if s == scope and n.startswith('hermes-gateway') and d['LoadState'] != 'not-found']
            return subprocess.CompletedProcess(args,0,'\n\n'.join('\n'.join(k+'='+d[k] for k in fields) for d in entries))
        caps.command.side_effect = show
        caps.rows = rows
        return caps

    def test_same_scope_profile_conflict(self):
        caps = self.managers(45,'/gateway',bus=False)
        caps.rows['system','hermes-gateway-research.service'] = dict(caps.rows['system','hermes-gateway.service'], MainPID='87')
        with self.assertRaisesRegex(ValueError,'multiple active'):
            self.b.running_runtime(caps)

    def test_manager_scope_and_conflict(self):
        for system,user,bus,scope in [(True,False,False,'system'), (True,False,True,'system'), (False,True,True,'user')]:
            caps = self.managers(21, '/fixture', system, user, bus)
            self.assertEqual(self.b.gateway_snapshot(caps)[0], scope)
        with self.assertRaisesRegex(ValueError,'multiple active'):
            self.b.running_runtime(self.managers(21, '/fixture', user=True))

    def test_raced_process_or_manager_is_not_selected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp); proc=root/'proc'; d=proc/'241'; d.mkdir(parents=True)
            p=root/'base/bin/python3.11'; p.parent.mkdir(parents=True); p.touch()
            (d/'exe').symlink_to(p); (d/'cgroup').write_text('0::/wrong\n')
            caps=self.managers(241, '/gateway')
            with patch.object(self.b,'usable') as probe:
                self.assertIsNone(self.b.running_runtime(caps,proc)); probe.assert_not_called()
            (d/'cgroup').write_text('0::/gateway\n')
            identity=self.b.gateway_snapshot(caps)
            with patch.object(self.b,'trusted',side_effect=lambda p:p), patch.object(self.b,'gateway_snapshot',side_effect=[identity,(*identity[:-1],'b'*32)]), patch.object(self.b,'usable') as probe:
                self.assertIsNone(self.b.running_runtime(caps,proc)); probe.assert_not_called()
            def recycle(_):
                d.rename(proc/'retired'); d.mkdir(); (d/'exe').symlink_to(p)
                (d/'cgroup').write_text('0::/gateway\n'); return True
            with patch.object(self.b,'trusted',side_effect=lambda p:p), patch.object(self.b,'usable',side_effect=recycle) as probe:
                self.assertIsNone(self.b.running_runtime(caps,proc)); probe.assert_called_once_with(p)

    @unittest.skipUnless(os.environ.get('PORTABLE_TEST_BASE'), 'set PORTABLE_TEST_BASE to a standalone development CPython 3.11 prefix')
    def test_isolated_gateway_real_venv(self):
        for layout in ('--symlinks', '--copies'):
            with self.subTest(layout=layout): self.check_gateway_venv(layout)

    def check_gateway_venv(self, layout):
        import shutil
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp); prefix=root/'base'; shutil.copytree(os.environ['PORTABLE_TEST_BASE'],prefix,symlinks=True)
            base=prefix/'bin/python3.11'; self.b.audit_base(base)
            hermes=root/'hermes'; args=['-IB','-m','venv','--without-pip']
            subprocess.run([base,*args,layout,hermes],env=self.b.ENV,check=True)
            def inventory():
                return [(str(p),p.lstat().st_mtime_ns,p.lstat().st_size) for p in sorted(hermes.rglob('*'))]
            before=inventory()
            with subprocess.Popen([hermes/'bin/python','-IB','-c','import sys;print("ready",flush=True);sys.stdin.read()'],
                                  env=self.b.ENV,stdin=subprocess.PIPE,stdout=subprocess.PIPE) as child:
                assert child.stdin is not None and child.stdout is not None
                try:
                    self.assertEqual(child.stdout.readline(),b'ready\n')
                    group=next(x[3:] for x in Path('/proc',str(child.pid),'cgroup').read_text().splitlines() if x.startswith('0::'))
                    selected=self.b.running_runtime(self.managers(child.pid,group,bus=False))
                    self.assertEqual(selected,base)
                    product=root/'product'; subprocess.run([selected,*args,'--copies',product],env=self.b.ENV,check=True)
                    exe=product/'bin/python'; self.assertFalse(exe.is_symlink())
                    self.assertEqual(subprocess.check_output([exe,'-IB','-c','import sys; print(sys.prefix,sys.base_prefix,sep="\\n")'],env=self.b.ENV,text=True).splitlines(),[str(product),str(prefix)])
                    self.assertEqual(inventory(),before)
                finally: child.stdin.close()

    def test_running_base_precedes_static_choices(self):
        base = Path('/fixture/base/bin/python3.11')
        with patch.object(self.b, 'running_runtime', return_value=base, create=True), patch.object(self.b, 'executable', side_effect=AssertionError('static selection')):
            self.assertEqual(self.b.select_runtime('unitrade'), base)

    def test_no_system_python_or_site_changes(self):
        with patch.object(self.b,'running_runtime',return_value=None), patch.object(self.b,'executable',side_effect=lambda p:p),patch.object(self.b,'usable',side_effect=[False,True]) as checks:
            self.assertEqual(self.b.select_runtime('kam'),self.b.SYSTEM[1]); self.assertEqual(checks.call_count,2)

    def test_reject_redirected_system_candidate_under_home(self):
        hidden=Path('/root/.hermes/python/bin/python3.11'); real=Path('/usr/bin/python3.11')
        with patch.object(self.b,'running_runtime',return_value=None), patch.object(self.b,'executable',side_effect=[hidden,real]),patch.object(self.b,'usable',return_value=True) as probe:
            self.assertEqual(self.b.select_runtime('kam'),real); probe.assert_called_once_with(real)

    def test_nonroot_writable_runtime_or_link_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            d=Path(tmp); sub=d/'sub';sub.mkdir();sub.chmod(0o777); alias=d/'alias';alias.symlink_to(sub)
            for p in (sub,alias):
                with self.assertRaises(ValueError): self.b.trusted(p)


if __name__=='__main__': unittest.main()
