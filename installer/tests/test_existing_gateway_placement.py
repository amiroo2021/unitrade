"""Existing gateway lifecycle: offline placement only, no service/network calls."""
from pathlib import Path
import hashlib
import sys
import pytest

INSTALLER = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(INSTALLER))
SLUG = 'unitrade-gateway'
NAMES = ('plugin.yaml', '__init__.py', 'attach.py', 'contract.py', 'runtime.py', 'host-binding.json')


@pytest.fixture
def private_tmp(tmp_path):
    if any(p.stat().st_uid != 0 or p.stat().st_mode & 0o022 for p in (tmp_path,*tmp_path.parents)):
        pytest.skip('placement requires root-owned private scratch (including ancestors)')
    return tmp_path


@pytest.mark.parametrize('selected,other', [('system','missing-manager'),('user','absent'),('system','absent')])
def test_unique_candidate_refuses_before_bootstrap_mutations(monkeypatch, selected, other):
    import host_capabilities as caps
    import portable_bootstrap as boot
    running=dict(LoadState='loaded', ActiveState='active', SubState='running', MainPID='51', UnitFileState='enabled')
    absent=dict(LoadState='not-found', ActiveState='inactive', SubState='dead', MainPID='0', UnitFileState='')
    def unit(scope,name,fields):
        if name=='user@0.service': return absent
        if scope==selected: return running
        if other=='missing-manager': raise caps.ProbeFailure('no user bus')
        return absent
    monkeypatch.setattr(caps,'unit',unit); monkeypatch.setattr(caps,'endpoints_absent',lambda: True)
    for op in ('hierarchy','context','manager_peer','socketpair','namespace'):
        monkeypatch.setattr(caps,op,lambda *args:'fixture')
    monkeypatch.setattr(boot,'packages',lambda:pytest.fail('no package mutation'))
    monkeypatch.setattr(boot,'select_runtime',lambda *_:pytest.fail('no downloads'))
    with pytest.raises(ValueError,match='existing '+selected+' gateway.*no approved') as exc:
        boot.prepare(caps,False,None)
    assert 'this release needs live root-user' not in str(exc.value)


@pytest.mark.parametrize('opposite', ['RUNNING GATEWAY','UNOBSERVED','CONFLICT'])
def test_second_or_unobservable_gateway_never_selects(monkeypatch, opposite):
    import host_capabilities as caps
    monkeypatch.setattr(caps, 'manager_check',lambda scope,*a,**kw:
                        ('RUNNING GATEWAY' if scope=='system' else opposite,scope,'fixture'))
    scope,rows=caps.gateway_selection('unitrade')
    assert scope is None and caps.blockers(rows)


def bundle(root, version):
    folder = root / SLUG
    folder.mkdir(parents=True)
    expected = {}
    for name in NAMES:
        data = (version + ':' + name).encode()
        f = folder / name; f.write_bytes(data); f.chmod(0o400)
        expected[name] = hashlib.sha256(data).hexdigest()
    folder.chmod(0o500)
    return folder, expected


def test_scoped_placement_and_failed_update_restore(private_tmp):
    import existing_gateway_lifecycle as life
    tmp_path=private_tmp
    home = tmp_path/'profile'; home.mkdir()
    settings = home/'config.yaml'; settings.write_bytes(b'plugins: {enabled: [other]}\n')
    secrets = home/'.env'; secrets.write_bytes(b'private fixture\n')
    unrelated = home/'plugins'/'other'; unrelated.mkdir(parents=True); (unrelated/'keep').write_bytes(b'unrelated')
    a, first = bundle(tmp_path/'stage1','one'); b, second = bundle(tmp_path/'stage2','two')
    with life.place_plugin(home, a, expected=first) as dst:
        assert dst == home/'plugins'/SLUG and (dst/'runtime.py').read_bytes()==b'one:runtime.py'
    with pytest.raises(RuntimeError,match='origins'):
        with life.place_plugin(home,b,expected=second,previous=first):
            assert (dst/'runtime.py').read_bytes()==b'two:runtime.py'
            raise RuntimeError('missing both origins')
    assert (dst/'runtime.py').read_bytes()==b'one:runtime.py' and (b/'runtime.py').read_bytes()==b'two:runtime.py'
    with life.place_plugin(home,b,expected=second,previous=first): pass
    assert (dst/'runtime.py').read_bytes()==b'two:runtime.py' and (b/'runtime.py').read_bytes()==b'one:runtime.py'
    assert (unrelated/'keep').read_bytes()==b'unrelated' and settings.read_bytes()==b'plugins: {enabled: [other]}\n' and secrets.read_bytes()==b'private fixture\n'


def test_existing_update_checks_only_backend_profile(monkeypatch):
    import public_lifecycle as pub
    from types import SimpleNamespace as NS
    calls=[]
    monkeypatch.setattr(pub,'precheck',lambda *a:None); monkeypatch.setattr(pub,'reject_observer',lambda:None)
    monkeypatch.setattr(pub,'setup',lambda roles,*,create:calls.append((roles,create)))
    monkeypatch.setattr(pub.m,'collect',lambda *a:{})
    monkeypatch.setattr(pub.m,'custody_abi_source',lambda *_:'test-abi')
    rec: dict = dict(existing_hermes={'scope':'system'},roles=['telegram'], units={'backend':'body'},custody_abi='test-abi')
    pub.apply_setup(NS(action='update', frontends=None),rec,None)
    assert calls == [([],False)]
    rec['units']['telegram']='foreign'
    with pytest.raises(ValueError,match='existing gateway'): pub.apply_setup(NS(action='update',frontends=None),rec,None)
    assert calls == [([],False)]


def test_update_wont_stage_with_missing_backend_verifier(tmp_path):
    import existing_gateway_lifecycle as life
    assert hasattr(life, 'place_update'), 'missing authenticated update transaction'
    from unittest.mock import patch
    with patch.dict(sys.modules, {'installer.existing_hermes_admission':None}):
        with pytest.raises(ValueError,match='backend admission'), life.place_update({},tmp_path/'release',{},tmp_path/'stage'):
            pytest.fail('unverified update')
    assert list(tmp_path.iterdir())==[]


def test_real_sealed_stage_places_only_reviewed_plugin(private_tmp):
    """Exercise actual stage/attest + Linux directory exchange. Not a running gateway."""
    import json, os, shutil, subprocess
    import release_payload as payload
    import existing_gateway_lifecycle as life
    from existing_gateway_plugin import stage
    tmp_path=private_tmp
    git = '/usr/bin/git'; host_src = os.environ.get('HOST_SRC','/usr/local/lib/hermes-agent')
    lock = INSTALLER/'release-lock/gateway.json'
    rev = '522e121e90a08d0705343c32665d4b9a7a2c07b3'
    if subprocess.run([git,'-C',host_src,'cat-file','-e',rev+'^{commit}'],capture_output=True).returncode:
        pytest.skip('requires locked gateway sources in HOST_SRC')
    host = tmp_path/'serving'; adapter = stage.contract.ADAPTER
    for name in (*stage.HOST_FILES,adapter):
        f=host/name; f.parent.mkdir(parents=True,exist_ok=True)
        f.write_bytes(subprocess.check_output([git,'-C',host_src,'show',rev+':'+name]))
    f=host/adapter; text=f.read_text()
    start='        app.add_handler(TelegramMessageHandler(filters.TEXT & ~filters.COMMAND'
    f.write_text(text.replace('            self._wire_plugin_handlers(self._app)\n','').replace(start,'        self._wire_plugin_handlers(app)\n'+start,1))
    src=tmp_path/'unsealed/source'; plugin=src/'installer/existing_gateway_plugin/unitrade_gateway'
    plugin.mkdir(parents=True); (src/'installer/release-lock').mkdir()
    shutil.copyfile(lock,src/'installer/release-lock/gateway.json')
    for name in life.FILES-{'host-binding.json'}: shutil.copyfile(stage.SOURCE/name,plugin/name)
    for args in [('init','-q'),('add','.'),('-c','user.name=fixture','-c','user.email=fixture@invalid','commit','-qm','fixture')]:
        subprocess.run([git,'-C',src,*args],check=True)
    release=tmp_path/subprocess.check_output([git,'-C',src,'rev-parse','HEAD'],text=True).strip(); src.parent.rename(release)
    (release/'seal.json').write_text(json.dumps(payload.inventory(release)))
    result=stage.stage(host,release,tmp_path/'stage')
    assert isinstance(result['binding_sha256'],str) and isinstance(result['plugin'],str)
    expected={name:payload.hashfile(release/'source/installer/existing_gateway_plugin/unitrade_gateway'/name) for name in life.FILES-{'host-binding.json'}}
    expected['host-binding.json']=result['binding_sha256']; home=tmp_path/'profile'; home.mkdir()
    with life.place_plugin(home,Path(result['plugin']),expected=expected) as dst:
        assert life.inventory(dst)==expected and json.loads((dst/'host-binding.json').read_bytes())['release']==str(release)
    assert [p.name for p in (home/'plugins').iterdir()]==[life.SLUG] and result['activated'] is False


def test_no_takeover_or_drifted_bundle(private_tmp):
    import existing_gateway_lifecycle as life
    tmp_path=private_tmp
    home=tmp_path/'home'; home.mkdir()
    staged,expected=bundle(tmp_path/'stage','one')
    wrong=dict(expected, **{'plugin.yaml':'a'*64})
    with pytest.raises(ValueError), life.place_plugin(home,staged,expected=wrong): pass
    assert not (home/'plugins').exists()
    with pytest.raises(RuntimeError), life.place_plugin(home,staged,expected=expected): raise RuntimeError('failed readiness')
    assert staged.is_dir() and not (home/'plugins').exists()
    foreign=home/'plugins'/SLUG; foreign.mkdir(parents=True); (foreign/'mine').touch()
    with pytest.raises(ValueError), life.place_plugin(home,staged,expected=expected): pass
    assert (foreign/'mine').is_file() and staged.is_dir()
