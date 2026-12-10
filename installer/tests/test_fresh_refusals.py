"""Record-only status and refusal diagnostics; no host manager or real credentials."""
from pathlib import Path
import subprocess
import sys
from types import SimpleNamespace as NS
import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT/'installer'), str(ROOT)]
import public_lifecycle as p
import release_manage as m

@pytest.fixture
def records(tmp_path, monkeypatch):
    monkeypatch.setattr(m, 'BASE', tmp_path/'base')
    for attr, file in [('ACTIVE','active.json'),('EPOCH','epoch.json'),('PENDING','pending.json'),('HISTORY','previous.json')]:
        monkeypatch.setattr(m, attr, m.BASE/file)
    monkeypatch.setattr(m, 'trusted', lambda path: path if path.resolve(strict=True)==path else pytest.fail('indirect path'))
    monkeypatch.setattr(m.os, 'geteuid', lambda: 0)
    read=Path.read_text
    monkeypatch.setattr(Path,'read_text',lambda path,*a,**kw:'systemd' if str(path)=='/proc/1/comm' else read(path,*a,**kw))
    monkeypatch.setattr(p,'reject_observer',lambda:None)
    monkeypatch.setattr(m,'run',lambda *_a,**_kw: (_ for _ in ()).throw(subprocess.CalledProcessError(1,'fixture')))
    return tmp_path

def test_status_absent_then_installed_read_only(records):
    args=NS(action='status',cache=None)
    result=m.main(args)
    assert result['status']=='not installed' and result['authority']=='not probed'
    assert list(records.iterdir())==[]
    m.BASE.mkdir(mode=0o700)
    m.ACTIVE.write_text('{"rev":"'+('a'*40)+'","roles":[],"channel":"public"}')
    m.EPOCH.write_text('"'+('b'*32)+'"')
    before={f:f.stat().st_mtime_ns for f in m.BASE.iterdir()}
    assert m.main(args)['revision']=='a'*40
    assert before=={f:f.stat().st_mtime_ns for f in m.BASE.iterdir()}

def test_unknown_valueerror_is_not_public(monkeypatch):
    def need(): raise ValueError('fixture-secret')
    def fail(_): need()
    monkeypatch.setattr(p,'dispatch', fail)
    monkeypatch.setattr(sys,'argv',['install.sh','install'])
    with pytest.raises(SystemExit) as caught:p.main()
    assert 'fixture-secret' not in str(caught.value) and 'ValueError' in str(caught.value)

@pytest.mark.parametrize('scope',['system','user'])
@pytest.mark.parametrize('running',[False,True])
def test_enabled_gateway_refusal_before_mutation(tmp_path,monkeypatch,scope,running):
    from release_lifecycle import LifecycleRefusal
    missing=dict(LoadState='not-found',ActiveState='inactive',SubState='dead',MainPID='0',UnitFileState='')
    def probe(unit):
        if unit==(scope,'hermes-gateway.service'):
            return dict(missing,LoadState='loaded',UnitFileState='enabled',**({'ActiveState':'active','SubState':'running','MainPID':'31'} if running else {}))
        return missing
    if m.PRODUCT=='unitrade':
        from installer.ut_system import Host
        h=Host(tmp_path);monkeypatch.setattr(h,'probe',probe)
        monkeypatch.setattr(h,'ctl',lambda *_:pytest.fail('never mutate unit'))
        run=lambda:h.fences(create=True)
    else:
        import release_variant as variant
        run=lambda:variant.fence(True,probe)
    with pytest.raises(LifecycleRefusal, match=scope+':hermes-gateway.service.*separate.*transition'):run()
    assert list(tmp_path.iterdir())==[]

def test_missing_parent_and_unreadable_record(records,monkeypatch):
    monkeypatch.setattr(m,'BASE',records/'absent'/'deployment')
    assert m.main(NS(action='status',cache=None))['status']=='not installed'
    assert list(records.iterdir())==[]
    monkeypatch.setattr(m,'BASE',m.ACTIVE.parent)
    m.BASE.mkdir(mode=0o700);m.ACTIVE.write_text('{broken fixture-secret')
    with pytest.raises(ValueError) as caught:m.main(NS(action='status',cache=None))
    from release_lifecycle import public_reason
    assert 'fixture-secret' not in public_reason(caught.value)


def test_no_user_manager_is_actionable(monkeypatch):
    from release_lifecycle import public_reason
    monkeypatch.setattr(m.subprocess,'run',lambda *a,**kw: NS(returncode=1,stdout='',stderr='fixture-secret'))
    with pytest.raises(ValueError) as caught:m.probe(('user','hermes-gateway.service'))
    msg=public_reason(caught.value)
    assert 'root user manager' in msg and 'fixture-secret' not in msg


def test_writer_missing_masks_refuse_later_start(tmp_path,monkeypatch):
    if m.PRODUCT!='unitrade':pytest.skip('UniTrade canonical masks')
    from installer import ut_system as u
    h=u.Host(tmp_path); (tmp_path/'proc').mkdir()
    monkeypatch.setattr(h,'probe',lambda unit: dict(LoadState='not-found',ActiveState='inactive',SubState='dead',MainPID='0',UnitFileState=''))
    monkeypatch.setattr(h,'ctl',lambda *_:pytest.fail('do not mask during verification'))
    with pytest.raises(RuntimeError,match='legacy boot fence missing'):h.fences()

def test_system_gateway_refuses_before_unavailable_user_bus(records,monkeypatch):
    seen=[]
    def probe(unit):
        seen.append(unit)
        assert unit==('system','hermes-gateway.service'), 'queried user manager or unrelated unit before reporting the existing gateway'
        return dict(LoadState='loaded',ActiveState='active',SubState='running',UnitFileState='enabled',MainPID='123')
    monkeypatch.setattr(m,'probe',probe)
    variant=NS(UNITS={'telegram':('user','kam-socket-hermes-gateway.service')})
    with pytest.raises(m.LifecycleRefusal, match='system:hermes-gateway.service'):p.precheck('install',None,variant)
    assert seen==[('system','hermes-gateway.service')] and list(records.iterdir())==[]
