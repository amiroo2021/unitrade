"""Local fixtures only; never select or examine the installed extension."""
import hashlib
import os
from pathlib import Path
import tempfile
import unittest
import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))


def private_fixture():
    # The production gate rejects every writable ancestor, including /tmp.
    if os.geteuid() != 0:
        raise unittest.SkipTest('requires a root-owned fixture hierarchy')
    from release_payload import trusted
    base = Path(tempfile.gettempdir())
    try: trusted(base)
    except ValueError: base = Path('/root')
    if len(base.parts) < 2 or base.parts[1] not in ('srv','root'): base = Path('/root')
    return tempfile.TemporaryDirectory(dir=base)


class ExtensionTests(unittest.TestCase):
    def test_absence_is_opt_out_but_broken_selection_is_not(self):
        from backtest_extension import selection
        with private_fixture() as d:
            root = Path(d) / 'selected'
            self.assertIsNone(selection(root))
            root.symlink_to(Path(d) / 'missing')
            with self.assertRaises((ValueError, FileNotFoundError)):
                selection(root)

    def test_stage_is_exclusive_and_hash_bound(self):
        from backtest_extension import stage_members
        with private_fixture() as d:
            root = Path(d) / 'bundle'; served = Path(d) / 'serving'
            name = 'plugins/example/plugin.yaml'; body = b'name: example\n'
            file = root / name; file.parent.mkdir(parents=True); file.write_bytes(body)
            served.mkdir(); members = {name: hashlib.sha256(body).hexdigest()}
            with self.assertRaises(ValueError):
                stage_members(root, served, members, {'plugins/example/other.py': 'locked'})
            self.assertFalse((served / name).exists())
            with self.assertRaises(ValueError):
                stage_members(root, served, {name: '0' * 64}, {})
            stage_members(root, served, members, {})
            self.assertEqual((served / name).read_bytes(), body)
            with self.assertRaises((ValueError, FileExistsError)):
                stage_members(root, served, members, {})

    def test_storage_policy_is_narrow_and_inventory_is_closed(self):
        from backtest_extension import storage, directives, check_layout
        with private_fixture() as d:
            data = Path(d) / 'history'; report = Path(d) / 'output'
            data.mkdir(); report.mkdir(); key = 'EXAMPLE_CACHE_PATH'
            s = dict(data=str(data), report=str(report), caches={key: 'history.sqlite'},
                     readonly='other.sqlite', report_env='EXAMPLE_REPORT_PATH')
            for name in ('history.sqlite', 'other.sqlite'):
                (data/name).touch()
            ext = {'storage': storage(s)}
            self.assertEqual(set(directives(ext)), {f'Environment={key}={data}/history.sqlite',
                f'ReadWritePaths={data}', f'ReadOnlyPaths={data}/other.sqlite', f'ReadWritePaths={report}',
                f'Environment=EXAMPLE_REPORT_PATH={report}'})
            check_layout(ext, serving=False)
            side = data/'history.sqlite-wal'; side.touch(); check_layout(ext, serving=False); side.unlink()
            for path in (data/'extra', data/'other.sqlite-shm'):
                path.touch()
                with self.assertRaises(ValueError): check_layout(ext, serving=False)
                path.unlink()
            os.link(data/'history.sqlite', side)
            with self.assertRaises(ValueError): check_layout(ext, serving=False)
            with self.assertRaises(ValueError): storage({**s, 'report': '/etc'})
            with self.assertRaises(ValueError): storage({**s, 'report_env': 'LD_PRELOAD'})
            with self.assertRaises(ValueError): storage({**s, 'readonly': '../other.sqlite'})

    def test_manifest_constrains_payload_and_seal_selection(self):
        import json
        from backtest_extension import parse, sealed, RECEIPT
        with private_fixture() as d:
            root = Path(d); h = '1' * 64
            s = dict(data='/srv/example/data', report='/srv/example/reports', caches={'EXAMPLE_CACHE_PATH':'history.sqlite'}, readonly='other.sqlite', report_env='EXAMPLE_REPORT_PATH')
            m = dict(schema=1, plugin='example', gateway_lock=h, wired=h, adapter=h, storage=s,
                     members={n:h for n in ('demo_intake.py','plugins/example/__init__.py','plugins/example/plugin.yaml')})
            raw = json.dumps(m).encode(); self.assertEqual(parse(raw), m)
            for n in ('../worker.py','plugins/other/module.py','plugins/example/sub/../file.py','plugins/example/data.sqlite','os.py'):
                with self.assertRaises(ValueError): parse(json.dumps({**m, 'members':{**m['members'],n:h}}).encode())
            self.assertIsNone(sealed(root)); (root/RECEIPT).write_bytes(raw)
            self.assertEqual(sealed(root), m)
            with self.assertRaises(ValueError): sealed(root, selected=None)
            with self.assertRaises(ValueError): sealed(root, selected=raw+b' ')
            self.assertEqual(sealed(root, selected=raw), m)
