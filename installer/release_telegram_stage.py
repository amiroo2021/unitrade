"""Build a measured Telegram serving tree without modifying the upstream gateway."""
import hashlib
import json
import shutil
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
dest = ROOT.parent
sys.path.insert(0, str(ROOT/'installer'))
from backtest_extension import RECEIPT, SELECTION, parse, regular, selection, stage_members
from release_payload import hashfile, need, trusted
from release_telegram import ADAPTER, render_managed


def build_serving(raw, dest, lock, bundle):
    from adapter_wiring import verify_adapter_wiring
    selected = selection(bundle); ext = None if selected is None else parse(selected)
    spec = json.loads(lock.read_bytes()); expected = dict(spec['members'])
    need(hashfile(raw/ADAPTER) == expected[str(ADAPTER)], 'unbound gateway adapter')
    if ext is not None:
        need(hashfile(lock) == ext['gateway_lock'], 'extension is incompatible with gateway lock')
        # Reject any undeclared input (including links, device files, caches or local settings).
        files = set()
        for p in bundle.rglob('*'):
            trusted(p)
            if not p.is_dir():
                regular(p); files.add(str(p.relative_to(bundle)))
        need(files == {'manifest.json', 'adapter.py', *ext['members']}, 'unmeasured extension input')
    served = dest/'gateway-serving'; shutil.copytree(raw, served)
    with tempfile.TemporaryDirectory(dir=dest) as t:
        work = Path(t)
        body, _ = render_managed(raw/ADAPTER, work, work, ext, bundle/'adapter.py')
        (served/ADAPTER).write_bytes(body.encode())
    if ext is not None:
        stage_members(bundle, served, ext['members'], expected)
        expected.update(ext['members'])
    expected[str(ADAPTER)] = hashlib.sha256(body.encode()).hexdigest()
    need(verify_adapter_wiring(hermes_root=served, capabilities=['trade'])[0] and expected == {
        p.relative_to(served).as_posix(): hashfile(p) for p in served.rglob('*') if p.is_file()
    }, 'unmeasured gateway serving file')
    if selected is not None:
        with (dest/RECEIPT).open('xb') as f: f.write(selected)
    return served


def main():
    need(Path(sys.prefix) == dest/'product' and sys.flags.isolated and ROOT == dest/'source'
         and Path('/proc/1/comm').read_text().strip() == 'systemd', 'private stage interpreter required')
    served = build_serving(dest/'gateway', dest, ROOT/'installer/release-lock/gateway.json', SELECTION)
    sys.path.insert(0, str(served)); import tui_gateway.server, tui_gateway.methods_groups
    print('sealed gateway layout; room worker imports available')


if __name__ == '__main__': main()
