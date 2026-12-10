"""Shared managed Telegram renderer; a private loopback descriptor is optional."""
import json
from pathlib import Path
import shutil
from release_payload import trusted,need

ADAPTER = Path('plugins/platforms/telegram/adapter.py')


def render_managed(raw, profile, work, ext=None, replacement=None):
    """Build the ordinary product routes first, for both stage and configuration."""
    from adapter_wiring import apply_adapter_wiring, verify_adapter_wiring
    from release_payload import hashfile
    root = work/'gateway'; target = root/ADAPTER
    target.parent.mkdir(parents=True); shutil.copyfile(raw, target)
    home = work/'profile'; home.mkdir(); cfg = home/'config.yaml'
    cfg.write_text(initial_config(profile))
    result = apply_adapter_wiring(hermes_root=root, hermes_home=home, capabilities=['trade'])
    need(result['ok'] and verify_adapter_wiring(hermes_root=root, capabilities=['trade'])[0], 'unsupported Telegram adapter')
    if ext is None: return target.read_text(), cfg.read_text()
    from backtest_extension import regular
    import hashlib
    import yaml
    from kamconfig import parse_config
    need(hashfile(target) == ext['wired'], 'extension is incompatible with wired adapter')
    if replacement is None: raise ValueError('missing selected extension adapter')
    body = regular(replacement).read_bytes()
    need(hashlib.sha256(body).hexdigest() == ext['adapter'], 'extension adapter mismatch')
    document = parse_config(cfg); enabled = document.setdefault('plugins', {}).setdefault('enabled', [])
    need(isinstance(enabled, list) and ext['plugin'] not in enabled, 'ambiguous extension selection')
    enabled.append(ext['plugin'])
    return body.decode('utf-8'), yaml.safe_dump(document, sort_keys=False)

def initial_config(profile):
    f=profile/'telegram-loopback.json'
    if not f.exists():return '{}\n'
    trusted(f);st=f.stat();need(f.is_file() and st.st_nlink==1 and st.st_mode&0o777==0o600 and st.st_size<256,'unsafe Telegram offline endpoint descriptor');d=json.loads(f.read_bytes());need(isinstance(d,dict) and set(d)=={'port'} and type(d['port']) is int and 1024<=d['port']<=65535,'invalid local Bot API port');base='http://127.0.0.1:'+str(d['port']);return json.dumps({'platforms':{'telegram':{'extra':{'base_url':base+'/bot','base_file_url':base+'/file/bot'}}}})+'\n'
