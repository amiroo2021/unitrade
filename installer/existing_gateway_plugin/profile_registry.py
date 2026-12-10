"""Narrow stock Hermes CLI/registry bridge, executed by the selected gateway's Python.

Never import a discovered plugin to check whether its manifest is selectable.
Only enabled/disabled plugin names leave this process, never profile contents.
"""
import json
import os
from pathlib import Path
import runpy
import sys


def main():
    host, home, action = sys.argv[1:]
    sys.path.insert(0, host)
    from hermes_constants import get_hermes_home
    from hermes_cli import plugins_cmd as registry
    from hermes_cli.config import get_config_path, require_readable_config_before_write, save_config
    home = Path(home)
    if get_hermes_home() != home or get_config_path() != home/'config.yaml':
        raise ValueError('wrong registry profile')
    slug = 'unitrade-gateway'
    if action == 'enable':
        # Pin the profile explicitly; the interactive sticky profile is irrelevant.
        name = home.name if home.parent.name == 'profiles' else 'default'
        sys.argv = ['hermes','--profile',name,'plugins','enable',slug]
        runpy.run_module('hermes_cli.main', run_name='__main__')
        return
    if action == 'state':
        entry = registry._find_plugin_entry(slug)
        if not (entry and entry[0] == entry[5] == slug and entry[3] == 'user' and
                Path(entry[4]) == home/'plugins'/slug):
            raise ValueError('stock registry did not select installed profile plugin')
    raw = require_readable_config_before_write(get_config_path())
    section = raw.get('plugins', {})
    if not isinstance(section, dict):
        raise ValueError('invalid plugin settings')
    def snapshot():
        state = {k:section[k] for k in ('enabled','disabled') if k in section}
        if any(type(v) is not list or any(type(x) is not str for x in v) for v in state.values()):
            raise ValueError('invalid plugin lists')
        return {'section': 'plugins' in raw, 'lists': state}
    now = snapshot()
    if action == 'restore':
        old = json.load(sys.stdin)
        # A stock enable can have written just the first list when interrupted.
        # Do not overwrite concurrent edits to other plugins' selections.
        for key in ('enabled','disabled'):
            old_list = old['lists'].get(key, [])
            current = now['lists'].get(key, [])
            # Config defaults can materialize on the first stock enable; compare
            # to the previously observed *effective* lists as well as raw lists.
            if set(current)-{slug} not in (set(old_list)-{slug},set(old['effective'][key])-{slug}):
                raise RuntimeError('concurrent change to plugin selections')
            if key in old['lists']: section[key] = old_list
            else: section.pop(key,None)
        if section or old['section']: raw['plugins'] = section
        else: raw.pop('plugins',None)
        save_config(raw)
        return
    if action not in ('state','settings'): raise ValueError('invalid registry action')
    now['effective'] = dict(enabled=sorted(registry._get_enabled_set()),disabled=sorted(registry._get_disabled_set()))
    print('UNITRADE_PLUGIN_STATE='+json.dumps(now))


if __name__ == '__main__': main()
