# Optional offline Telegram extension (schema 1)

If `/etc/unitrade-telegram-extension` is absent, stage and rendering use the ordinary product adapter and profile without adding a plugin, storage variables or mount permissions. No download, environment switch or profile-based discovery selects an extension.

**Opt in before staging a new revision.** An administrator independently reviews and installs a complete bundle at that exact path: root-owned directory, mode `0700`, with no symlinks, hard-linked files, group/world-writable objects or writable ancestors. Provision offline from a trusted source; neither the installer nor an update creates this directory. Do not merge into a pre-existing bundle. Keep the same reviewed selection in place across updates. Keep separate protected backups of the bundle and external data; the profile backup does not include them.

The directory contains only `manifest.json`, `adapter.py` (the reviewed replacement for the **already product-wired** adapter), and the files enumerated in `members`. No installation hooks run. The manifest has these keys:

| Key | Meaning |
| --- | --- |
| `schema`, `plugin` | Integer `1` and the sole additional plugin identifier. |
| `gateway_lock`, `wired`, `adapter` | SHA-256 of the exact gateway lock file, ordinary wired adapter, and replacement adapter respectively. |
| `members` | Mapping from relative serving path to SHA-256. Include `plugins/<plugin>/plugin.yaml`, `__init__.py` in the same package, its Python modules, and any required top-level `*_intake.py`. No overlays of upstream packages or external dependencies. |
| `storage` | `data` and `report`: separate absolute admin-controlled directories below `/srv` or `/root`; `caches`: map from `*_CACHE_PATH` environment names to distinct SQLite basenames in `data`; `readonly`: one required, separate SQLite basename in that directory; `report_env`: the `*_REPORT_PATH` variable. No raw systemd directives are accepted. |

Stage hashes the input, measures the resulting complete gateway file inventory and includes the manifest in the normal immutable release seal. Managed rendering checks the sealed selection against the current admin manifest. Provenance checks and Telegram boot use only the sealed selection; runtime never imports from `/etc`. A different selection cannot retrofit an already sealed revision. A new incompatible lock/adapter requires a separately reviewed bundle; do not bypass the failure by deleting the bundle. An update keeping an existing Telegram role refuses to drop a previously selected extension. Retain the exact manifest/bundle for each rollback revision; on rollback to a revision using this contract, configure the matching selection before rendering.

**Trust boundary:** review the adapter, helper and plugin as trusted Telegram process code, including authorization, plugin namespace and compatibility with both trading desks. A manifest authenticates no author and hashes alone do not establish behavioral safety. The Telegram unit grants the entire process write access to the two specified directories. Its mandatory read-only sibling mount pins an inode, not future host-side replacements. Preflight and boot reject unknown cache entries, links and missing files; serving also verifies mount flags and environment. These are startup checks, not continuous writer fencing, database validation or a restore procedure. Never broaden the permissions or remove unexpected files to force a stage or boot.
