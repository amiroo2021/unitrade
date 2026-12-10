# Installer contract: existing gateway, fresh install

```python
from installer.existing_gateway_activation import registered_gateway

with registered_gateway(selection, release) as gateway:
    record = render(release, ['telegram'], variant, public=True,
                    existing_binding=gateway.binding)
    # Publish the backend-only record, start it, and await read-only listener readiness.
    gateway.restart_confirmed()
    # Verify both current origins and commit inside this context.
```

`selection` is the **entire** `host_capabilities.enrollment('unitrade')` dictionary: `scope`, `unit`, `pid`, `generation`, `invocation_id`, `cgroup`, `fragment`, `fragment_sha256`, `executable_sha256`. It is rechecked under the installer lock. A scope string alone is insufficient. `release` must be the sealed absolute `/opt/kam-unitrade-private/releases/<full commit>` directory selected by the caller; there is no `current` or latest-release lookup.

`binding` is `{schema:1, scope, unit:'hermes-gateway.service', home:<absolute verified running profile>, fragment_sha256, executable_sha256, plugin_binding_sha256}`. The first two SHA-256 pins are the approved enrollment pins; the last is the digest of the exact release/host binding bytes placed in this home. Verify the zero-length mode-0400 regular file `__pycache__` alongside the five sealed source files and `host-binding.json`.

Placement and registry enablement happen before yield. The bootstrap inventory occurs before backend start. After backend readiness, `restart_confirmed()` requires `RESTART` from the controlling terminal, restarts only the selected unit, then requires a changed invocation, connected primary adapter and authenticated read-only backend origins for both desks at the exact new PID/generation/revision. Exceptions unwind profile settings and owned placement, and restore the running gateway when a restart was requested. No poller, cloned service, profile/credential migration, journal cleanup or custody restore.
