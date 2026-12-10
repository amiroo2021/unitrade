# Existing Hermes gateway binding

Use `./install.sh` from a separate root terminal. Select the existing gateway, not a new Telegram frontend. [Registration and compatibility](existing_gateway_plugin/README.md) describes the supported adapter, Python and PTB versions.

On a fresh host, discovery identifies one running, enabled system or root-user `hermes-gateway.service`, its profile and interpreter. It does not require that UniTrade be registered. The installer builds the pinned dependencies, enables the profile plugin through Hermes, and starts one backend in read-only mode. It asks before restarting the selected gateway. Startup verification checks the new invocation and both socket-backed Telegram origins. Only after this check is the backend enabled at boot. Installation does not acquire execution ownership or enable live trading.

The installed `existing-hermes.json` binds the service scope, unit, home and fragment, executable and plugin-binding hashes. Frontend registration is checked against the measured product release and current backend epoch. Unix peer identity authenticates the gateway process; it does not isolate mutually untrusted plugins inside that root process. Live execution is a separate, explicit operation subject to the existing writer and journal checks. A missing user manager does not establish a live writer fence.

If the operator declines restart, or verification fails, the installer unwinds its plugin placement and settings and removes its provisional backend unit/configuration. If it already requested a restart, it restores the original gateway to running. It does not delete or replay trading custody or journals. An interrupted transaction or foreign file change may require manual recovery: do not delete state or repeat an operation to get past a refusal.

This alpha implements **first installation**, not migration of existing trading custody. Automatic update and version rollback for an existing-gateway binding are not supported in this release; do not use managed-gateway update instructions on that installation.
