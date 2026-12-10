# UniTrade

One read-only-by-default backend serves every frontend over an authenticated local Unix socket. No backend TCP listener or direct frontend execution. Switch between Telegram `/trade`, WebTrade and WebTrade2 without restarting services, cancelling ladders or resubmitting unfinished operations. Installation and update do not grant live writes.

## Install after publication

Ubuntu 24.04 LTS and Debian are primary installer targets on x86-64. Run from a root terminal in a root-controlled checkout on a systemd host. The trading wheel set needs CPython 3.11; the installer selects or provisions a compatible runtime without replacing the system interpreter. Support is determined by the required host operations, not a kernel release number. A container or a security policy can block an operation even on a recent kernel.

**Existing Hermes, first install:** Use an independent root terminal (for example SSH), not a command session running inside the gateway that will restart. Leave the existing gateway running. Do not install another bot, re-enter its token, enable linger, clear custody, or remove a journal. A compatible interpreter belonging to the active Hermes service is preferred; the product dependencies belong in UniTrade’s isolated environments, not in Hermes’s environment.

The first-install acceptance sequence is: discover the active service and profile; install dependencies; register `unitrade-gateway` alongside the profile’s existing plugins; start only the UniTrade backend with writes disabled; then ask the operator before restarting **the same gateway unit**. Success requires both `/trade` and `/tradespot` registrations to reach that backend. Neither this restart confirmation nor successful verification authorizes live execution. An optional diagnostic, `/usr/bin/python3 -IB installer/host_capabilities.py`, is not an installation step or proof that the routes work.

```sh
git clone --branch v0.1.0a8 --single-branch https://github.com/amiroo2021/unitrade.git
cd unitrade
./install.sh
# After install, confirm the selected release and serving origins:
./release status
./release verify
```

On a dedicated host **without an existing Hermes gateway**, choose `telegram`, `webtrade`, `webtrade2`, a comma-separated combination, or `all`. Do not select `all` to add trading to an existing Telegram gateway. The installer selects a compatible tag from the public Git repository (existing SSH or anonymous HTTPS), verifies exact upstream inputs and the TradeCore wheel, and sets up two isolated environments (product and Apex worker) and the selected services. No manual cache, wheelhouse or TradeCore installation. Missing tagged inputs or mismatched hashes are a refusal, not permission to install latest.

## Configure locally

UniTrade-managed profiles: `/var/lib/kam-unitrade-profiles/`. Keep exchange keys in `execution/.env` and web credentials in each selected frontend’s `.env`. For an existing Hermes gateway, leave its bot credentials in place. Only a newly provisioned dedicated Telegram frontend uses `telegram/.env`. Never put exchange credentials in socket frontends. Use the venue’s existing account names, e.g. `HYPERLIQUID_<ALIAS>_WALLET` and `HYPERLIQUID_<ALIAS>_SECRET`. The bot needs `TELEGRAM_BOT_TOKEN` and one numeric `TELEGRAM_ALLOWED_USERS`. Use the wizard or a private editor: directory 0700, file 0600, literal `NAME=value`, never shell-source it. Existing secrets are not replaced.

WebTrade requires `WEB_PASSWORD` and `WEB_SESSION_SECRET`; WebTrade2 uses `WEBTRADE2_PASSWORD` and `WEBTRADE2_SESSION_SECRET` (existing `TRADE_WEB_` and `WEB_` auth fallbacks remain). Keep session secrets stable. Listeners default to **0.0.0.0:9001** and **0.0.0.0:9009**. Override with `WEBTRADE_HOST` / `WEBTRADE_PORT` and `WEBTRADE2_HOST` / `WEBTRADE2_PORT` in the respective profile. Browse to `http://HOST:9001` or `http://HOST:9009`. Plain HTTP does not encrypt passwords, session cookies or trading requests. HTTPS, a VPN or a firewall are optional; authentication is required.

## Operate and recover

`./release status` shows the installed revision and pending changes; `./release verify` checks selected services and origins. Inspect selected units with `systemctl status kam-trade-backend.service kam-socket-webtrade.service kam-socket-webtrade2.service` and `systemctl --user status kam-socket-hermes-gateway.service`. Do not restart a writer to change interfaces.

On an **existing Hermes gateway**, v0.1.0a8 supports first installation, not automated version update or downgrade. See the [binding and failure recovery notes](installer/EXISTING-HERMES-BINDING.md). The following update instructions are for the dedicated managed layout only.

Before updating, independently inventory and fence external writers, resolve unfinished or ambiguous operations, and establish read-only/legacy ownership. The confirmation does not replace local ownership and journal checks. Authenticated encrypted backups are under `/var/backups/unitrade-release/`; protect a separate copy of `/etc/unitrade-release-keys/backup.key`. `./update.sh --rollback` can select the authenticated prior compatible revision when ownership and deployment still match. It never rolls economic state backwards. After any refusal or interruption keep journals, key and archives; inspect status rather than replaying operations.

See [advanced offline installation](installer/OFFLINE-INSTALL.md), [lifecycle contract](installer/PRIVATE-RELEASE.md) and [rights](RIGHTS.md). See LICENSE for the scoped first-party MIT grant. Vendor redistribution rights are not granted here.
