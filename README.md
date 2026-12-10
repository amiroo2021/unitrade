# UniTrade

Telegram, WebTrade and WebTrade2 use one execution backend through its authenticated local Unix socket, with no direct fallback. The backend starts read-only. This installer adapts [the lightweight August KAM installer](https://github.com/amiroo2021/kam/tree/4cc0d126199b2f89bb8a8f82f7fa249d2ccefabc); the trading payload is from the current product, not that historical release. Choose **one** trading product on a host. This is not an automatic migration of a different deployment or existing custody.

## First install

Use an independent root terminal on the existing Hermes server. A normal install asks you to type `RESTART` before it restarts the selected gateway to load its plugin; it does not start another bot. WebTrade and WebTrade2 are included by default. Before installing, privately edit the selected Hermes profile's `.env` to provide `WEB_PASSWORD`, `WEB_SESSION_SECRET`, `WEBTRADE2_PASSWORD` and `WEBTRADE2_SESSION_SECRET`. Choose strong passwords and stable, random session secrets; do not paste them into shell history. Keep the existing Telegram credentials. The installer does not rewrite `.env`.

```sh
cd /root
git clone --branch v0.1.0a13 --single-branch https://github.com/amiroo2021/unitrade.git unitrade-v0.1.0a13
cd unitrade-v0.1.0a13
./install.sh
./verify.sh
```

The two web frontends default to `http://SERVER_IP:9001` and `http://SERVER_IP:9009`. Password authentication does not encrypt HTTP: restrict reachability with a firewall/VPN or put HTTPS in front before using them over an untrusted network. In Telegram use `/trade` and `/tradespot` in the existing bot. For Telegram only, select `--frontends telegram` at first installation.

`./install.sh --dry-run` checks the selected Telegram host layout before installing anything. Native registration is preferred. On supported older stock Hermes the plugin attaches at verified application-build points, including retry, without editing Hermes files. Unknown layouts and conflicting trade routes are refused before dependency provisioning. On hosts whose authorization API cannot check topic scope, topic-scoped requests are denied; use an authorized DM.

An install automatically looks for an intact product **and** Apex worker pair in this product's prior release directories. Both must pass the pinned package, interpreter, integrity and worker checks. A reused pair stays in place: keep its original directory. To nominate an existing pair explicitly, use `--reuse-from /opt/unitrade/envs/NAME` (or an eligible release directory). Supplying `--reuse-from` forbids fresh downloads if no verified pair is found. On updates and on retries where a prior release contains dependency environments, failure to verify a pair stops installation rather than triggering a download. On a retry use `--reuse-from` to forbid downloading even if no old pair can be found.

`--dry-run` prints a plan without installing. `--no-restart` stages a pending first installation without changing service state; rerun without it to activate. It is not a live hot-update switch. Use `--hermes-root PATH`, `--hermes-home PATH` or `--gateway-scope system|root-user` if discovery needs disambiguation. See `./install.sh --help` for the exact options.

## Local execution authority

The backend runs as an ordinary system service with no added capabilities. Its permanent exclusive lock is held before the private token and socket are created. Data clients need the token and must connect from the registered gateway or web-service process. A separate root operator socket controls custody. Startup does not inspect PID 1's namespace, walk the host cgroup tree, or attest systemd fragments. Service membership is checked only for connected peers. The existing gateway remains the only Telegram poller.

Verification checks every selected frontend; trading does not require every frontend to be online. Restart rotates the token and returns to read-only mode. Acquiring or enabling execution is separate from installation: the operator must independently fence any other local or remote submitter, including its boot path, before using `--confirm-writers-fenced`. This is not isolation from a hostile root administrator. An active, unselected legacy trading gateway prevents live acquisition; do not disable that safeguard.

## Updates and failure handling

From the operator checkout run `./update.sh`, then `./verify.sh`. Update selects a compatible tagged revision; it preserves the installed frontend selection. The product source and isolated product/worker environments live under `/opt/unitrade/releases/`. TradeCore is installed at the published pin in `RELEASE.json`. Neither installer requires a separate manual TradeCore installation.

If activation fails, the installer attempts to restore the files it changed and the prior service state. If a backend is active but unreachable, the installer cannot prove it is safe to stop. Rollback may remain incomplete: keep the reported private backup, inspect the backend journal from an independent root terminal, and establish writer state before restoring services. Do not force a restart. Never delete, restore over, or replay trading journals to repair installation. Existing unrelated plugins, Backtest data, memory and scheduled tasks are not installation targets.

See [rights and third-party notices](RIGHTS.md) and [LICENSE](LICENSE).
