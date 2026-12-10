# Existing Hermes Telegram gateway

The installer places a revision-bound `unitrade-gateway` plugin in the primary profile of the selected, already-running gateway. Hermes enables it through `hermes plugins enable`. One `PluginContext.register_telegram_handler` factory adds the two desks to the existing PTB application. It does not start polling, edit the adapter or service, copy credentials, or create another gateway.

## Compatibility

The reviewed stock gateway lock (Hermes commit `522e121e90a08d0705343c32665d4b9a7a2c07b3`) has a native first-application hook but omits it on initialization retries. For this exact adapter the plugin supplements its own registration when the existing adapter rebuilds its application. The separately recognized per-application adapter uses the native hook directly. Unknown registration ABIs and adapters already carrying legacy trade routes are refused. Secondary multiplexed adapters are not enrolled.

The plugin loads the exact release's `plugins.trade` and pinned `tradecore` sources without adding the product site directory to the host import path. Preloaded, conflicting trade packages are refused. The currently qualified Python/PTB ABI is CPython 3.11 and source-matching PTB 22.8. The plugin supplies the two socket-backed receivers with their fixed endpoint paths directly. No process-wide `TRADE_BACKEND_*` or bytecode settings are required. An empty read-only file at `__pycache__` prevents importlib from populating the sealed directory.

## Lifecycle

See [the installer contract](ACTIVATION-CONTRACT.md). Placement, enablement, connection, and admission are distinct checks. The installer validates the selected profile's manifest in the stock registry, obtains terminal confirmation before restart, and checks that a new invocation of the same unit reports a connected Telegram adapter. Both desks must have current validated origins in the running backend. On failure the context removes its newly installed plugin, restores prior enabled/disabled settings, and, if it requested a restart, returns the original service to its running state without a new plugin. No journal, ownership, or exchange state is restored.

For read-only ABI discovery or offline bundle staging:

```sh
python3 -B installer/existing_gateway_plugin/stage.py discover --host /absolute/serving/hermes
python3 -B installer/existing_gateway_plugin/stage.py stage --host /absolute/serving/hermes \
  --release /absolute/sealed/release/REVISION --output /absolute/unused/private-stage
```

These commands do not enable a plugin or restart a unit. Staged bytes and a valid manifest do not prove serving registration. This attachment authenticates a process, not individual plugins in a shared root gateway.
