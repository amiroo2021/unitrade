# Installation

**Current limit:** this public branch contains documentation, not runnable UniTrade source. Cloning it is safe; it cannot install a trading service. Do not substitute the Classic `install.sh` or use an unreviewed archive. These instructions describe the existing source-level rehearsal for operators with a separately verified checkout and the checks a future public install must satisfy.

## Choose one product

- **Classic:** obtain [the preservation tag](https://github.com/amiroo2021/kam/tree/kam-classic-pre-unified) in a separate checkout. Verify `git rev-parse HEAD` equals `52384b88de946e87c7dac774789bc13b097525ee`. Follow that revision's prerequisite and installer documentation. Classic is the direct-execution architecture. Confirm the active Hermes root, Telegram adapter and WebChat prerequisites before install. Do not start it alongside UniTrade on the same accounts.
- **Unified:** use a dedicated Linux/systemd VPS, a pinned reviewed source revision and absolute Python interpreter. Telegram needs a working Hermes installation/profile. Web clients need private authentication configuration and uncontested listen ports. Keep exchange credentials out of a fresh-host rehearsal. Do not assume existing frontend units or an initialized owner store on a blank VPS.

## Rehearse a verified unified checkout

1. Verify the reviewed commit and release tree in a clean checkout (`git status --porcelain`; `git rev-parse HEAD HEAD^{tree}`). Keep the release immutable; do not patch its runtime files. Create a separate Python environment compatible with Hermes. In that environment install reviewed dependencies from `installer/requirements.txt`; it lists minimums, not a reproducible lock. Verify the dependencies for each selected venue; the preview-bound Hyperliquid path expects SDK 0.24.0. Do not upgrade the host Hermes interpreter in place.
2. On a disposable Linux test image install Git, Python with pytest and the reviewed runtime dependencies, bubblewrap, util-linux and iproute2. The source harness requires network namespace support and a working Python prefix/site-packages pair. From the source root run:

   ```sh
   sh installer/tests/isolated-unified-tests.sh "$PYTHON_PREFIX" "$SITE_PACKAGES" "$PWD" plugins/trade/tests/test_backend_cli_rehearsal.py
   ```

   `PYTHON_PREFIX/bin/python3` must be executable and `SITE_PACKAGES/pytest` must exist. Node is needed for JS frontend fixtures. If namespace isolation is unavailable, use an isolated VM; do not run the suite against a live host's state.
3. In the disposable image, follow the source runbook `plugins/trade/UNIFIED_BACKEND.md` for manifest generation, the `installer/systemd/kam-trade-backend.service` placeholders and `installer/run_trade_socket_frontend.py` roles. Use the same revision for the manifest, release root and frontend launcher. The template starts read-only. `init-legacy` is for demonstrably pristine state only, never recovery. The inherited web units are not turnkey socket replacements.
4. Bind clients to `/run/kam-trade-backend/trade.sock` and the private token file `/run/kam-trade-backend/token`. Verify local access and correct process origins without printing the token. Validate read-only functionality for every configured frontend, and both desks in Telegram. A read may append an ordinary receipt. No placement or cancellation is needed. See [UPGRADE](UPGRADE.md) for refusal diagnosis.

**New production VPS:** stop here until a reviewed source release, verified dependency matrix, supported bootstrap and recovery procedure exist. Do not infer authority from a passing rehearsal. Optional frontend combinations and unattended production setup remain planned.
