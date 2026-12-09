# UniTrade

UniTrade is a trading backend with three clients: Telegram, WebTrade and WebTrade2. A single backend admits and records trading operations for both perpetual and spot desks. [Classic KAM](https://github.com/amiroo2021/kam/tree/kam-classic-pre-unified) is a separate direct-execution product, not a fallback when the socket is down.

**Publication status: documentation only.** The operator validated all three clients and initial live placement and cancellation on the upstream unified release. Telegram is the most developed ladder interface. This does not certify every venue, account or operation. The initial source export failed public-release review. No executable UniTrade release or supported one-command public installer is available here yet.

## Quick start (no trading authority required)

```sh
git clone https://github.com/amiroo2021/unitrade.git
cd unitrade
git status --short --branch
git rev-parse HEAD
```

Start with [installation](INSTALL.md) to choose the right product; read [architecture](ARCHITECTURE.md) for the socket and owner model. Before touching an existing installation, read [safe updates and recovery](UPGRADE.md) and [security](SECURITY.md). Agents should start with [AGENTS.md](AGENTS.md). [Changelog](CHANGELOG.md) distinguishes public releases from upstream validation; [roadmap](ROADMAP.md) gives the proposed installer acceptance tests.
