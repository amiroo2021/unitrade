# UniTrade

UniTrade is a trading backend with three clients: Telegram, WebTrade and WebTrade2. A single backend admits and records trading operations for both perpetual and spot desks. [Classic KAM](https://github.com/amiroo2021/kam/tree/kam-classic-pre-unified) is a separate direct-execution product, not a fallback when the socket is down.

**Publication status: source snapshot.** The source is derived from the accepted upstream release. The operator validated all three clients and initial live placement and cancellation upstream, not every venue or operation. The first public source revision intentionally contains no private Git ancestry. See [release provenance](SOURCE.md) for sanitization exceptions and test limits.

## Quick start (no trading authority required)

```sh
git clone https://github.com/amiroo2021/unitrade.git
cd unitrade
git status --short --branch
git rev-parse HEAD
```

Start with [installation](INSTALL.md) to choose the right product; read [architecture](ARCHITECTURE.md) for the socket and owner model. Before touching an existing installation, read [safe updates and recovery](UPGRADE.md) and [security](SECURITY.md). Agents should start with [AGENTS.md](AGENTS.md). [Changelog](CHANGELOG.md) distinguishes public releases from upstream validation; [roadmap](ROADMAP.md) gives the proposed installer acceptance tests.
