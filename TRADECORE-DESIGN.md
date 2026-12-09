# TradeCore integration — proposed decision, not an implementation

**Release order:** keep both installer checkpoints → approve the boundary below → publish a tested, sanitized core → integrate and pin it in both products → qualify installations and upgrades. No product currently depends on TradeCore. The intended repository is `amiroo2021/tradecore`; this design neither publishes a package nor claims that a registry name is ours.

## Evidence and ownership

Compared Classic `52384b88de946e87c7dac774789bc13b097525ee`, accepted unified KAM `599b622708ef225cbede8126667cea74c2c89471` and sanitized UniTrade `d89d9518f926023b7aeaf35148cc1ca60dec9a1d`. Classic and public UniTrade have the same 36 tracked paths under `plugins/trade/agents/` (files, not 36 venues). Six files changed between Classic and the accepted unified release, before public sanitization:

| Component | What must survive integration |
|---|---|
| Aftermath, Reya | Exact native-account match; scope positions, orders and close sizing to the selected account. Fail closed for ambiguous attribution. |
| Hyperliquid perpetual agent, spot agent and spot ladder helper | Preserve cancellation scope and agreement between confirmed children and actual SDK serialization before dispatch, including later batches. Keep durable submission/unknown-outcome handling with the execution owner. |
| MEXC spot agent | The revisions differ in child identity/acknowledgement handling. Record the divergence only. Do not move, unify, modify or contact MEXC in these stages. |

Use sanitized UniTrade as the source of reusable safety corrections; do not silently replace the entire Classic desk with the newer one. The unchanged file set does not imply identical runtime dependencies, plugin origins or routing. `TradeDesk` and `SpotDesk` construct module names relative to their package and load venue files by path; their unified execution methods call `desk_gate`. The RPC codec consumes concrete `plugins.trade.canonical` dataclasses. Runtime attestation checks actual desk, backend, client and fence function origins. These are boundaries a bulk directory move would break.

## Proposed package and dependency graph

`pyproject.toml`, `src/tradecore/{models,instruments,ladders,limits,venues,desks}/`, `tests/{contracts,venues}/`; README, AGENTS, CHANGELOG, ARCHITECTURE and COMPATIBILITY. Start with only modules needed by the first extraction. Keep each venue's client, normalization, error classification and verification beside its existing agent; avoid a speculative universal adapter. Put instrument and price normalization in core, not HTTP chart handlers. Share limiter algorithms (for example Nado pacing), not their deployment-wide coordinator. Share receipt interpretation, not journal storage or replay decisions. Reusable desk reads, capability enumeration and planning are candidates; execution entry points are not.

```
Classic: Telegram / WebTrade / WebTrade2 → Classic direct desk + local policy ─┐
UniTrade: clients → socket → backend admission/owner → guarded desk ─────────┤
                                                                            ↓
                         tradecore → pinned venue SDKs / transports
```

Core has no reverse dependency on Hermes, either product, the socket or a service manager. Pass transport, account selection and limiter instances at the existing construction sites where needed. No fallback transport or implicit write authority. Classic owns its three routes; UniTrade owns RPC, confirmations, generation fencing, durable journal/unknown outcomes, progress fan-out and frontend clients. Product-specific state and credential resolution remain outside core. A shared wheel does not confer ownership or provide cross-host fencing.

## Incremental migration and stop conditions

1. **Contracts first.** Freeze normalized outputs, Decimal precision, error categories, alias discovery, capabilities and representative SDK payloads using synthetic inputs. Document the intentional Classic/unified differences before attempting to remove them.
2. **First slice: ladder math.** Package one pure function family with wheel tests; consume it through existing product module names. Next move canonical classes with true re-exports, not duplicate dataclass definitions. Assert class identity and codec round trips across supported data types.
3. **One venue, both consumers.** Start with a low-coupling, non-MEXC adapter after checking imports. Retain tiny physical `x_*` shim files so existing discovery still works; explicitly export loader entry points rather than depending on wildcard imports. Prove no duplicate module instances or duplicate registry entries. Migrate remaining venues individually; separately qualify Aftermath, Reya and Hyperliquid corrections. Do not move an execution method that still mixes policy and normalization.
4. **Attest the installed wheel.** Before a core-backed unified writer can be enabled, bind the approved wheel digest, installed files and actual loaded function origins to the product manifest/epoch. Test a modified wheel, a shadow module and a stale core with a correct product SHA. Refuse each; never relax origin checks to allow an arbitrary `site-packages` path.
5. **Resume installers at the checkpoints.** Each product declares a compatible core API but ships an exact tested wheel/version and SHA-256 with transitive SDK locks per supported Python/platform. Build from a reviewed tag or full commit, not a branch. Until distribution ownership is established, use a vetted project release asset plus digest, not an unqualified public-index package name. Install automatically into the staged product release environment; no global Hermes upgrade. Refuse missing/incompatible artifacts before touching service state. Roll back the product, core and SDK lock together, never the journal. Check cross-server writer exclusion with the operator unless a separate distributed fence exists.

**Testing and publication gates:** build wheel + sdist in a clean isolated environment; inspect both and every reachable publication object for secrets, operator identifiers, real records and private infrastructure. Publish no raw Classic Git ancestry, captured journals or operational fixtures. Test both products against the installed wheel, with the source checkout unavailable. Cover offline exchange normalization, rate limiting and error semantics; both desks and every advertised frontend; no fallback on socket failure; read-only admission, preview sealing, duplicate suppression, stale generations, missing/mixed origins and unknown outcomes. Exercise locked clean installs, repeat installs, interrupted upgrades and recovery on disposable Hermes VPS fixtures with blocked exchange access. Record product commit, core version/hash, SDK lock and results in COMPATIBILITY. A failure blocks promotion of that combination, not continued use of the previous pinned release.

**Review requested:** approve the package direction, the small pure-math pilot and the product-owned execution boundary. Approval of this document is not a production deployment or publication of runtime material.
