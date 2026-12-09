# TradeCore: one trading platform, two execution architectures

**Direction decided; migration design for review.** `amiroo2021/tradecore` is the intended single upstream for reusable trading functionality, including the existing Telegram and web applications. KAM and UniTrade compose that platform; neither owns a fork of its wizards, venue integrations or web assets. There is no TradeCore runtime dependency today. No rename, production cutover, redesign or source extraction accompanies this decision.

## What actually differs

[Complete ownership matrix (CSV)](TRADECORE-OWNERSHIP.csv): 711 distinct tracked paths across Classic `52384b8`, public UniTrade `d89d951` and the two checkpoint trees; one row per path except grouped non-exported legacy material. The `paths` column is the coverage count. `C`/`U` marks a checkpoint change, **not** a released feature. Two comparisons separate genuine pre-sanitization divergence (Classic vs accepted upstream `599b622`) from differences in the public export. File inequality is not proof of different runtime behavior. Test rows identify where assertions belong; mixed modules are split by responsibility rather than copied to both products.

- Under `plugins/trade`, 122 files are byte-identical across released source trees, 199 differ and 35 exist only in UniTrade. These counts include fixtures and sanitization. Both have the same 36 paths under `agents/`. Before export, six venue files changed: Aftermath, Reya, the Hyperliquid perp agent, spot agent and spot ladder helper, and the MEXC spot agent. Use sanitized, tested fixes for native-account attribution, cancellation scope and preview-to-SDK child identity. Record the MEXC acknowledgement difference without changing or contacting MEXC. MT5/Classic80 are outside migration scope.
- `tradedesk.py` and `spotdesk.py` discover agents using package-relative names and filesystem paths. Unified execution adds a desk gate and strips the authority token. The *catalog, account schemas, normalization, read/plan logic and venue-operation semantics* should be shared; permission to dispatch must not be.
- `wizard.py`, `tradespot_wizard.py`, `webtrade/service.py`, `webtrade2/service.py` and `webtrade2/phase2.py` currently import desk and client implementations. They are not already architecture-neutral. Existing presentation is the source to extract; replace construction/transport calls at the composition boundary, not the UI code wholesale.
- `confirmation.py` mixes keyboard/display helpers with preview claim and receipt handling. `summative_protection_exec.py` mixes request construction, locks, job tracking and dispatch. `web_receipts.py` already distinguishes no status facility from a failed status lookup. These require a responsibility split, not moving a whole file to one owner.

## Ownership decisions

| Area | TradeCore owns | Product retains |
|---|---|---|
| Venues, accounts, data | Discovery rules, alias schemas, capability definitions, account-scoped queries, API clients/SDK pins, normalization, candles, pacing primitives, verification and error categories | Local secret provider, profile selection and transport construction; limiter instance over the product's real execution scope |
| Desks and trading | TradeDesk/SpotDesk reusable handlers, planning, sizing, ladders, positions, exits, TP/SL, cancellation and readback | Classic direct adapter/local authority; UniTrade admission, guarded venue dispatch and durable operation lifecycle |
| Telegram | `/trade`, `/tradespot`, state transitions, menus, callback meanings, preview and progress presentation | Hermes command registration, session/actor binding, adapter injection and process startup |
| Reports and multi-account workflows | Portfolio and summative reads, aggregation, eligibility, protection plans, rendering and per-target intent construction | Authorization and outcome tracking for each submitted operation; no shared job registry substitutes for UniTrade's authoritative record |
| WebTrade, WebTrade2, TradeMenu | Existing app factories, routes, templates/HTML, JS, CSS, charts, auth/CSRF logic, preview flows, asset bundles and display of safe receipts | Listener configuration, secrets/session binding, launcher, selected-role attestation, adapter; no UI redesign or merger of the two web apps |
| Confirmation, receipts, progress | Displayed intent, user interaction, safe receipt/event DTOs, formatting and cursor-aware rendering | Classic local confirmation policy and scoped progress; UniTrade immutable registration, fingerprints, replay/deduplication, central registry, durable receipt and recovery authority |
| Install and tests | Configuration schemas, pure validation/discovery utilities, platform SDK constraints, synthetic workflow/adapter conformance suites | Pins approved for each product, unit installation, boot/fencing, migrations, backups, rollback and product integration tests |

GoldenFibo/FiboLearn research and private historical runs are not a trading-platform source import. Preserve adjacent functionality; shared trading-facing UI or planning may call it through an explicit optional dependency. Do not package host state, service units as generic authority, research snapshots, live credentials or journals. Legacy compatibility exclusions are not permission to maintain new parallel copies of shared features.

## One repo and one version, with optional components

```
pyproject.toml                      # one reviewed distribution, versioned releases
src/tradecore/
  contracts/                        # models, scoped intents, receipts, ports, capabilities
  accounts/  venues/  marketdata/   # discovery, clients, instruments, rate limiting
  desks/  orders/  ladders/         # reads, reusable handlers, strategy and verification
  workflows/  reports/  progress/   # preview flows, plans, portfolio, presentation
  ui/telegram/  ui/webtrade/  ui/webtrade2/  ui/trademenu/
  config/  install_utils/           # schemas and reusable functions, no service ownership
tests/{contracts,venues,workflows,ui,packaging}/
README.md  AGENTS.md  CHANGELOG.md  ARCHITECTURE.md  COMPATIBILITY.md
```

Keep FastAPI, Telegram host bindings and venue SDKs in explicit optional dependency groups where practical. Deliver templates, static assets, licenses and vendored chart files as wheel resources; preserve existing URLs, cache behavior, HTML and callback IDs. Core domain imports neither Hermes nor a frontend. Shared UI imports only contracts/workflows, never concrete direct desks, signers, backend admin, sockets or journals. Backtest/chart reads get a read-only data dependency. Product startup injects an adapter explicitly; an absent or broken socket is never interpreted as Classic mode. Do not require one GitHub project per component.

## Common trading interface (proposed semantic contract)

Use small typed Python protocols over the existing operations; names below are design notation, not shipped APIs. Bind the adapter to `desk`, authenticated actor/session and allowed accounts. Requests name venue, account and instrument. The server or direct authority validates scope independently of the UI. No raw venue objects, signing keys or caller-supplied authority tokens in frontend contracts.

| Port | Minimum behavior | Unsupported or failure |
|---|---|---|
| `catalog / capabilities(scope)` | Exchanges, accounts, supported reads/actions and limits, plus behavioral capabilities. Return scope-specific answers. | Deny absent/unknown capability; a menu hint is never authorization. |
| `read(scope, query)` | Typed balances, positions, open orders, markets/candles; no execution side effect. | Typed unavailable, unauthorized, throttled, or partial result; not an empty successful book. |
| `preview(scope, intent)` | Return normalized display fields, expiry and opaque reference bound to what is shown. Same workflow for order, ladder, close, TP/SL and cancellation. | Changed scope, stale quote or edited payload requires a new preview. |
| `confirm(scope, preview_ref, actor_confirmation)` | Submit through exactly the injected authority; return a receipt distinguishing refused, pending, completed and unknown. No API to submit an arbitrary replacement payload. | No automatic retry of an ambiguous write. UniTrade binds operation identity/fingerprint durably before dispatch; Classic must not advertise durable recovery it lacks. |
| `progress(handle, cursor)` | Optional scoped events, explicit cursor/gap/terminal state. Core renders frames in either product. | No feed means progress unavailable; disconnect is not cancellation. |
| `operation_status(handle)` / cross-frontend monitoring | Separately advertised lookup scope, retention, visibility and resume capability. Backend rechecks actor/account access; read-only public DTO, not the journal. | Classic may offer session-local lookup only. No fabricated global state, hidden fallback or broad access by knowing an ID. |

Expose e.g. `preview_binding`, `progress_scope`, `status_scope`, `resume_after_disconnect`, `durable_replay` separately from venue capabilities. Test `false`, unavailable and stale independently. Recovery/transfer/reconciliation **mutations** are never capabilities of the shared frontend port. UniTrade retains RPC framing/codecs, socket auth, epoch/origin checks, locks, ownership generations, registered confirmation, durable journal and duplicate suppression. Those give a process authority and determine whether a write can be retried; a reusable presentation layer cannot reasonably own them. Classic alone owns direct execution across its three routes. Cross-server exclusivity still needs operator verification unless there is real distributed fencing.

## Reviewable extraction sequence and acceptance

1. **Freeze behavior and composition.** Characterize both current products with synthetic inputs: menu/callback transcripts, web route/schema/asset manifests, formatted reports, child serialization and outcomes. Establish a shared port conformance suite; wrap the existing implementations first. Keep both installer checkpoints intact.
2. **Prove the release channel.** Pilot pure ladder math, then canonical types and read contracts through a real wheel consumed by both isolated products. Keep legacy import paths via true re-exports, not duplicate dataclass definitions. Verify identity and codec round trips including Decimal and nested results. Prevent namespace collisions and duplicate plugin discovery.
3. **Move domain slices.** Migrate one non-excluded venue, its discovery, SDK, error mapping and synthetic tests. Exercise both desks. Move remaining eligible venues individually, followed by reusable order/position/protection workflows; preserve exact account binding, final-child checks and unknown-outcome handling. Never move policy gates into a permissive shared default. Retain thin filesystem shims while existing loaders require them.
4. **Move user workflows without redesign.** Start with read-only portfolio/summative screens, then Telegram spot and perp preview/confirm flows, menus and progress. Transfer WebTrade and WebTrade2 separately, including their existing static assets and chart tests. Run each UI against both adapters. Disable unsupported global tracking honestly; preserve server-side allowlists, session isolation, confirmation and CSRF. Old callbacks must remain valid or explicitly expire without executing.
5. **Qualify product integration before enabling any core-backed writer.** Verify installed distribution files and actual loaded code against the product manifest and epoch, including shim targets; reject wrong wheel, shadow import, mixed process origins, invalid token, stale generation, changed preview, duplicate confirmation and journal faults. Prove no direct fallback. Test actual asset loading from an installed wheel without a source checkout. Run synthetic cross-account denial, disconnection and loss-of-receipt scenarios in both products. No live venue call is necessary.
6. **Return to installers.** Build once from reviewed source; publish versioned wheel/sdist and provenance. Review Git objects **and** built artifacts for secrets, real identifiers/orders, infrastructure, private storage, embedded assets/maps and license notices. Never import private KAM ancestry. A product lock binds exact Core version, trusted artifact location, SHA-256, transitive SDK hashes, Python/platform and selected extras. Verify integrity before import; never resolve a bare package name from an untrusted index, use an editable checkout, or follow `main`. Install automatically in a staged product environment. Smoke-test imports, resources, configured roles and read-only boot before promotion. A failure leaves the old release active. Roll back product, core and SDK lock as one unit, never trading history.

**Day-to-day rule:** reproduce a platform bug from either server using a sanitized fixture → fix and test once in TradeCore → build and verify the artifact → run Classic and UniTrade adapter/installer matrices → record the compatibility results → submit product pin updates. Each product may retain its last qualified release until its tests pass. Product-only authority bugs stay with that product. No manual file sync and no automatic rollout to a running trading server. Maintain README/AGENTS, changelog, architecture and compatibility records with every release. The initial implementation decision for review is the port-conformance baseline and one small wheel-backed slice, not a bulk move.
