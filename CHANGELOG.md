# Changelog

## Public documentation baseline

- Published the operator and contributor guides and proposed Phase 4 design. No executable source, installer, deployment or live-write authorization is part of this release.
- Withheld the proposed source export after review identified operational identifiers and trading records in tests. Fixing only the latest checkout cannot make its ancestors safe.

## Upstream milestones (not public UniTrade release tags)

- **Classic preservation:** KAM tag `kam-classic-pre-unified`, commit `52384b88de946e87c7dac774789bc13b097525ee`, preserves the original direct Telegram and two web routes. A prerequisite-complete isolated install/verify passed; this is not a full new-host certification.
- **Unified release:** upstream KAM `599b622708ef225cbede8126667cea74c2c89471` introduced the accepted baseline for the separation: authenticated socket frontends, journaled single-owner execution, runtime-origin checks and account attribution corrections. Operators reported successful initial live placement and cancellation. No exhaustive venue or operation coverage is claimed.

## Unreleased

History-safe source publication, fresh-install automation, selectable frontends and update/restore tooling. See [ROADMAP](ROADMAP.md).
