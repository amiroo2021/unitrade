# Bulk signing layouts — mainnet and testnet

## The model

Bulk does not have independent "framing" and "payload" knobs. It has **one**
axis: a *signing layout*. Each layout determines **both** the batch prefix
**and** the per-action field arities. The layouts are those of the official
`bulk-keychain` SDK (v0.1.31 `SigningLayout`; v0.1.32 dropped the
negotiation and always emits v12).

| layout | batch prefix | market | limit | stop/tp |
|---|---|---|---|---|
| Legacy | (none) | tuple 5 | struct 7 | tuple 6 |
| V2 | `ff*8 "bulk-actions" 02` | tuple 7 | struct 8 | tuple 7 |
| V3 | `ff*8 "bulk-actions" 03` | tuple 7 | struct 8 | tuple 7 |
| V4 | `ff*8 "bulk-actions" 04` | tuple 7 | struct 8 | tuple 8 |
| V6 | `ff*8 "bulk-actions" 06` | tuple 7 | struct 8 | tuple 8 |
| v12 | `0c 00 00 00` | tuple 7 | struct 8 | tuple 8 |

SDK v0.1.31 negotiated the layout for the whole batch, in this precedence:

```
transfer            -> V6
leaf conditional    -> V4     (st / tp / rng / trl)
builder code        -> V3
explicit slippage   -> V2
otherwise           -> Legacy
```

## Which layout each endpoint uses

| batch contents | mainnet | testnet |
|---|---|---|
| ordinary orders only (market / limit / cancel / cancel-all) | **Legacy** — no prefix, market 5 fields / limit 7 fields, no trailing Option bytes | **V12** — `0c 00 00 00` + `"version": 12` |
| contains a leaf conditional (`st`/`tp`/`rng`/`trl`) | **V4** — `ff*8 "bulk-actions" 04` + the 8-field conditional body | **V12** |

The endpoint selects the **SDK generation** (mainnet = v0.1.31-style
negotiation, testnet = v0.1.32-style always-v12). The **layout is then
derived per transaction** from the actions in that transaction.

**The layout is selected ONCE for the entire transaction batch.** The batch
prefix, the action arities and the JSON envelope are all coupled to it, so
incompatible layouts are never mixed inside a single transaction.

## Rules for future changes

- **No automatic signing-layout retries.** One sign, one POST per submission.
  A signature error is surfaced verbatim; the log line reports
  `layout=<layout>`. Never re-sign the same transaction with a different
  layout.
- Keep the layout prefix and action body compatible.
- **In a conditional action, `d` is the TRIGGER DIRECTION, not the closing
  side.** `true` = at/above the threshold. Setting `d` to the close side
  inverts every take-profit. The exchange derives the reduce-only close side
  itself from the position.
- The Legacy market and limit encodings are 30 and 42 bytes respectively, without trailing Option bytes.
- **Cancel and cancel-all are layout-independent** — they carry no layout
  field and encode identically under every layout.
- The per-account override `BULK_<ALIAS>_TRANSACTION_VERSION`
  (`11`/`none`/`versionless` → Legacy, `12` → v12) pins the **whole batch**,
  exactly like the layout it replaces.
