# Running archival validation tools

The FL-VWAP-005 runners need the study’s separately supplied validation dataset, reports, and canonical fingerprint helper. Set `FIBOLEARN_EXPECTED_FINGERPRINT`, `FIBOLEARN_EXPECTED_METHOD_COMMIT`, and `FIBOLEARN_FREEZE_COMMIT` from the independently reviewed registration, not from the inputs being checked. Without valid pins the validation must not run.

For the bounded VWAP semantics audit, set `FIBOLEARN_BASELINE_RATES` to an independent JSON file with `pooled`, `present`, and `absent` rates in the interval [0, 1]. Do not point research tools at a running collector’s database. Use a disposable copy and a separate home directory.
