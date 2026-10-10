# redteam (sec-014) — organelle mapping decisions

Decomposition reviewed 2026-10-10 under the corrected doctrine
(decompose ACTUAL capabilities; map-or-design per unit, justified).

## Capability units found (from src/lib.rs, 410 lines)

| Unit | Source | Organelle op(s) | Decision |
|---|---|---|---|
| Attack inventory: 14 attacks across 7 target crates (cute-e2ee, vault, airgap-toolkit, failclosed, provenance, backup-crypto, ipc), each with id/title/target/expectation | the `aN_*_attack` fns + REDTEAM-REPORT.md verdict table | `attacks` | **Bespoke** (`rt`). No ref organelle models adversarial test inventories. |
| Single-attack execution with verdict semantics | same fns, called by id | `attack` | **Bespoke** (`rt`). The verdict logic — Held vs FindingPinned vs regression-net-break — is this campaign's methodology (see below). No ref organelle executes adversarial assertions. |
| Full campaign run in order with summary | same fns, all 14 | `campaign` | **Bespoke** (`rt`). Same reasoning; the summary (held / findings_pinned / regressions) is the campaign's reporting shape. |

## Why one organelle, not three

All three ops are views over ONE registry: the 14 attack functions. The
attack bodies are the SAME functions the `#[test]` suite runs — the
organelle does not duplicate them, it reuses them (`pub(crate)` fns called
by the registry). One organelle (`rt`), three ReadOnly ops.

## Verdict semantics (the genuine design decision)

- Attack body returns Ok (pinned behavior reproduced):
  - expectation Held → `held: true` (defense held).
  - expectation FindingPinned(F-RT1/F-RT2) → `held: false`,
    `finding: "F-RTn"` (the documented gap still reproduces — the organelle
    REPORTS the finding, it does not re-litigate it).
- Attack body returns Err (behavior CHANGED) → `reproduced: false`,
  `regression: true`. This is the regression-net break: either a fix landed
  (update REDTEAM-REPORT.md) or a defense regressed. Needs human review.
- A passing campaign is NOT a clean bill of health — it is a regression net
  over known behavior (the report's own methodology note, preserved).

## Reference-organelle check (all 12 considered, none adopted)

- `ref-model-call`: executes LLM calls; this executes deterministic
  assertions. No overlap.
- `ref-ledger-append`, `ref-notify` (could a campaign "notify" findings?):
  the campaign's output is verdicts, not notifications — a `notify` op would
  be a different capability the crate does not have. Not adopted.
- All other refs: no overlap.
- Verdict: genuinely bespoke. Nothing reinvented that already existed.

## Deliberate exclusions

- The `#[test]` wrappers stay as the CI surface — the organelle reuses the
  same bodies; two surfaces, one implementation. Recorded so it is visible.
- REDTEAM-REPORT.md is the HUMAN record (prose verdicts + finding writeups);
  deliberately not an op. The organelle serves the machine verdicts.

## Execution facts

- ReadOnly, Proven (deterministic executable assertions; the campaign ran
  green as `cargo test`: 14/14).
- fs: temp only (A12's IPC fixture socket). local-socket for the in-process
  IPC fixture. No network, no secrets.
- Stateless: suspend = no-op, kill = drop in-flight.
- Envelope: 1 cpu / 256 MB / 120 s wall-time (A3 flips every bit of an envelope).
- Receipts: content-addressed sha256, chained; `verify_chain` green in tests.
