# AUDIT-APPLICATION — redteam (sec-014)

**Date:** 2026-10-10. **Pass:** brutal-audit rollout, slice 5/8 (security cluster).
Applies RIGOR-AUDIT.md findings R-1..R-12 to this repo.

## Code changes in this pass
- **A12 rewritten as the F-RT2 fix verification:** resends the exact captured
  call-frame bytes and asserts `ReplayDetected`; asserts a fresh-nonce call
  still executes. Renamed `a12_ipc_no_replay_protection` →
  `a12_ipc_replay_rejected` (old name pinned the gap; keeping it would lie).
- **A10 extended:** adapted to the new provenance JSON envelope
  (`events` array + `verifying_key`); added a key-substitution attack
  (forged verifying key → chain rejected).
- **Organelle registry (`organelle.rs`):** `AttackMeta` gains `scope:
  "instance-only"` on all 14 attacks, surfaced in the `attack`/`campaign`
  op output (R-1). A12's expectation flipped `FindingPinned(F-RT2)` → `Held`.
  Campaign test updated: 13 held + 1 pinned (was 12+2).
- **REDTEAM-REPORT.md** updated in the same motion (R-10): verdict table with
  scope column, F-RT2 FIXED (instance-only) with named evidence and residuals,
  F-RT1 WONT-FIX with complexity budget, R-1 scope discipline in methodology
  notes.

## R-1 (instance-only fix claims; one book)
**Applied — the structural fix.** Every attack carries an explicit
`scope: "instance-only"` in the executable registry AND the report. The
F-RT2 fix claim lives next to the original finding in ONE book
(REDTEAM-REPORT.md) with its evidence (named tests) and its residual —
the claim log and defeat log are no longer different books.

## R-2 (honest bounds)
**Applied.** `BOUNDS.md` written: catches the 14 pinned instances + behavior
drift; does NOT catch anything outside the instances or the classes.

## R-3 (out-of-band head)
N/A — no hash-chained log in this crate. Marker in `oob-heads/redteam.json`.

## R-4 (backlog triage)
**Applied.** F-RT2 (High) → FIXED this pass. F-RT1 (Medium) → WONT-FIX with
fixed complexity budget (R-5). Backlog empty after triage.

## R-5 (signature games best-effort)
N/A — the campaign doesn't run signature games. (F-RT1's redactor is vault's
R-5 item, dispositioned here as the campaign record.)

## R-6 (detector + consumer + gate)
**Applied (verified).** The campaign's "detector" is the attack suite; its
consumers are `cargo test` (fails the build) and the organelle `campaign`
op (`regression` flag). No unenforced tripwires.

## R-7 (property vs change-detection tests)
**Applied.** The attack tests are change-detection tests by design (they pin
behavior, including the F-RT1 gap) — now documented as such in
TEST-POLICY.md terms. The A12 rewrite was a behavior change with the report
updated in the same motion (the R-7/R-10 rule for change-detection updates).

## R-8 (honest signing / unsigned provenance)
N/A — no provenance claims. (A10 verifies provenance chains; doesn't emit
unsigned "provenance".)

## R-9 (frozen schemas)
**Applied (verified).** `Expectation` is a closed enum (Held/FindingPinned);
finding ids are string refs to REDTEAM-REPORT.md (the one book). No
free-text verdicts.

## R-10 (record in the same motion)
**Applied.** Report updated in the same motion as the A12/registry changes.
Also fixed a staleness: the report now records the 13+1 campaign split.

## R-11 (explicit UNKNOWN list)
In BOUNDS.md: the 14 instances are author-chosen, not coverage-derived.

## R-12 (no unsourced footnotes)
**Applied.** The old A12 test name ("no_replay_protection") after the fix
would have been an unsourced implication — renamed. No oral footnotes.

## Commits
N/A — not a git repository.

## Test counts (measured 2026-10-10)
`cargo test -p redteam`: 17 passed, 0 failed (14 attacks + 3 organelle tests).

## Wont-fix list (R-4)
- F-RT1 (Medium): vault split-secret redaction — WONT-FIX, fixed complexity
  budget. Pinned by A6 as a regression net; disposition recorded in
  REDTEAM-REPORT.md.

## Re-attack wave, lane 2 (2026-10-10, brutal-audit rollout round 2)
New `tests/reattack_wave2.rs`: 17 probes, all mutated variants of A1..A14
(R-1 independent sampling). Measured: 16 passed, 1 failed.
- 14 HELD (A1-A5, A8-A11, A13, A14, A12 xconn/malformed/xprincipal) — promote
  toward class closure per rigor policy.
- 1 RESIDUAL-CONFIRMED: A12 window-eviction — replay of a nonce evicted after
  8224 fresh calls ACCEPTED, exactly as BOUNDS.md documents. A12 class
  closure DENIED (empirical counter-evidence); claim stays instance-only.
- 1 FINDING-CONFIRMED: A6 — F-RT1 still pins on 3 new split offsets.
- 1 BYPASSED: A7 → **F-RT3 (HIGH)**: index-permutation + recomputed
  payload-hash chunk set imports cleanly (per-chunk hash does not bind the
  header index). Probe panics to pin the gap. Filed: dogfood/_product-defects.md;
  falsification.jsonl seq 258 (kind=claim-supersede, supersedes the A7
  class-level "reordering caught" claim; original A7 instance receipt
  preserved). Fix direction: bind index into chunk hash.
- REDTEAM-REPORT.md updated in the same motion (A7/A12 rows, F-RT3 section,
  wave table). R-10 satisfied.

## Test counts (measured 2026-10-10, post-wave)
`cargo test -p redteam --test reattack_wave2`: 16 passed, 1 failed (F-RT3 pin).
`cargo test -p redteam` (lib): unchanged green.

## BRUTAL-AUDIT ROLLOUT ROUND 3 — LANE 6 (2026-10-10)

**Scope:** CallOk migration for the 6 security crates round 2 deliberately left
for their owners (in-flight WIP): redteam, ipc, sec-organelles, provenance,
failclosed, threatmodel.

**This repo:**
- Commit(s): 4a8758a
- Tests: 34/34 (17 lib + 17 reattack_wave2 integration)
- Change: CallOk API: X[".."] => X.output[".."] (7 sites, test-only).
- Method: mechanical, test-only, zero behavior change. Selective staging via
  hunk filter (only lines equal to old + ".output" insertions staged); the
  other lane's round-2 re-attack WIP (BOUNDS.md, lib.rs attack code) left
  unstaged and untouched.
