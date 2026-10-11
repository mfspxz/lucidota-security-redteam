# BOUNDS — redteam (sec-014)

**Date:** 2026-10-10 (brutal-audit R-2).

## What this crate catches

- The 14 pinned attack instances (A1–A14): each is an executable test
  asserting the defense holds (or pinning the documented gap, A6/F-RT1).
- Behavior CHANGE: any attack whose assertions stop reproducing flips the
  organelle's `regression` flag — the suite is a tripwire for drift.

## What it does NOT catch (documented, R-1)

- **Everything outside the 14 instances.** Every attack is instance-only:
  A3 flips every bit of one envelope shape, not every envelope the code
  will ever produce; A12 replays one captured frame, not the replay class.
- **The attack classes themselves.** No class-level claim may be filed until
  a dedicated re-attack wave with mutated variants signs off.
- **Novel attacks.** The campaign is a regression net over known behavior —
  "a passing red-team suite is not a clean bill of health" (REDTEAM-REPORT.md).

## UNKNOWN (R-11)

- Whether the 14 instances cover the highest-risk attack surface: the set
  was author-chosen, not derived from a coverage argument.
