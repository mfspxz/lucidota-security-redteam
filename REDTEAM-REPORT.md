# Security Red-Team Campaign Report (sec-014)

Date: 2026-10-07. Last updated: 2026-10-10 (F-RT2 fixed; A12 re-attacked).
Target: all 13 other security-slice items.
Attacker model: reads all source, tampers any bytes on wire/disk, runs
arbitrary local processes as another user, holds one stolen device.
NOT assumed: breaking X25519 / ChaCha20-Poly1305 / BLAKE3 / Ed25519.
Battery: `redteam` crate — 14 attacks as executable tests.

SCOPE (R-1): every verdict below is instance-only until a dedicated
re-attack wave with mutated variants signs off the class. A green campaign
is a regression net over known behavior, not a clean bill of health.

## Verdicts

| Attack | Target | Result | Scope |
|---|---|---|---|
| A1 cross-protocol envelope confusion | cute-e2ee | HELD — version byte stops seal↔secretbox confusion | instance-only |
| A2 attacker key vs victim ciphertext | cute-e2ee | HELD | instance-only |
| A3 bit-flip every position of envelope | cute-e2ee | HELD — 0 of 2N flips decrypted | instance-only |
| A4 version-byte lying | cute-e2ee | HELD | instance-only |
| A5 exfil via Debug / audit log | vault | HELD — values never appear | instance-only |
| A6 split secret vs redactor | vault | **FINDING F-RT1** — split values evade redaction (documented limitation) | instance-only |
| A7 airgap chunk splice across exports | airgap-toolkit | HELD (instance) / **F-RT3 (class)** — cross-export splice still rejected (InconsistentHeader); index-permutation bypass found by re-attack wave 2026-10-10 | instance-only; class claim SUPERSEDED by F-RT3 |
| A8 airgap truncation | airgap-toolkit | HELD — MissingChunk | instance-only |
| A9 policy name-confusion / implicit allow | failclosed | HELD — deny by default, no inheritance | instance-only |
| A10 provenance history rewrite + forged append | provenance | HELD — chain verify fails (hash-link AND Ed25519 signature checks; key-substitution also rejected) | instance-only |
| A11 backup blob corruption | backup-crypto | HELD — AEAD rejects, zero partial output | instance-only |
| A12 IPC call replay | ipc | **FIXED 2026-10-10, HELD** — per-call 16-byte nonce + server-side dedup window (8192); identical-frame replay rejected, fresh calls unaffected. Re-attack wave 2026-10-10: cross-connection replay HELD, malformed nonces HELD (8/8), cross-principal nonce reuse HELD, window-eviction residual CONFIRMED | instance-only; class closure DENIED (window-eviction residual empirically confirmed) |
| A13 IPC principal isolation | ipc | HELD — bob cannot call alice's method | instance-only |
| A14 malformed key encodings | cute-e2ee | HELD — rejected, never panics | instance-only |

Campaign: 13 held, 1 pinned (F-RT1), 0 regressions.

## Findings

**F-RT1 (Medium): vault Redactor matches whole values only.** A secret split
across a log-line boundary is not scrubbed. Mitigations in place: secrets are
never logged by design (closure-scoped access, audit stores names only), so the
redactor is defense-in-depth. **Disposition 2026-10-10 (R-4/R-5): WONT-FIX
with fixed complexity budget.** The redactor is declared a best-effort
signature game (see vault/BOUNDS.md): whole-value matching is the documented
bound; streaming multi-pattern / entropy-based detection is explicitly out of
budget. Revisit only if the threat model changes (i.e. secrets routinely
crossing log lines), not on a schedule.

**F-RT2 (High): IPC had no replay protection — FIXED 2026-10-10.**
Fix: every `Call` carries 16 client-random nonce bytes; the server keeps a
deduplication window of the last 8192 nonces (shared across connections) and
rejects duplicates with `ReplayDetected` before policy dispatch.
Verification: new `ipc` test `replayed_call_frame_rejected` (captured-frame
resend rejected; fresh-nonce call succeeds) + redteam A12 rewritten to resend
the exact captured frame bytes and assert rejection. **Claim scope:
instance-only (R-1)** — the exact captured-frame replay is closed; class
closure requires a dedicated re-attack wave (cross-connection replay,
window-eviction flooding, truncated/malformed nonces, nonce-reuse across
principals). Residuals (documented in ipc/BOUNDS.md): replays older than the
8192-call window are not detected; an attacker holding a valid token can
already call directly, so replay protection bounds a stolen-frame attacker,
not a credential thief.

**F-RT3 (High): airgap-toolkit index-permutation bypass — FOUND 2026-10-10
(re-attack wave, lane 2); FIXED 2026-10-10 (fix lane, instance-only).** The per-chunk BLAKE3 hash covers only the raw
chunk bytes, NOT the header (`i/total`, name, payload hash). An attacker who
can tamper with chunks in transit (inside the sec-014 attacker model)
rewrites the embedded indices and recomputes the unkeyed whole-payload hash,
producing a fully "internally-consistent" set that `import_armored` accepts
with a SILENTLY CORRUPTED payload. This defeats the documented "Reordering
... caught" claim in `airgap-toolkit/BOUNDS.md` (the residual's
"internally-consistent forged set imports cleanly" is the accurate
statement; the catches-list overclaims). The A7 ORIGINAL instance still
holds — cross-export splice is still rejected via `InconsistentHeader` —
so this is a class-level supersede, not an instance break (R-1 one-book:
original receipt preserved, falsification.jsonl seq 258
`kind=claim-supersede`). Defect filed in `dogfood/_product-defects.md`
(HIGH). Fix direction: bind the chunk index into the per-chunk hash
(e.g. `b3hex(index || raw)`), which makes the catches-claim true without
signatures. The re-attack probe
(`tests/reattack_wave2.rs::w2_a7_airgap_splice_mutated`) pins the gap: it
panics BYPASSED today and panics "F-RT3 appears FIXED" if the behavior ever
changes, forcing a report update.

**FIX 2026-10-10 (fix lane):** the per-chunk tag now binds the full header —
`BLAKE3("AIRGAP1-chunk-v2" || name || index u64 LE || total u64 LE ||
payload_hash || raw)` (`airgap-toolkit/src/lib.rs::chunk_tag`). The
permuted-index set now fails closed with `ChunkHashMismatch`; probe a7
prints HELD. Instance-only per R-1 (class closure needs a fresh adversarial
wave). Wire format changed: pre-fix exports (tag = BLAKE3(raw)) are rejected
by the new verifier — re-export to migrate. Residual unchanged: tags are
unkeyed integrity, not authentication; adversarial transports still need the
out-of-band signature layer. Fix-verification: falsification.jsonl seq 259
(`kind=fix-verification`, `class_scope=instance-only`, links probe a7 and
the seq-258 defect entry).

## Re-attack wave (lane 2, brutal-audit rollout round 2, 2026-10-10)

Runnable proof: `cargo test -p redteam --test reattack_wave2 -- --nocapture`
(17 probes; each prints one `VERDICT` line). R-1: all variants are mutated,
independent samples — never the original payloads replayed.

| Probe | Class | Verdict | Evidence |
|---|---|---|---|
| a1_cross_protocol_mutated | A1 | HELD | 12/12 rejected (0/1/4096-byte payloads, both directions, version lies) |
| a2_key_confusion_mutated | A2 | HELD | 20/20 wrong-key opens rejected (10 asym + 10 sym) |
| a3_bitflip_mutated | A3 | HELD | 0/81 flips decrypted (8 masks + double-bit, 9 regions) |
| a4_version_confusion_mutated | A4 | HELD | 11/11 version-lie/truncation rejected, no panics |
| a5_vault_debug_mutated | A5 | HELD | no leaks across string/binary/empty/decoy values, 2 services |
| a6_redactor_split_pin_mutated | A6 | FINDING-CONFIRMED | F-RT1 still pins (3 new split offsets); WONT-FIX stands |
| a7_airgap_splice_mutated | A7 | **HELD (F-RT3 fix)** | permuted indices (2,1,0,3) + recomputed payload hash → ChunkHashMismatch; instance-only |
| a8_airgap_truncation_mutated | A8 | HELD | 3/3 truncation positions → MissingChunk |
| a9_policy_confusion_mutated | A9 | HELD | 7/7 confusable principals denied |
| a10_provenance_forgery_mutated | A10 | HELD | artifact_id rewrite, sig-byte flip, reorder all rejected |
| a11_backup_corruption_mutated | A11 | HELD | 5/5 corruption variants rejected (AEAD fail-closed) |
| a12_cross_connection_replay | A12 | HELD | new connection + fresh auth + different principal → ReplayDetected |
| a12_window_eviction | A12 | RESIDUAL-CONFIRMED | evicted-nonce replay ACCEPTED after 8224 fresh calls (documented residual); A12 class closure DENIED |
| a12_malformed_nonces | A12 | HELD | 8/8 rejected; zero-nonce accepted once then replay-detected; no server panic |
| a12_nonce_reuse_cross_principal | A12 | HELD | replay gate fires before policy dispatch, principal-independent |
| a13_principal_isolation_mutated | A13 | HELD | cross-method denied both ways; 'Alice' fails auth |
| a14_malformed_keys_mutated | A14 | HELD | 10/10 malformed encodings rejected, no panics |

Result: 17/17 probes green (15 HELD, 1 RESIDUAL-CONFIRMED, 1
FINDING-CONFIRMED). Held probes promote their
classes toward closure per the rigor policy; A12 stays instance-only
(window-eviction residual empirically confirmed — class closure denied);
F-RT3 is FIXED at instance scope (a7 HELD; class closure needs a fresh
adversarial wave per R-1).

## Methodology notes

- Scope discipline (R-1): every attack body is labeled with its claim scope.
  All 14 are currently `instance-only`. No PROVEN/FIXED class claim may be
  filed until a dedicated re-attack wave with mutated variants signs off.
- The F-RT2 fix is the one-book rule (R-1) in action: the fix claim lives in
  this report next to the original finding, with its verification evidence
  (tests named) and its explicit residual — not in a separate ledger.
- Two "attacks" (A6, and formerly A12) are written as tests that PIN the gap:
  they assert the current behavior, so if someone fixes F-RT1 the test name
  forces a report update. A passing red-team suite is not a clean bill of
  health — it is a regression net over known behavior.
- The auditor (sec-007) is dogfooded on this workspace. Measured 2026-10-10:
  32 blocking `panic-path` findings, 17 waived with written reasons. All 32
  blocking are `unwrap()`/`expect()`/`panic!()` inside redteam attack-body
  fixtures (30) and two organelle glue lines — the check's test-context
  heuristic does not cover `pub(crate)` attack fns, a known R-5 limitation of
  the keyword heuristic, not a production panic path. (The 2026-10-07 "0
  blocking" note is superseded by this measurement — R-12.) No blocking
  findings in library or example code added by the 2026-10-10 audit pass.
- Nothing in this campaign required network, credentials, or spend ($0).
