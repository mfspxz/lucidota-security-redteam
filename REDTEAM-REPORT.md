# Security Red-Team Campaign Report (sec-014)

Date: 2026-10-07. Target: all 13 other security-slice items.
Attacker model: reads all source, tampers any bytes on wire/disk, runs
arbitrary local processes as another user, holds one stolen device.
NOT assumed: breaking X25519 / ChaCha20-Poly1305 / BLAKE3.
Battery: `redteam` crate — 14 attacks as executable tests.

## Verdicts

| Attack | Target | Result |
|---|---|---|
| A1 cross-protocol envelope confusion | cute-e2ee | HELD — version byte stops seal↔secretbox confusion |
| A2 attacker key vs victim ciphertext | cute-e2ee | HELD |
| A3 bit-flip every position of envelope | cute-e2ee | HELD — 0 of 2N flips decrypted |
| A4 version-byte lying | cute-e2ee | HELD |
| A5 exfil via Debug / audit log | vault | HELD — values never appear |
| A6 split secret vs redactor | vault | **FINDING F-RT1** — split values evade redaction (documented limitation) |
| A7 airgap chunk splice across exports | airgap-toolkit | HELD — inconsistent header rejected |
| A8 airgap truncation | airgap-toolkit | HELD — MissingChunk |
| A9 policy name-confusion / implicit allow | failclosed | HELD — deny by default, no inheritance |
| A10 provenance history rewrite + forged append | provenance | HELD — chain verify fails |
| A11 backup blob corruption | backup-crypto | HELD — AEAD rejects, zero partial output |
| A12 IPC call replay | ipc | **FINDING F-RT2** — no per-call nonce; replay succeeds |
| A13 IPC principal isolation | ipc | HELD — bob cannot call alice's method |
| A14 malformed key encodings | cute-e2ee | HELD — rejected, never panics |

## Findings

**F-RT1 (Medium): vault Redactor matches whole values only.** A secret split
across a log-line boundary is not scrubbed. Mitigations in place: secrets are
never logged by design (closure-scoped access, audit stores names only), so the
redactor is defense-in-depth. Fix direction: streaming multi-pattern scan or
entropy-based secret detection — queued, not silent.

**F-RT2 (High): IPC has no replay protection.** A captured valid call replays
successfully within a session. Impact is bounded: attacker needs socket access
(which already implies local compromise) AND a valid principal token (which
implies credential theft — at which point they can just call directly).
Fix direction: per-call nonce + server-side dedup window, or challenge-response
per call. Queued for the IPC hardening pass.

## Methodology notes

- Two "attacks" (A6, A12) are written as tests that PIN the gap: they assert the
  current behavior, so if someone fixes F-RT1/F-RT2 the test name forces a
  report update. A passing red-team suite is not a clean bill of health — it is
  a regression net over known behavior.
- The auditor (sec-007) was dogfooded on this workspace first: 0 blocking
  findings, 10 waived with written reasons.
- Nothing in this campaign required network, credentials, or spend ($0).
