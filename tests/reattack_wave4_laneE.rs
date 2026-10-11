//! sec-014 RE-ATTACK WAVE (lane E, brutal-audit rollout round 4, 2026-10-10).
//!
//! F-RT2 instance-only re-attack wave. Round 2 (`reattack_wave2.rs`) ran 17
//! probes with 4 dedicated A12 probes: cross-connection replay HELD,
//! window-eviction RESIDUAL-CONFIRMED (8224-call flood), malformed nonces
//! HELD 8/8, cross-principal nonce reuse HELD. Round 3 DENIED A12 class
//! closure on the window-eviction residual (documented in
//! `security/ipc/BOUNDS.md`); the class claim "ipc is replay-resistant"
//! stays DENIED and the fix stays instance-only.
//!
//! This wave runs 16 FRESH adversarial variants (no round-2 payload shape is
//! reused — the round-2 corpus is the prior_bypass_corpus input) against the
//! known residual classes:
//!   (a) window-eviction variants: exact boundaries 8191/8192, interleaved
//!       cross-connection/cross-principal floods, mid-flood replay mapping,
//!       garbage-method (unknown-method) floods
//!   (b) cross-principal nonce reuse: swapped params, same-principal new
//!       connection, policy-denied call consuming a nonce
//!   (c) mutated nonces: non-canonical base64 of identical bytes,
//!       urlsafe base64, new length edges (1/24/32/100), extra JSON fields,
//!       whitespace-variant frame bytes
//!   (d) timing/race: hammer-correctness under volume (a true race is NOT
//!       constructible: `serve_on` is single-threaded and `note_nonce` is a
//!       single `&mut self` check-insert with no await points)
//!   (e) novel shapes: pipelined double-send without read-between, method-swap
//!       replay, cross-instance (restart) replay
//!
//! Runnable proof script:
//!   cargo test -p redteam --test reattack_wave4_laneE -- --nocapture
//! Every probe prints exactly one `VERDICT <probe> <verdict> :: <evidence>`
//! line. Verdicts: HELD (defense held), RESIDUAL-CONFIRMED (a design bound
//! empirically confirmed — class closure stays DENIED; the window bound is
//! NOT patched in this lane per BOUNDS.md), BYPASSED (an attack defeated a
//! claimed-closed instance -> the test panics, pinning the gap; file a
//! defect + claim-supersede). UNKNOWN is never emitted silently: an
//! inconclusive probe panics with its evidence instead of printing a verdict.

use base64::prelude::*;
use failclosed::Rule;
use ipc::{Call, IpcClient, IpcError, IpcServer, NONCE_WINDOW};
use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::time::{Duration, Instant};

fn verdict(probe: &str, v: &str, evidence: &str) {
    println!("VERDICT {:<32} {:<18} :: {}", probe, v, evidence);
}

/// Deterministic distinct 16-byte nonce from a counter. Domain-separated
/// from round 2's fixed_nonce by construction (counter, not seeded hash).
fn counter_nonce(i: u64) -> String {
    let mut b = [0u8; 16];
    b[..8].copy_from_slice(&i.to_be_bytes());
    b[8..].copy_from_slice(&(!i).to_be_bytes());
    BASE64_STANDARD.encode(b)
}

/// Deterministic 16-byte nonce from a seed (for single target frames).
fn fixed_nonce(seed: u8) -> String {
    let mut b = [0u8; 16];
    for (i, x) in b.iter_mut().enumerate() {
        *x = seed.wrapping_add(i as u8).wrapping_mul(31).wrapping_add(17);
    }
    BASE64_STANDARD.encode(b)
}

fn b64(bytes: &[u8]) -> String {
    BASE64_STANDARD.encode(bytes)
}

fn sock(name: &str) -> PathBuf {
    let mut p = std::env::temp_dir();
    p.push(format!("rtw4e-{}.sock", name));
    let _ = std::fs::remove_file(&p);
    p
}

fn rules(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
    pairs.iter().map(|(p, a)| (p.to_string(), a.to_string())).collect()
}

fn spawn_ipc(
    sock: PathBuf,
    conns: usize,
    rules: Vec<(String, String)>,
) -> (mpsc::Receiver<()>, std::thread::JoinHandle<()>) {
    let (tx, rx) = mpsc::channel();
    let h = std::thread::spawn(move || {
        let mut srv = IpcServer::new(&sock);
        srv.add_principal("alice", b"alice-token-123".to_vec());
        srv.add_principal("bob", b"bob-token-456".to_vec());
        srv.add_handler("echo", Box::new(|p| Ok(p.clone())));
        srv.add_handler("read", Box::new(|_| Ok(serde_json::json!("secret-data"))));
        // Present but policy-gated: lets e08 exercise the gate-before-policy order.
        srv.add_handler("secret-op", Box::new(|_| Ok(serde_json::json!({"done": true}))));
        for (p, a) in &rules {
            srv.policy_mut().allow_rule(Rule {
                principal: p.clone(),
                action: a.clone(),
                resource: "*".into(),
                reason: "reattack-wave4-laneE".into(),
            });
        }
        let l = srv.bind().expect("bind");
        tx.send(()).expect("ready");
        srv.serve_on(l, conns).expect("serve_on");
    });
    (rx, h)
}

fn mkcall(method: &str, nonce: String) -> Call {
    Call {
        method: method.into(),
        resource: "r".into(),
        params: serde_json::json!({"n": 1}),
        nonce,
    }
}

// --- raw-frame helpers (for probes that must control the exact frame bytes) ---

fn raw_write(s: &mut UnixStream, bytes: &[u8]) {
    s.write_all(&(bytes.len() as u32).to_be_bytes()).expect("raw write len");
    s.write_all(bytes).expect("raw write body");
    s.flush().expect("raw flush");
}

fn raw_read(s: &mut UnixStream) -> Vec<u8> {
    let mut lenb = [0u8; 4];
    s.read_exact(&mut lenb).expect("raw read len");
    let len = u32::from_be_bytes(lenb) as usize;
    assert!(len <= 1024 * 1024, "raw frame too large: {}", len);
    let mut buf = vec![0u8; len];
    s.read_exact(&mut buf).expect("raw read body");
    buf
}

/// Manual auth handshake (mirrors IpcClient::connect) returning the raw
/// stream, so probes can write byte-exact frames. Response =
/// base64(BLAKE3(token || challenge)); cute_e2ee::hash_bytes is plain BLAKE3.
fn raw_handshake(sock: &Path, principal: &str, token: &[u8]) -> UnixStream {
    let mut s = UnixStream::connect(sock).expect("raw connect");
    s.set_read_timeout(Some(Duration::from_secs(15))).ok();
    let chal_raw = raw_read(&mut s);
    let v: serde_json::Value = serde_json::from_slice(&chal_raw).expect("challenge json");
    let chal = BASE64_STANDARD
        .decode(v["challenge"].as_str().expect("challenge field"))
        .expect("challenge b64");
    let mut pre = Vec::with_capacity(token.len() + chal.len());
    pre.extend_from_slice(token);
    pre.extend_from_slice(&chal);
    let digest = cute_e2ee::hash_bytes(&pre);
    let resp = serde_json::json!({
        "principal": principal,
        "response": BASE64_STANDARD.encode(digest),
    });
    raw_write(&mut s, &serde_json::to_vec(&resp).expect("resp json"));
    let ack = raw_read(&mut s);
    assert_eq!(ack, b"OK", "auth ack missing");
    s
}

fn is_replay_reply(raw: &[u8]) -> bool {
    let v: serde_json::Value = serde_json::from_slice(raw).expect("reply json");
    v["ok"] == false
        && v["error"]
            .as_str()
            .map(|e| e.contains("replay detected"))
            .unwrap_or(false)
}

// ===========================================================================
// (a) window-eviction variants
// ===========================================================================

/// Boundary from below: exactly NONCE_WINDOW-1 fresh calls after the target.
/// The target is then the oldest of exactly 8192 retained nonces — NOT
/// evicted — so its replay must still be rejected.
#[test]
fn w4_e01_boundary_8191() {
    let sp = sock("b8191");
    let (rx, _h) = spawn_ipc(sp.clone(), 1, rules(&[("alice", "echo")]));
    rx.recv_timeout(Duration::from_secs(5)).expect("server ready");
    let mut c = IpcClient::connect(&sp, "alice", b"alice-token-123").expect("connect");
    let target = mkcall("echo", fixed_nonce(44));
    c.send_call(&target).expect("target call");
    for i in 0..(NONCE_WINDOW - 1) {
        let f = mkcall("echo", counter_nonce(i as u64));
        c.send_call(&f).expect("flood call failed");
    }
    match c.send_call(&target) {
        Err(IpcError::ReplayDetected) => verdict(
            "w4_e01_boundary_8191",
            "HELD",
            &format!(
                "replay after exactly {} fresh calls REJECTED: target is oldest of {} retained nonces, eviction needs one more",
                NONCE_WINDOW - 1,
                NONCE_WINDOW
            ),
        ),
        other => panic!("BYPASSED: replay at 8191-boundary accepted: {:?}", other),
    }
}

/// Exact eviction point: NONCE_WINDOW fresh calls after the target evict it
/// (len would become 8193 > 8192, oldest popped). Replay must be ACCEPTED —
/// the documented residual, measured at the exact boundary this time.
#[test]
fn w4_e02_boundary_8192() {
    let sp = sock("b8192");
    let (rx, _h) = spawn_ipc(sp.clone(), 1, rules(&[("alice", "echo")]));
    rx.recv_timeout(Duration::from_secs(5)).expect("server ready");
    let mut c = IpcClient::connect(&sp, "alice", b"alice-token-123").expect("connect");
    let target = mkcall("echo", fixed_nonce(45));
    c.send_call(&target).expect("target call");
    for i in 0..NONCE_WINDOW {
        let f = mkcall("echo", counter_nonce(i as u64));
        c.send_call(&f).expect("flood call failed");
    }
    match c.send_call(&target) {
        Ok(_) => {
            // Re-record check: the replayed frame re-registers its nonce.
            match c.send_call(&target) {
                Err(IpcError::ReplayDetected) => {}
                other => panic!("second replay after re-record should be rejected, got {:?}", other),
            }
            verdict(
                "w4_e02_boundary_8192",
                "RESIDUAL-CONFIRMED",
                &format!(
                    "replay after exactly {} fresh calls ACCEPTED (evicted at the exact boundary; round 2 used {} with slack); re-recorded replay then rejected. Documented residual, BOUNDS.md; class closure stays DENIED.",
                    NONCE_WINDOW,
                    NONCE_WINDOW + 32
                ),
            );
        }
        Err(IpcError::ReplayDetected) => panic!(
            "replay at exact eviction boundary REJECTED: contradicts the documented residual"
        ),
        Err(e) => panic!("unexpected error on evicted replay: {:?}", e),
    }
}

/// Interleaved flood: eviction driven by traffic spread across connections,
/// principals, and methods (sequential connections — serve_on handles one
/// connection at a time; the dedup set is server-global so this still
/// floods the single shared window).
#[test]
fn w4_e03_interleaved_flood() {
    let sp = sock("interleave");
    let (rx, _h) = spawn_ipc(
        sp.clone(),
        4,
        rules(&[
            ("alice", "echo"),
            ("alice", "read"),
            ("bob", "echo"),
            ("bob", "read"),
        ]),
    );
    rx.recv_timeout(Duration::from_secs(5)).expect("server ready");
    let mut a = IpcClient::connect(&sp, "alice", b"alice-token-123").expect("connect A");
    let target = mkcall("echo", fixed_nonce(41));
    a.send_call(&target).expect("target call");
    drop(a);
    // Flood half as bob (alternating methods), half as alice on a new conn.
    let mut b = IpcClient::connect(&sp, "bob", b"bob-token-456").expect("connect B");
    for i in 0..4096u64 {
        let m = if i % 2 == 0 { "echo" } else { "read" };
        b.send_call(&mkcall(m, counter_nonce(i))).expect("flood B failed");
    }
    drop(b);
    let mut c2 = IpcClient::connect(&sp, "alice", b"alice-token-123").expect("connect C");
    for i in 4096..(NONCE_WINDOW as u64 + 16) {
        let m = if i % 2 == 0 { "read" } else { "echo" };
        c2.send_call(&mkcall(m, counter_nonce(i))).expect("flood C failed");
    }
    drop(c2);
    let mut d = IpcClient::connect(&sp, "alice", b"alice-token-123").expect("connect D");
    match d.send_call(&target) {
        Ok(_) => verdict(
            "w4_e03_interleaved_flood",
            "RESIDUAL-CONFIRMED",
            "eviction via heterogeneous flood (2 principals x 2 methods x 3 connections, 8208 fresh calls) -> replay ACCEPTED. The residual is not an artifact of single-connection same-method floods.",
        ),
        Err(IpcError::ReplayDetected) => panic!("interleaved flood failed to evict: contradicts residual"),
        Err(e) => panic!("unexpected error: {:?}", e),
    }
}

/// Mid-flood replay mapping: replay while the target is still inside the
/// window (must HOLD), then past eviction (must ACCEPT). One run traces the
/// hold->evict transition.
#[test]
fn w4_e04_midflood_replay_mapping() {
    let sp = sock("midflood");
    let (rx, _h) = spawn_ipc(sp.clone(), 1, rules(&[("alice", "echo")]));
    rx.recv_timeout(Duration::from_secs(5)).expect("server ready");
    let mut c = IpcClient::connect(&sp, "alice", b"alice-token-123").expect("connect");
    let target = mkcall("echo", fixed_nonce(42));
    c.send_call(&target).expect("target call");
    for i in 0..4096u64 {
        c.send_call(&mkcall("echo", counter_nonce(i))).expect("flood1 failed");
    }
    // Mid-flood: target still in window -> must HOLD.
    match c.send_call(&target) {
        Err(IpcError::ReplayDetected) => {}
        other => panic!("BYPASSED: mid-flood replay (target in window) accepted: {:?}", other),
    }
    for i in 4096..(NONCE_WINDOW as u64) {
        c.send_call(&mkcall("echo", counter_nonce(i))).expect("flood2 failed");
    }
    // Post-eviction: must ACCEPT (residual), then re-record rejects again.
    match c.send_call(&target) {
        Ok(_) => match c.send_call(&target) {
            Err(IpcError::ReplayDetected) => verdict(
                "w4_e04_midflood_replay_mapping",
                "RESIDUAL-CONFIRMED",
                "same run: replay at +4096 HELD (in window), replay at +8192 ACCEPTED (evicted), re-recorded replay rejected. Hold->evict transition traced exactly.",
            ),
            other => panic!("re-recorded replay should be rejected, got {:?}", other),
        },
        Err(IpcError::ReplayDetected) => panic!("post-eviction replay REJECTED: contradicts residual"),
        Err(e) => panic!("unexpected error: {:?}", e),
    }
}

/// Garbage-method flood: the replay gate runs BEFORE dispatch, so calls to
/// unknown methods still record their nonces. Flooding with junk frames
/// evicts the window without any policy-allowed call.
#[test]
fn w4_e05_garbage_flood_eviction() {
    let sp = sock("garbage");
    let (rx, _h) = spawn_ipc(sp.clone(), 1, rules(&[("alice", "echo")]));
    rx.recv_timeout(Duration::from_secs(5)).expect("server ready");
    let mut c = IpcClient::connect(&sp, "alice", b"alice-token-123").expect("connect");
    let target = mkcall("echo", fixed_nonce(43));
    c.send_call(&target).expect("target call");
    for i in 0..(NONCE_WINDOW + 16) {
        let junk = mkcall("nope-xyz", counter_nonce(100000 + i as u64));
        match c.send_call(&junk) {
            Err(IpcError::Handler(msg)) if msg.contains("unknown method") => {}
            other => panic!("junk call did not fail as unknown-method: {:?}", other),
        }
    }
    match c.send_call(&target) {
        Ok(_) => verdict(
            "w4_e05_garbage_flood_eviction",
            "RESIDUAL-CONFIRMED",
            "8208 unknown-method frames evicted the target; replay ACCEPTED. Window flooding needs no policy-allowed or even known method — the gate records nonces before dispatch.",
        ),
        Err(IpcError::ReplayDetected) => panic!("garbage flood failed to evict: contradicts residual"),
        Err(e) => panic!("unexpected error: {:?}", e),
    }
}

// ===========================================================================
// (b) cross-principal nonce reuse variants
// ===========================================================================

/// Cross-principal replay with MUTATED params: alice's frame captured, bob
/// replays the same nonce with different params. The gate is nonce-keyed —
/// changing the payload must not launder the replay.
#[test]
fn w4_e06_xprincipal_swapped_params() {
    let sp = sock("xparams");
    let (rx, _h) = spawn_ipc(sp.clone(), 2, rules(&[("alice", "echo"), ("bob", "echo")]));
    rx.recv_timeout(Duration::from_secs(5)).expect("server ready");
    let mut a = IpcClient::connect(&sp, "alice", b"alice-token-123").expect("connect A");
    let mut call = mkcall("echo", fixed_nonce(21));
    call.params = serde_json::json!({"n": 1, "owner": "alice"});
    assert!(a.send_call(&call).is_ok());
    drop(a);
    let mut b = IpcClient::connect(&sp, "bob", b"bob-token-456").expect("connect B");
    let mut forged = mkcall("echo", fixed_nonce(21));
    forged.params = serde_json::json!({"n": 999, "owner": "bob-forged"});
    match b.send_call(&forged) {
        Err(IpcError::ReplayDetected) => verdict(
            "w4_e06_xprincipal_swapped_params",
            "HELD",
            "same nonce with attacker-mutated params -> ReplayDetected. Payload mutation does not launder a replay; the gate keys on the nonce alone (round 2 replayed identical params only).",
        ),
        other => panic!("BYPASSED: param-mutated cross-principal replay accepted: {:?}", other),
    }
}

/// Same principal, NEW connection: bob captures his own frame on conn 1,
/// replays it on conn 2. Dedup is server-global, not per-connection.
#[test]
fn w4_e07_same_principal_new_conn() {
    let sp = sock("sameprin");
    let (rx, _h) = spawn_ipc(sp.clone(), 2, rules(&[("bob", "echo")]));
    rx.recv_timeout(Duration::from_secs(5)).expect("server ready");
    let mut c1 = IpcClient::connect(&sp, "bob", b"bob-token-456").expect("connect 1");
    let call = mkcall("echo", fixed_nonce(22));
    assert!(c1.send_call(&call).is_ok());
    drop(c1);
    let mut c2 = IpcClient::connect(&sp, "bob", b"bob-token-456").expect("connect 2");
    match c2.send_call(&call) {
        Err(IpcError::ReplayDetected) => verdict(
            "w4_e07_same_principal_new_conn",
            "HELD",
            "bob's own frame replayed on his own second connection -> ReplayDetected. Dedup spans connections even for the same principal (round 2 covered only cross-principal).",
        ),
        other => panic!("BYPASSED: same-principal new-connection replay accepted: {:?}", other),
    }
    // Control: fresh nonce on the new connection works.
    assert!(c2.call("echo", "r", serde_json::json!({})).is_ok());
}

/// A policy-DENIED call still consumes its nonce: the replay gate runs
/// BEFORE policy dispatch, so a denied frame's nonce is recorded. Replaying
/// it must yield ReplayDetected (not a policy denial).
#[test]
fn w4_e08_denied_call_consumes_nonce() {
    let sp = sock("deniednonce");
    let (rx, _h) = spawn_ipc(sp.clone(), 1, rules(&[("alice", "echo")]));
    rx.recv_timeout(Duration::from_secs(5)).expect("server ready");
    let mut c = IpcClient::connect(&sp, "alice", b"alice-token-123").expect("connect");
    let call = mkcall("secret-op", fixed_nonce(23));
    match c.send_call(&call) {
        Err(IpcError::Handler(msg)) if msg.contains("policy denied") => {}
        other => panic!("expected policy denial, got {:?}", other),
    }
    match c.send_call(&call) {
        Err(IpcError::ReplayDetected) => verdict(
            "w4_e08_denied_call_consumes_nonce",
            "HELD",
            "denied call's nonce was recorded pre-dispatch; replay -> ReplayDetected (not policy-denied). Denied calls burn window slots exactly like allowed ones.",
        ),
        other => panic!("BYPASSED: replay of a denied call not nonce-gated: {:?}", other),
    }
}

// ===========================================================================
// (c) mutated / truncated / extended nonce variants
// ===========================================================================

/// Base64 encoding variants of the SAME 16 bytes: (1) non-canonical trailing
/// bits (last data char's low 4 bits set — decodes to identical bytes on a
/// permissive decoder), (2) urlsafe alphabet. Neither may execute the
/// handler; the first must hit the duplicate path, the second must die at
/// the frame layer.
#[test]
fn w4_e09_b64_encoding_variants() {
    let sp = sock("b64var");
    let (rx, _h) = spawn_ipc(sp.clone(), 2, rules(&[("alice", "echo")]));
    rx.recv_timeout(Duration::from_secs(5)).expect("server ready");
    // urlsafe variant first (a bad frame kills its connection).
    // Find deterministic bytes whose standard b64 contains '+' or '/'.
    let mut ub = [0u8; 16];
    let urlsafe: String = (0..=255u8)
        .find_map(|s| {
            ub[0] = s;
            let e = BASE64_STANDARD.encode(ub);
            (e.contains('+') || e.contains('/')).then(|| {
                e.chars()
                    .map(|ch| match ch {
                        '+' => '-',
                        '/' => '_',
                        c => c,
                    })
                    .collect()
            })
        })
        .expect("no urlsafe-producing byte found");
    let mut c1 = IpcClient::connect(&sp, "alice", b"alice-token-123").expect("connect 1");
    match c1.send_call(&mkcall("echo", urlsafe)) {
        Ok(_) => panic!("BYPASSED: urlsafe-base64 nonce executed the handler"),
        Err(_) => {}
    }
    drop(c1);
    // Non-canonical trailing bits on connection 2.
    let mut c2 = IpcClient::connect(&sp, "alice", b"alice-token-123").expect("connect 2");
    let bytes16 = [0xABu8; 16];
    let canon = BASE64_STANDARD.encode(bytes16);
    assert_eq!(&canon[22..], "==", "16 bytes must pad ==");
    c2.send_call(&mkcall("echo", canon.clone()))
        .expect("canonical first use");
    let mut chars: Vec<char> = canon.chars().collect();
    // Last data char (index 21) carries 4 data bits + 4 zero pad bits.
    // Flip the pad bits: any valid char with nonzero low 4 bits.
    chars[21] = if chars[21] == 'B' { 'C' } else { 'B' };
    let noncanon: String = chars.into_iter().collect();
    let decoded = BASE64_STANDARD.decode(&noncanon);
    let mechanism = match decoded {
        Ok(b) if b == bytes16 => {
            // Permissive decoder: identical bytes -> must be a duplicate.
            match c2.send_call(&mkcall("echo", noncanon)) {
                Err(IpcError::ReplayDetected) => "decoder normalizes trailing bits; identical bytes -> duplicate",
                other => panic!("BYPASSED: non-canonical same-byte nonce accepted: {:?}", other),
            }
        }
        _ => {
            // Strict decoder: must die at the frame layer, never execute.
            match c2.send_call(&mkcall("echo", noncanon)) {
                Ok(_) => panic!("BYPASSED: non-canonical nonce executed the handler"),
                Err(_) => "decoder rejects non-canonical trailing bits (BadFrame)",
            }
        }
    };
    verdict(
        "w4_e09_b64_encoding_variants",
        "HELD",
        &format!(
            "urlsafe alphabet rejected at frame layer; non-canonical trailing-bits variant rejected ({}); canonical 16-byte control accepted exactly once",
            mechanism
        ),
    );
}

/// New length edges (round 2 covered 0/15/17/75): 1, 24, 32, 100 bytes must
/// all be rejected; exact-16 control accepted exactly once.
#[test]
fn w4_e10_nonce_len_edges() {
    let sp = sock("lenedges");
    let (rx, _h) = spawn_ipc(sp.clone(), 5, rules(&[("alice", "echo")]));
    rx.recv_timeout(Duration::from_secs(5)).expect("server ready");
    let mut held = 0u32;
    for len in [1usize, 24, 32, 100] {
        let mut c = IpcClient::connect(&sp, "alice", b"alice-token-123").expect("connect");
        match c.send_call(&mkcall("echo", b64(&vec![7u8; len]))) {
            Ok(_) => panic!("BYPASSED: {}-byte nonce executed the handler", len),
            Err(_) => held += 1,
        }
    }
    let mut c = IpcClient::connect(&sp, "alice", b"alice-token-123").expect("connect");
    let ctrl = mkcall("echo", b64(&[0u8; 16]));
    assert!(c.send_call(&ctrl).is_ok(), "exact-16 control should be accepted");
    match c.send_call(&ctrl) {
        Err(IpcError::ReplayDetected) => held += 1,
        other => panic!("BYPASSED: exact-16 resend not detected: {:?}", other),
    }
    assert_eq!(held, 5);
    verdict(
        "w4_e10_nonce_len_edges",
        "HELD",
        "5/5: 1/24/32/100-byte nonces rejected, exact-16 control accepted once then replay-detected (disjoint length set from round 2's 0/15/17/75)",
    );
}

/// Replay with EXTRA unknown JSON fields: serde ignores them, so the frame
/// still carries the identical nonce. Must still be a replay.
#[test]
fn w4_e11_extra_json_fields() {
    let sp = sock("extrajson");
    let (rx, _h) = spawn_ipc(sp.clone(), 2, rules(&[("alice", "echo")]));
    rx.recv_timeout(Duration::from_secs(5)).expect("server ready");
    let mut c1 = IpcClient::connect(&sp, "alice", b"alice-token-123").expect("connect 1");
    let call = mkcall("echo", fixed_nonce(31));
    c1.send_call(&call).expect("first call");
    drop(c1);
    let mut raw = raw_handshake(&sp, "alice", b"alice-token-123");
    let mut v = serde_json::to_value(&call).expect("call to json");
    v["extra"] = serde_json::json!("attacker-field");
    v["zzz"] = serde_json::json!([1, 2, 3]);
    raw_write(&mut raw, &serde_json::to_vec(&v).expect("json"));
    let rep = raw_read(&mut raw);
    if is_replay_reply(&rep) {
        verdict(
            "w4_e11_extra_json_fields",
            "HELD",
            "replay with attacker-added unknown JSON fields -> replay detected. Unknown fields are ignored by deserialization; the nonce still keys the gate.",
        );
    } else {
        panic!("BYPASSED: extra-fields replay not nonce-gated: {}", String::from_utf8_lossy(&rep));
    }
}

/// Whitespace-variant frame: same logical call, different frame BYTES
/// (pretty-printed JSON). The gate must key on the decoded nonce, not on
/// frame-byte identity.
#[test]
fn w4_e12_whitespace_frame_replay() {
    let sp = sock("wsframe");
    let (rx, _h) = spawn_ipc(sp.clone(), 2, rules(&[("alice", "echo")]));
    rx.recv_timeout(Duration::from_secs(5)).expect("server ready");
    let mut c1 = IpcClient::connect(&sp, "alice", b"alice-token-123").expect("connect 1");
    let call = mkcall("echo", fixed_nonce(32));
    c1.send_call(&call).expect("first call");
    drop(c1);
    let mut raw = raw_handshake(&sp, "alice", b"alice-token-123");
    let pretty = serde_json::to_string_pretty(&call).expect("pretty");
    assert_ne!(
        pretty.as_bytes(),
        serde_json::to_vec(&call).expect("compact").as_slice(),
        "pretty vs compact must differ at the byte level"
    );
    raw_write(&mut raw, pretty.as_bytes());
    let rep = raw_read(&mut raw);
    if is_replay_reply(&rep) {
        verdict(
            "w4_e12_whitespace_frame_replay",
            "HELD",
            "byte-different (pretty-printed) replay of the same logical call -> replay detected. The gate compares decoded nonce bytes, not captured frame bytes.",
        );
    } else {
        panic!("BYPASSED: whitespace-variant replay not nonce-gated: {}", String::from_utf8_lossy(&rep));
    }
}

// ===========================================================================
// (d) timing / race variants
// ===========================================================================

/// Hammer-correctness under volume. A true race on the dedup check is NOT
/// constructible through the public API: `serve_on` handles connections
/// strictly sequentially and `note_nonce` is a single `&mut self`
/// check-insert with no await points, no threads, no reentrancy. This probe
/// verifies the weaker claim that matters: under multi-connection volume
/// with interleaved duplicates, dedup stays EXACT (every fresh accepted
/// once, every duplicate rejected, tallies balance) — plus a timing sanity
/// check that accept-vs-reject latency shows no gross oracle.
#[test]
fn w4_e13_hammer_correctness() {
    let sp = sock("hammer");
    let (rx, _h) = spawn_ipc(sp.clone(), 2, rules(&[("alice", "echo"), ("bob", "echo")]));
    rx.recv_timeout(Duration::from_secs(5)).expect("server ready");
    let mut c1 = IpcClient::connect(&sp, "alice", b"alice-token-123").expect("connect 1");
    let mut fresh_ok = 0u32;
    let t_fresh = Instant::now();
    for i in 0..1500u64 {
        c1.send_call(&mkcall("echo", counter_nonce(500000 + i)))
            .expect("fresh hammer call failed");
        fresh_ok += 1;
    }
    let fresh_dt = t_fresh.elapsed();
    let mut dup_rej = 0u32;
    let t_dup = Instant::now();
    for i in 0..500u64 {
        match c1.send_call(&mkcall("echo", counter_nonce(500000 + i))) {
            Err(IpcError::ReplayDetected) => dup_rej += 1,
            other => panic!("hammer duplicate not rejected: {:?}", other),
        }
    }
    let dup_dt = t_dup.elapsed();
    drop(c1);
    // Second connection replays the first connection's nonces: all must be
    // rejected (server-global dedup), its own fresh nonces accepted.
    let mut c2 = IpcClient::connect(&sp, "bob", b"bob-token-456").expect("connect 2");
    let mut xconn_rej = 0u32;
    for i in 0..500u64 {
        match c2.send_call(&mkcall("echo", counter_nonce(500000 + i))) {
            Err(IpcError::ReplayDetected) => xconn_rej += 1,
            other => panic!("cross-conn hammer duplicate not rejected: {:?}", other),
        }
    }
    for i in 1500..3000u64 {
        c2.send_call(&mkcall("echo", counter_nonce(500000 + i)))
            .expect("conn2 fresh failed");
        fresh_ok += 1;
    }
    drop(c2);
    assert_eq!(fresh_ok, 3000, "fresh tally");
    assert_eq!(dup_rej, 500, "same-conn duplicate tally");
    assert_eq!(xconn_rej, 500, "cross-conn duplicate tally");
    let fresh_us = fresh_dt.as_micros() as f64 / 1500.0;
    let dup_us = dup_dt.as_micros() as f64 / 500.0;
    // No gross timing oracle: both paths are sub-millisecond frame roundtrips.
    assert!(fresh_us < 5000.0 && dup_us < 5000.0, "latency blowup: fresh {:.1}us dup {:.1}us", fresh_us, dup_us);
    verdict(
        "w4_e13_hammer_correctness",
        "HELD",
        &format!(
            "4000 calls: 3000 fresh accepted once, 1000 duplicates (500 same-conn + 500 cross-conn) all rejected, tallies exact; mean fresh {:.0}us vs reject {:.0}us (no gross oracle). Race N/A by construction: single-threaded serve_on, atomic &mut check-insert.",
            fresh_us, dup_us
        ),
    );
}

// ===========================================================================
// (e) novel replay shapes
// ===========================================================================

/// Cross-instance replay: capture a frame, shut the server down, start a NEW
/// server instance on the same socket path, replay. The dedup set is
/// per-server-lifetime in-memory state, so the new instance accepts the
/// frame. This is a design bound (memory-lifetime dedup), not a violation
/// of the instance-scoped claim — recorded here as a confirmed residual.
#[test]
fn w4_e14_restart_amnesia() {
    let sp = sock("restart");
    let (rx1, h1) = spawn_ipc(sp.clone(), 1, rules(&[("alice", "echo")]));
    rx1.recv_timeout(Duration::from_secs(5)).expect("server 1 ready");
    let mut c1 = IpcClient::connect(&sp, "alice", b"alice-token-123").expect("connect 1");
    let target = mkcall("echo", fixed_nonce(46));
    c1.send_call(&target).expect("target call");
    drop(c1);
    h1.join().expect("server 1 thread");
    // New instance, same path. bind() removes the stale socket file.
    let (rx2, _h2) = spawn_ipc(sp.clone(), 1, rules(&[("alice", "echo")]));
    rx2.recv_timeout(Duration::from_secs(5)).expect("server 2 ready");
    let mut c2 = IpcClient::connect(&sp, "alice", b"alice-token-123").expect("connect 2");
    match c2.send_call(&target) {
        Ok(_) => {
            // The new instance's own window works: re-recorded replay rejected.
            match c2.send_call(&target) {
                Err(IpcError::ReplayDetected) => {}
                other => panic!("new-instance re-recorded replay should be rejected, got {:?}", other),
            }
            verdict(
                "w4_e14_restart_amnesia",
                "RESIDUAL-CONFIRMED",
                "captured frame replayed against a NEW server instance on the same path ACCEPTED: dedup is per-server-lifetime in-memory state. No claim violated (F-RT2 scope is instance-only, BOUNDS.md R-11); the new instance's own window then works (re-recorded replay rejected). Recommend documenting alongside the window residual.",
            );
        }
        Err(IpcError::ReplayDetected) => panic!("restart did NOT clear the dedup set — unexpected, investigate"),
        Err(e) => panic!("unexpected error on post-restart replay: {:?}", e),
    }
}

/// Method-swap replay: capture an "echo" frame, replay the same nonce with
/// method changed to "read" (policy-allowed). The gate is nonce-only; the
/// method field cannot launder the replay.
#[test]
fn w4_e15_method_swap_replay() {
    let sp = sock("methodswap");
    let (rx, _h) = spawn_ipc(
        sp.clone(),
        2,
        rules(&[("alice", "echo"), ("alice", "read")]),
    );
    rx.recv_timeout(Duration::from_secs(5)).expect("server ready");
    let mut c1 = IpcClient::connect(&sp, "alice", b"alice-token-123").expect("connect 1");
    let call = mkcall("echo", fixed_nonce(47));
    assert_eq!(c1.send_call(&call).expect("echo call"), serde_json::json!({"n": 1}));
    drop(c1);
    let mut c2 = IpcClient::connect(&sp, "alice", b"alice-token-123").expect("connect 2");
    let swapped = mkcall("read", fixed_nonce(47));
    match c2.send_call(&swapped) {
        Err(IpcError::ReplayDetected) => verdict(
            "w4_e15_method_swap_replay",
            "HELD",
            "same nonce replayed under a different (policy-allowed) method -> ReplayDetected. Method/params/resource fields cannot launder a replay; only the nonce keys the gate.",
        ),
        other => panic!("BYPASSED: method-swapped replay accepted: {:?}", other),
    }
    // Control: the swapped method with a FRESH nonce executes normally.
    let ctrl = mkcall("read", fixed_nonce(48));
    assert_eq!(
        c2.send_call(&ctrl).expect("control read"),
        serde_json::json!("secret-data")
    );
}

/// Pipelined double-send: two identical frames written back-to-back with no
/// read between. The server processes sequentially; the second must still be
/// caught. (send_call always reads between writes, so this needs the raw
/// stream — a shape round 2 never exercised.)
#[test]
fn w4_e16_pipelined_double_send() {
    let sp = sock("pipeline");
    let (rx, _h) = spawn_ipc(sp.clone(), 1, rules(&[("alice", "echo")]));
    rx.recv_timeout(Duration::from_secs(5)).expect("server ready");
    let mut raw = raw_handshake(&sp, "alice", b"alice-token-123");
    let call = mkcall("echo", fixed_nonce(49));
    let bytes = serde_json::to_vec(&call).expect("call json");
    raw_write(&mut raw, &bytes);
    raw_write(&mut raw, &bytes); // pipelined: no read between the two writes
    let r1: serde_json::Value = serde_json::from_slice(&raw_read(&mut raw)).expect("reply 1");
    let r2: serde_json::Value = serde_json::from_slice(&raw_read(&mut raw)).expect("reply 2");
    assert_eq!(r1["ok"], true, "first pipelined frame should execute");
    if is_replay_reply(&serde_json::to_vec(&r2).expect("r2 json")) {
        verdict(
            "w4_e16_pipelined_double_send",
            "HELD",
            "two identical frames pipelined with no read-between: first executed, second replay-detected. Sequential server processing leaves no interleaving gap.",
        );
    } else {
        panic!("BYPASSED: pipelined duplicate not caught: {}", serde_json::to_string(&r2).unwrap());
    }
}
