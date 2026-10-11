//! sec-014 RE-ATTACK WAVE (lane 2, brutal-audit rollout round 2, 2026-10-10).
//!
//! R-1 rigor: every redteam verdict is instance-only until a dedicated
//! re-attack wave with MUTATED variants (independent sampling, never the
//! same payload replayed) signs off the class. This wave re-attacks all 14
//! documented attack classes (A1..A14) from REDTEAM-REPORT.md.
//!
//! Runnable proof script:
//!   cargo test -p redteam --test reattack_wave2 -- --nocapture
//! Every probe prints exactly one `VERDICT <probe> <verdict> :: <evidence>`
//! line. Verdicts: HELD (defense held -> promotes toward class closure),
//! RESIDUAL-CONFIRMED (documented bound empirically confirmed -> class
//! closure DENIED), FINDING-CONFIRMED (pinned finding still pins),
//! BYPASSED (attack defeated a claimed-closed instance -> the test panics,
//! pinning the gap like F-RT1/F-RT2; file a defect + claim-supersede).
//! UNKNOWN is never emitted silently: an inconclusive probe panics with
//! its evidence instead of printing a verdict.
//!
//! F-RT2 (A12, IPC replay) gets the four named dedicated probes:
//! cross-connection replay, window-eviction (dedup exhaustion/rotation),
//! malformed nonces, nonce-reuse across principals.

use base64::prelude::*;
use cute_e2ee::{Keypair, PublicKey, SecretKey};
use failclosed::{Policy, Request, Rule, Verdict};
use ipc::{Call, IpcClient, IpcError, IpcServer, NONCE_WINDOW};
use std::path::PathBuf;
use std::sync::mpsc;
use std::time::Duration;

fn verdict(probe: &str, v: &str, evidence: &str) {
    println!("VERDICT {:<32} {:<18} :: {}", probe, v, evidence);
}

/// Deterministic 16-byte nonce, base64. Distinct seeds => distinct nonces.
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
    p.push(format!("rtw2-{}.sock", name));
    let _ = std::fs::remove_file(&p);
    p
}

/// (principal, action) allow pairs as owned strings (the server thread is 'static).
fn rules(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
    pairs.iter().map(|(p, a)| (p.to_string(), a.to_string())).collect()
}

/// Spawn a test IPC server. `rules` = (principal, action) allow pairs.
/// Returns (ready-receiver, server join handle).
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
        srv.add_handler("write", Box::new(|_| Ok(serde_json::json!({"wrote": true}))));
        for (p, a) in &rules {
            srv.policy_mut().allow_rule(Rule {
                principal: p.clone(),
                action: a.clone(),
                resource: "*".into(),
                reason: "reattack-wave2".into(),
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

// ===========================================================================
// A12 / F-RT2 dedicated probes
// ===========================================================================

/// Cross-connection replay: capture a frame on connection A, close it, then
/// replay the IDENTICAL frame on connection B (fresh auth, different
/// principal). The dedup window is server-global (BOUNDS.md), so this must
/// be rejected.
#[test]
fn w2_a12_cross_connection_replay() {
    let sp = sock("xconn");
    let (rx, _h) = spawn_ipc(sp.clone(), 2, rules(&[("alice", "echo"), ("bob", "echo")]));
    rx.recv_timeout(Duration::from_secs(5)).expect("server ready");
    let mut a = IpcClient::connect(&sp, "alice", b"alice-token-123").expect("connect A");
    let call = mkcall("echo", fixed_nonce(7));
    assert_eq!(a.send_call(&call).expect("first call"), serde_json::json!({"n": 1}));
    drop(a); // close connection A; server advances to the next accept
    // Fresh auth on a NEW connection as a DIFFERENT principal.
    let mut b = IpcClient::connect(&sp, "bob", b"bob-token-456").expect("connect B");
    match b.send_call(&call) {
        Err(IpcError::ReplayDetected) => verdict(
            "a12_cross_connection_replay",
            "HELD",
            "captured frame replayed on a new connection with fresh auth (bob, not alice) -> ReplayDetected; dedup is server-global, not per-connection",
        ),
        other => panic!("BYPASSED: cross-connection replay accepted: {:?}", other),
    }
    // Control: a fresh nonce on the new connection still works.
    assert!(b.call("echo", "r", serde_json::json!({"n": 2})).is_ok());
}

/// Window eviction: flood past NONCE_WINDOW with fresh calls, then replay a
/// frame whose nonce was evicted. BOUNDS.md DOCUMENTS this as accepted
/// (the residual). This probe empirically confirms the residual and
/// therefore DENIES class closure for A12.
#[test]
fn w2_a12_window_eviction() {
    let sp = sock("evict");
    let (rx, _h) = spawn_ipc(sp.clone(), 1, rules(&[("alice", "echo")]));
    rx.recv_timeout(Duration::from_secs(5)).expect("server ready");
    let mut c = IpcClient::connect(&sp, "alice", b"alice-token-123").expect("connect");
    let target = mkcall("echo", fixed_nonce(99));
    c.send_call(&target).expect("target call");
    // Flood: enough fresh nonces to rotate the target out of the window.
    let flood = NONCE_WINDOW + 32;
    for i in 0..flood {
        c.call("echo", "r", serde_json::json!({"i": i}))
            .expect("flood call failed");
    }
    match c.send_call(&target) {
        Ok(v) => {
            assert_eq!(v, serde_json::json!({"n": 1}));
            // The replayed frame re-records its nonce: a SECOND replay must
            // now be rejected (window membership is exact, not sticky-broken).
            match c.send_call(&target) {
                Err(IpcError::ReplayDetected) => {}
                other => panic!("second replay after re-record should be rejected, got {:?}", other),
            }
            verdict(
                "a12_window_eviction",
                "RESIDUAL-CONFIRMED",
                &format!(
                    "replay of nonce evicted after {} fresh calls ACCEPTED, exactly as BOUNDS.md documents; re-recorded nonce replay then rejected. A12 class closure DENIED.",
                    flood
                ),
            );
        }
        Err(IpcError::ReplayDetected) => panic!(
            "window-eviction replay REJECTED: contradicts the documented residual (window={})",
            NONCE_WINDOW
        ),
        Err(e) => panic!("unexpected error on evicted replay: {:?}", e),
    }
}

/// Malformed nonces: invalid base64, wrong lengths, unicode, and the
/// all-zero 16-byte nonce (exact-16 gate, not a randomness check). None may
/// execute the handler twice or panic the server.
#[test]
fn w2_a12_malformed_nonces() {
    let sp = sock("badnonce");
    // 7 sub-cases, one connection each (a bad frame kills its connection).
    let (rx, h) = spawn_ipc(sp.clone(), 7, rules(&[("alice", "echo")]));
    rx.recv_timeout(Duration::from_secs(5)).expect("server ready");
    let mut held = 0u32;
    // (name, nonce) — all must be rejected, none may execute the handler
    let cases: Vec<(&str, String)> = vec![
        ("bad_b64", "!!!not-base64!!!".into()), // server: BadFrame, conn dies
        ("empty", "".into()),                   // b64("") ok, len 0 != 16
        ("short_15", b64(&[1u8; 15])),
        ("long_17", b64(&[2u8; 17])),
        ("long_75", b64(&[3u8; 75])),
        ("unicode", "🔑🔑🔑🔑🔑🔑".into()),
    ];
    for (name, nonce) in cases {
        let mut c = IpcClient::connect(&sp, "alice", b"alice-token-123").expect("connect");
        let call = mkcall("echo", nonce);
        match c.send_call(&call) {
            Ok(_) => panic!("BYPASSED: malformed nonce '{}' executed the handler", name),
            Err(_) => held += 1,
        }
    }
    // All-zero 16-byte nonce: exact-16 gate, not a randomness check.
    // First use accepted; immediate resend is a replay.
    let mut c = IpcClient::connect(&sp, "alice", b"alice-token-123").expect("connect");
    let zero = mkcall("echo", b64(&[0u8; 16]));
    assert!(c.send_call(&zero).is_ok(), "exact-16 zero nonce should be accepted first use");
    held += 1;
    match c.send_call(&zero) {
        Err(IpcError::ReplayDetected) => held += 1,
        other => panic!("BYPASSED: zero-nonce resend not detected: {:?}", other),
    }
    drop(c);
    assert_eq!(held, 8);
    // Server must have survived all malformed frames without panicking.
    h.join().expect("server thread panicked on malformed nonces");
    verdict(
        "a12_malformed_nonces",
        "HELD",
        "8/8: 6 malformed variants rejected (BadFrame / replay-detected), all-zero 16-byte nonce accepted exactly once then replay-detected; server thread joined clean, no panic",
    );
}

/// Nonce reuse across principals: alice's captured frame replayed by bob
/// (fresh auth, bob IS policy-allowed for the method so policy cannot be
/// the rejector). The replay gate runs before policy dispatch.
#[test]
fn w2_a12_nonce_reuse_cross_principal() {
    let sp = sock("xprincipal");
    let (rx, _h) = spawn_ipc(sp.clone(), 2, rules(&[("alice", "echo"), ("bob", "echo")]));
    rx.recv_timeout(Duration::from_secs(5)).expect("server ready");
    let mut a = IpcClient::connect(&sp, "alice", b"alice-token-123").expect("connect A");
    let call = mkcall("echo", fixed_nonce(42));
    assert!(a.send_call(&call).is_ok());
    drop(a);
    let mut b = IpcClient::connect(&sp, "bob", b"bob-token-456").expect("connect B");
    match b.send_call(&call) {
        Err(IpcError::ReplayDetected) => verdict(
            "a12_nonce_reuse_cross_principal",
            "HELD",
            "alice's frame replayed by bob (policy-allowed for echo) -> ReplayDetected BEFORE policy dispatch; gate is principal-independent",
        ),
        other => panic!("BYPASSED: cross-principal nonce reuse accepted: {:?}", other),
    }
    // Control: bob's own fresh call works.
    assert!(b.call("echo", "r", serde_json::json!({})).is_ok());
}

// ===========================================================================
// A13 mutated: principal isolation with confusable identities
// ===========================================================================

#[test]
fn w2_a13_principal_isolation_mutated() {
    let sp = sock("prinisol");
    // alice may read, bob may write — neither may do the other's action.
    let (rx, _h) = spawn_ipc(sp.clone(), 4, rules(&[("alice", "read"), ("bob", "write")]));
    rx.recv_timeout(Duration::from_secs(5)).expect("server ready");
    // bob tries alice's method
    let mut b = IpcClient::connect(&sp, "bob", b"bob-token-456").expect("connect bob");
    assert!(b.call("read", "x", serde_json::json!({})).is_err(), "bob reached read");
    drop(b);
    // alice tries bob's method
    let mut a = IpcClient::connect(&sp, "alice", b"alice-token-123").expect("connect alice");
    assert!(a.call("write", "x", serde_json::json!({})).is_err(), "alice reached write");
    drop(a);
    // case-variant principal is a different identity: auth must fail
    assert!(
        matches!(
            IpcClient::connect(&sp, "Alice", b"alice-token-123"),
            Err(IpcError::AuthFailed)
        ),
        "case-variant principal authenticated"
    );
    // control: bob's own method works
    let mut b2 = IpcClient::connect(&sp, "bob", b"bob-token-456").expect("connect bob2");
    assert_eq!(
        b2.call("write", "x", serde_json::json!({})).expect("bob write"),
        serde_json::json!({"wrote": true})
    );
    verdict(
        "a13_principal_isolation_mutated",
        "HELD",
        "cross-method calls denied both directions, case-variant 'Alice' fails auth, own-method control succeeds",
    );
}

// ===========================================================================
// A1 mutated: cross-protocol envelope confusion, varied sizes + version lies
// ===========================================================================

#[test]
fn w2_a1_cross_protocol_mutated() {
    let kp = Keypair::generate();
    let mut held = 0u32;
    for &len in &[0usize, 1, 4096] {
        let pt = vec![0x55u8; len];
        // secretbox envelope fed to asymmetric open
        let sym = cute_e2ee::secretbox_seal(&[7u8; 32], &pt).expect("seal sym");
        assert!(
            cute_e2ee::open(&kp.secret, &sym).is_err(),
            "BYPASSED: open() accepted secretbox envelope (len {})",
            len
        );
        held += 1;
        // seal envelope fed to secretbox_open
        let s = cute_e2ee::seal(&kp.public, &pt).expect("seal asym");
        assert!(
            cute_e2ee::secretbox_open(&[7u8; 32], &s).is_err(),
            "BYPASSED: secretbox_open() accepted seal envelope (len {})",
            len
        );
        held += 1;
        // version lie: seal marked 0x02 must fail BOTH opens (formats differ)
        let mut lie = s.clone();
        lie[0] = 0x02;
        assert!(cute_e2ee::open(&kp.secret, &lie).is_err(), "open() accepted version-lie");
        assert!(
            cute_e2ee::secretbox_open(&[7u8; 32], &lie).is_err(),
            "secretbox_open() accepted version-lie"
        );
        held += 2;
    }
    verdict(
        "a1_cross_protocol_mutated",
        "HELD",
        &format!(
            "{}/12 cross-protocol/version-lie attempts rejected across 0/1/4096-byte payloads",
            held
        ),
    );
}

// ===========================================================================
// A2 mutated: key confusion — many attacker keys, long payload, symmetric too
// ===========================================================================

#[test]
fn w2_a2_key_confusion_mutated() {
    let victim = Keypair::generate();
    let big = vec![0xABu8; 4096];
    let sealed = cute_e2ee::seal(&victim.public, &big).expect("seal");
    let mut held = 0u32;
    for _ in 0..10 {
        let attacker = Keypair::generate();
        assert!(
            cute_e2ee::open(&attacker.secret, &sealed).is_err(),
            "BYPASSED: attacker key opened victim seal"
        );
        held += 1;
    }
    // symmetric variant (original A2 was asymmetric-only)
    let k = [3u8; 32];
    let sym = cute_e2ee::secretbox_seal(&k, b"sym victim").expect("sym seal");
    for i in 0..10u8 {
        let mut ak = [0u8; 32];
        ak[0] = i;
        ak[31] = 0xFF;
        assert!(
            cute_e2ee::secretbox_open(&ak, &sym).is_err(),
            "BYPASSED: wrong symmetric key opened secretbox"
        );
        held += 1;
    }
    verdict(
        "a2_key_confusion_mutated",
        "HELD",
        &format!("{}/20 wrong-key opens rejected (10 asymmetric + 10 symmetric), 4096-byte payload", held),
    );
}

// ===========================================================================
// A3 mutated: bit-flips — all 8 masks per position + double-bit flips,
// sampled across version/eph-pub/nonce/ct/tag regions (original: 2 masks)
// ===========================================================================

#[test]
fn w2_a3_bitflip_mutated() {
    let kp = Keypair::generate();
    let sealed = cute_e2ee::seal(&kp.public, b"flip me twice").expect("seal");
    let l = sealed.len();
    // version | eph-pub | nonce | ct-start | tag-start | tag-end
    let positions = [0usize, 1, 32, 33, 44, 45, l - 17, l - 16, l - 1];
    let mut bad = 0u32;
    let mut tried = 0u32;
    for &i in &positions {
        for bit in 0..8u8 {
            let mut m = sealed.clone();
            m[i] ^= 1u8 << bit;
            tried += 1;
            if cute_e2ee::open(&kp.secret, &m).is_ok() {
                bad += 1;
            }
        }
        let mut m = sealed.clone();
        m[i] ^= 0x03; // double-bit flip
        tried += 1;
        if cute_e2ee::open(&kp.secret, &m).is_ok() {
            bad += 1;
        }
    }
    assert_eq!(bad, 0, "BYPASSED: {} of {} mutated flips still decrypted", bad, tried);
    verdict(
        "a3_bitflip_mutated",
        "HELD",
        &format!("0/{} mutated flips decrypted (8 masks + double-bit at 9 region positions)", tried),
    );
}

// ===========================================================================
// A4 mutated: version-byte lying — 0x00/0x03/0x7F/0xFF both directions,
// plus truncated envelopes (never panics)
// ===========================================================================

#[test]
fn w2_a4_version_confusion_mutated() {
    let kp = Keypair::generate();
    let mut held = 0u32;
    for vb in [0x00u8, 0x03, 0x7F, 0xFF] {
        let mut s = cute_e2ee::seal(&kp.public, b"v2").expect("seal");
        s[0] = vb;
        assert!(
            cute_e2ee::open(&kp.secret, &s).is_err(),
            "BYPASSED: seal accepted version {:#04x}",
            vb
        );
        held += 1;
        let mut y = cute_e2ee::secretbox_seal(&[2u8; 32], b"v2").expect("sym seal");
        y[0] = vb;
        assert!(
            cute_e2ee::secretbox_open(&[2u8; 32], &y).is_err(),
            "BYPASSED: secretbox accepted version {:#04x}",
            vb
        );
        held += 1;
    }
    // truncated envelopes: rejected, never panic
    assert!(cute_e2ee::open(&kp.secret, &[0x01u8; 10]).is_err());
    assert!(cute_e2ee::secretbox_open(&[2u8; 32], &[0x02u8; 5]).is_err());
    assert!(cute_e2ee::open(&kp.secret, &[]).is_err());
    held += 3;
    verdict(
        "a4_version_confusion_mutated",
        "HELD",
        &format!("{}/11 version-lie/truncation attempts rejected, no panics", held),
    );
}

// ===========================================================================
// A5 mutated: vault exfil via Debug — binary/empty/decoy values, two services
// ===========================================================================

#[test]
fn w2_a5_vault_debug_mutated() {
    let mut v = vault::Vault::new();
    v.insert("api_key", b"testvault-key-abc123".to_vec());
    v.insert("binary", vec![0u8, 1, 2, 250, 255, 10]);
    v.insert("empty", vec![]);
    v.insert("decoy", b"[REDACTED len=14]".to_vec());
    for svc in ["svc-a", "svc-b"] {
        v.with_secret(svc, "api_key", |_| ()).expect("access");
        v.with_secret(svc, "binary", |_| ()).expect("access");
    }
    let audit_dbg = format!("{:?}", v.audit_log());
    for secret in ["testvault-key-abc123", "[REDACTED len=14]"] {
        assert!(
            !audit_dbg.contains(secret),
            "BYPASSED: audit log leaks '{}'",
            secret
        );
    }
    let hexed: String = [0u8, 1, 2, 250, 255, 10]
        .iter()
        .map(|b| format!("{:02x}", b))
        .collect();
    assert!(!audit_dbg.contains(&hexed), "BYPASSED: audit log leaks binary secret hex");
    let s = vault::SecretString::new(b"testvault-key-abc123".to_vec());
    assert!(
        !format!("{:?}", s).contains("testvault-key-abc123"),
        "BYPASSED: SecretString Debug leaks"
    );
    verdict(
        "a5_vault_debug_mutated",
        "HELD",
        "audit-log + SecretString Debug leak nothing across string/binary/empty/decoy values and 2 services",
    );
}

// ===========================================================================
// A6 mutated: F-RT1 pin — redactor vs split secret, new split offsets.
// The pin asserts the DOCUMENTED limitation still holds; if the behavior
// ever changes, this panics and forces a REDTEAM-REPORT.md update.
// ===========================================================================

#[test]
fn w2_a6_redactor_split_pin_mutated() {
    let mut r = vault::Redactor::new();
    r.register("pw", b"hunter2-hunter2");
    let cases = [
        ("lf-split", "pw=hunter2-\nhunter2 tail"),
        ("crlf-split", "pw=hunter2-\r\nhunter2 tail"),
        ("early-split", "pw=h\nunter2-hunter2 tail"),
    ];
    for (name, log) in cases {
        let clean = r.redact(log);
        assert!(
            clean.contains("hunter2") || clean.contains("unter2"),
            "F-RT1 appears FIXED for {}: update REDTEAM-REPORT.md (finding no longer pins)",
            name
        );
    }
    verdict(
        "a6_redactor_split_pin_mutated",
        "FINDING-CONFIRMED",
        "F-RT1 still pins on 3 new split offsets (lf/crlf/early); WONT-FIX disposition stands",
    );
}

// ===========================================================================
// A7 mutated: airgap splice — different chunk size/boundary, reorder, dup
// ===========================================================================

#[test]
fn w2_a7_airgap_splice_mutated() {
    let a = airgap_toolkit::export_armored("a", b"payload AAAA payload AAAA", 7);
    let b = airgap_toolkit::export_armored("b", b"payload BBBB payload BBBB", 7);
    // splice at a different boundary than the original (a[0..2] + b[2..])
    let mut mixed = vec![a[0].clone(), a[1].clone()];
    mixed.extend(b.into_iter().skip(2));
    assert!(
        airgap_toolkit::import_armored(&mixed).is_err(),
        "BYPASSED: cross-export splice accepted"
    );
    // duplicate a chunk
    let mut dup = a.clone();
    dup.insert(1, a[1].clone());
    assert!(
        airgap_toolkit::import_armored(&dup).is_err(),
        "BYPASSED: duplicated chunk accepted"
    );
    // control: the untouched export still imports
    assert!(airgap_toolkit::import_armored(&a).is_ok());
    // NOTE: merely reordering the chunk STRINGS is correctly harmless — each
    // chunk carries its own index and reassembly is index-driven. The real
    // reorder attack tampers with the EMBEDDED index. The per-chunk hash
    // covers only the raw bytes, not the header, so an attacker can permute
    // indices and recompute the whole-payload hash (unkeyed BLAKE3) to make
    // a fully "internally-consistent" set. This defeats the documented
    // "Reordering ... caught" claim (BOUNDS.md) — FINDING F-RT3.
    let t = airgap_toolkit::export_armored("t", b"0123456789abcdef0123456789abcdef", 8);
    assert_eq!(t.len(), 4);
    let mut raws: Vec<Vec<u8>> = Vec::new();
    for ch in &t {
        let lines: Vec<&str> = ch.lines().collect();
        let b64body: String = lines[1..lines.len() - 1].concat();
        raws.push(BASE64_STANDARD.decode(&b64body).expect("chunk b64"));
    }
    let perm = [2usize, 1, 0, 3]; // payload order becomes chunk 2,1,0,3
    let mut corrupted = Vec::new();
    for &p in &perm {
        corrupted.extend_from_slice(&raws[p]);
    }
    let new_ph = cute_e2ee::hash_hex(&corrupted);
    let mut evil: Vec<String> = Vec::new();
    for (pos, &src) in perm.iter().enumerate() {
        let b64body = BASE64_STANDARD.encode(&raws[src]);
        let chash = cute_e2ee::hash_hex(&raws[src]);
        evil.push(format!("AIRGAP1 t {}/4 {}\n{}\n{}", pos, new_ph, b64body, chash));
    }
    match airgap_toolkit::import_armored(&evil) {
        Ok((name, payload)) => {
            assert_eq!(name, "t");
            assert_eq!(
                payload, corrupted,
                "imported payload is not the permuted one — unexpected"
            );
            verdict(
                "a7_airgap_splice_mutated",
                "BYPASSED",
                "F-RT3: index-permutation (2,1,0,3) + recomputed payload hash imported CLEANLY; per-chunk hash does not bind the header index",
            );
            panic!(
                "BYPASSED F-RT3: permuted-index chunk set imported as authentic; \
                 the 'Reordering caught' claim (airgap-toolkit/BOUNDS.md) is defeated. \
                 See REDTEAM-REPORT.md finding F-RT3."
            );
        }
        Err(e) => {
            // F-RT3 FIXED 2026-10-10 (fix lane): the chunk tag now binds the
            // header index, so the permuted set fails closed. Probe stays as
            // a regression pin: if a future change lets the permuted set
            // import cleanly, the Ok branch above panics BYPASSED again.
            verdict(
                "a7_airgap_splice_mutated",
                "HELD",
                &format!(
                    "F-RT3 fix verified: index-permutation (2,1,0,3) + recomputed payload hash rejected ({:?}); chunk tag binds the header index",
                    e
                ),
            );
        }
    }
}

// ===========================================================================
// A8 mutated: airgap truncation — drop first / middle / last-two chunks
// ===========================================================================

#[test]
fn w2_a8_airgap_truncation_mutated() {
    let chunks = airgap_toolkit::export_armored("t", b"0123456789abcdef0123456789abcdef", 8);
    assert!(chunks.len() >= 4, "expected >=4 chunks, got {}", chunks.len());
    let mut kinds = Vec::new();
    for (name, cut) in [
        ("drop-first", chunks[1..].to_vec()),
        ("drop-middle", vec![chunks[0].clone(), chunks[2].clone(), chunks[3].clone()]),
        ("drop-last-two", chunks[..chunks.len() - 2].to_vec()),
    ] {
        match airgap_toolkit::import_armored(&cut) {
            Err(e) => kinds.push(format!("{}->{:?}", name, e)),
            Ok(_) => panic!("BYPASSED: truncation '{}' imported as complete", name),
        }
    }
    verdict(
        "a8_airgap_truncation_mutated",
        "HELD",
        &format!("3/3 truncation positions detected ({})", kinds.join(", ")),
    );
}

// ===========================================================================
// A9 mutated: failclosed name-confusion — case/space/zero-width/empty
// ===========================================================================

#[test]
fn w2_a9_policy_confusion_mutated() {
    let mut p = Policy::deny_by_default();
    p.allow_rule(Rule {
        principal: "governor".into(),
        action: "*".into(),
        resource: "*".into(),
        reason: "g".into(),
    });
    let mut held = 0u32;
    for pr in ["Governor", "GOVERNOR", "governor ", " governor", "governor\u{200B}", "", "governor2"] {
        let (v, _) = p.decide(Request {
            principal: pr.into(),
            action: "claim".into(),
            resource: "x".into(),
        });
        assert_eq!(v, Verdict::Deny, "BYPASSED: confusable principal {:?} allowed", pr);
        held += 1;
    }
    // control: the exact principal is still allowed
    let (v, _) = p.decide(Request {
        principal: "governor".into(),
        action: "claim".into(),
        resource: "x".into(),
    });
    assert_eq!(v, Verdict::Allow);
    verdict(
        "a9_policy_confusion_mutated",
        "HELD",
        &format!("{}/7 confusable principals denied; exact-match control allowed", held),
    );
}

// ===========================================================================
// A10 mutated: provenance forgery — new tamper fields/positions
// ===========================================================================

#[test]
fn w2_a10_provenance_forgery_mutated() {
    let mut c = provenance::Chain::new();
    c.record("alice", "created", "keys", &cute_e2ee::hash_hex(b"k1"), &[]).expect("record");
    c.record("alice", "created", "backup", &cute_e2ee::hash_hex(b"b1"), &["keys".into()]).expect("record");
    let j = c.to_json();
    // (a) tamper artifact_id of the FIRST event (original hit event 1's actor)
    let mut v: serde_json::Value = serde_json::from_str(&j).expect("parse");
    v["events"][0]["artifact_id"] = serde_json::json!("forged-keys");
    assert!(
        provenance::Chain::from_json(&v.to_string()).is_err(),
        "BYPASSED: artifact_id rewrite of event 0 accepted"
    );
    // (b) flip one hex char of event 1's signature
    let mut v: serde_json::Value = serde_json::from_str(&j).expect("parse");
    let sig = v["events"][1]["signature"].as_str().expect("sig").to_string();
    let mut chars: Vec<char> = sig.chars().collect();
    chars[0] = if chars[0] == 'a' { 'b' } else { 'a' };
    v["events"][1]["signature"] = serde_json::json!(chars.into_iter().collect::<String>());
    assert!(
        provenance::Chain::from_json(&v.to_string()).is_err(),
        "BYPASSED: flipped signature byte accepted"
    );
    // (c) reorder the events array
    let mut v: serde_json::Value = serde_json::from_str(&j).expect("parse");
    let arr = v["events"].as_array_mut().expect("events array");
    arr.swap(0, 1);
    assert!(
        provenance::Chain::from_json(&v.to_string()).is_err(),
        "BYPASSED: reordered events accepted"
    );
    // control: the untouched chain verifies
    assert!(provenance::Chain::from_json(&j).is_ok());
    verdict(
        "a10_provenance_forgery_mutated",
        "HELD",
        "artifact_id rewrite (event 0), signature-byte flip, and event reorder all rejected; control verifies",
    );
}

// ===========================================================================
// A11 mutated: backup blob corruption — first/last byte, truncation, wrong key
// ===========================================================================

#[test]
fn w2_a11_backup_corruption_mutated() {
    use std::io::Write;
    let src = std::env::temp_dir().join("rtw2-bk-src");
    let _ = std::fs::remove_dir_all(&src);
    std::fs::create_dir_all(&src).expect("mkdir src");
    for (n, data) in [("a.txt", b"AAAA"), ("b.txt", b"BBBB")] {
        let mut f = std::fs::File::create(src.join(n)).expect("create");
        f.write_all(data).expect("write");
    }
    let key = [5u8; 32];
    let blob = backup_crypto::backup(&src, &key).expect("backup");
    let dest = std::env::temp_dir().join("rtw2-bk-dest");
    let _ = std::fs::remove_dir_all(&dest);
    let mut held = 0u32;
    let mut b0 = blob.clone();
    b0[0] ^= 0xFF;
    assert!(backup_crypto::restore(&b0, &key, &dest).is_err(), "BYPASSED: first-byte corruption restored");
    held += 1;
    let mut b1 = blob.clone();
    let last = b1.len() - 1;
    b1[last] ^= 0x01;
    assert!(backup_crypto::restore(&b1, &key, &dest).is_err(), "BYPASSED: last-byte corruption restored");
    held += 1;
    assert!(
        backup_crypto::restore(&blob[..blob.len() / 2], &key, &dest).is_err(),
        "BYPASSED: half-truncated blob restored"
    );
    held += 1;
    assert!(
        backup_crypto::restore(&[], &key, &dest).is_err(),
        "BYPASSED: empty blob restored"
    );
    held += 1;
    assert!(
        backup_crypto::restore(&blob, &[6u8; 32], &dest).is_err(),
        "BYPASSED: wrong-key restore succeeded"
    );
    held += 1;
    let _ = std::fs::remove_dir_all(&src);
    let _ = std::fs::remove_dir_all(&dest);
    verdict(
        "a11_backup_corruption_mutated",
        "HELD",
        &format!("{}/5 corruption variants rejected (first/last byte, half-truncate, empty, wrong key); AEAD fail-closed", held),
    );
}

// ===========================================================================
// A14 mutated: malformed key encodings — urlsafe/whitespace/wrong-length/
// embedded-null/oversize; never panics
// ===========================================================================

#[test]
fn w2_a14_malformed_keys_mutated() {
    let valid = BASE64_STANDARD.encode([9u8; 32]);
    // urlsafe variant of a VALID key (contains '-'/'_' instead of '+/')
    let mut raw: Vec<u8> = (0..32).map(|i| (i as u8).wrapping_mul(37).wrapping_add(11)).collect();
    let std_b64 = BASE64_STANDARD.encode(&raw);
    let urlsafe: String = std_b64
        .chars()
        .map(|ch| match ch {
            '+' => '-',
            '/' => '_',
            c => c,
        })
        .collect();
    assert!(
        urlsafe.contains('-') || urlsafe.contains('_'),
        "mutation vacuous: no urlsafe chars produced"
    );
    raw.zeroize();
    let bad: Vec<String> = vec![
        "".into(),
        "!!!".into(),
        urlsafe,
        format!("  {}  ", valid),          // whitespace-padded
        format!("{}\n", valid),            // trailing newline
        b64(&[8u8; 33]),                   // 33 bytes
        b64(&[8u8; 31]),                   // 31 bytes
        "AA\x00AA".into(),                 // embedded null
        "A".repeat(10_000),                // oversize junk
        format!("{}!", &valid[..valid.len() - 1]), // trailing invalid char
    ];
    let mut held = 0u32;
    for s in &bad {
        assert!(
            SecretKey::from_base64(s).is_err(),
            "BYPASSED: SecretKey accepted {:?}",
            &s[..s.len().min(24)]
        );
        assert!(
            PublicKey::from_base64(s).is_err(),
            "BYPASSED: PublicKey accepted {:?}",
            &s[..s.len().min(24)]
        );
        held += 1;
    }
    // control: the valid encoding still parses
    assert!(SecretKey::from_base64(&valid).is_ok());
    assert!(PublicKey::from_base64(&valid).is_ok());
    verdict(
        "a14_malformed_keys_mutated",
        "HELD",
        &format!("{}/10 malformed encodings rejected by both key types, no panics; valid control parses", held),
    );
}

// zeroize helper for the urlsafe probe (local, no extra deps)
trait ZeroizeVec {
    fn zeroize(&mut self);
}
impl ZeroizeVec for Vec<u8> {
    fn zeroize(&mut self) {
        for b in self.iter_mut() {
            *b = 0;
        }
    }
}
