//! sec-014 Security red-team: full adversarial campaign.
//!
//! Attacker model: reads all source, tampers any bytes on wire/disk, runs
//! arbitrary local processes as another user, holds one stolen device.
//! NOT assumed: breaking X25519/ChaCha20-Poly1305/BLAKE3.
//!
//! Each test is one attack. If the defense holds, the test asserts the safe
//! outcome. If the attack SUCCEEDS, the test documents it as a FINDING
//! (F-RTnn, see REDTEAM-REPORT.md) — a failing defense is evidence, and the
//! test pins the gap so it can't silently regress into "we're fine".

use cute_e2ee::{Keypair, PublicKey, SecretKey};

pub mod organelle;

// ---------------------------------------------------------------------------
// A1: cross-protocol confusion — feed a seal_box envelope to secretbox_open
// ---------------------------------------------------------------------------
pub(crate) fn a1_cross_protocol_envelope_rejected_attack() -> Result<(), String> {
    // Attack body preserved verbatim from the original #[test]; panics
    // (failed assertions) become Err so the organelle can report them.
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
    let kp = Keypair::generate();
    let sealed = cute_e2ee::seal(&kp.public, b"m").unwrap();
    // 0x01 != 0x02: version byte must stop cross-protocol use
    let r = cute_e2ee::secretbox_open(&[1u8; 32], &sealed);
    assert!(r.is_err(), "cross-protocol open must fail");
    }))
    .map_err(|_| format!("attack a1_cross_protocol_envelope_rejected failed its assertions"))
}

#[test]
fn a1_cross_protocol_envelope_rejected() {
    a1_cross_protocol_envelope_rejected_attack().expect("attack must hold");
}

// ---------------------------------------------------------------------------
// A2: key-confusion — attacker's keypair, victim's ciphertext
// ---------------------------------------------------------------------------
pub(crate) fn a2_attacker_key_cannot_open_victim_box_attack() -> Result<(), String> {
    // Attack body preserved verbatim from the original #[test]; panics
    // (failed assertions) become Err so the organelle can report them.
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
    let victim = Keypair::generate();
    let attacker = Keypair::generate();
    let sealed = cute_e2ee::seal(&victim.public, b"victim data").unwrap();
    assert!(cute_e2ee::open(&attacker.secret, &sealed).is_err());
    }))
    .map_err(|_| format!("attack a2_attacker_key_cannot_open_victim_box failed its assertions"))
}

#[test]
fn a2_attacker_key_cannot_open_victim_box() {
    a2_attacker_key_cannot_open_victim_box_attack().expect("attack must hold");
}

// ---------------------------------------------------------------------------
// A3: bit-flip every position of a sealed envelope — none may decrypt
// ---------------------------------------------------------------------------
pub(crate) fn a3_bitflip_anywhere_kills_decryption_attack() -> Result<(), String> {
    // Attack body preserved verbatim from the original #[test]; panics
    // (failed assertions) become Err so the organelle can report them.
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
    let kp = Keypair::generate();
    let sealed = cute_e2ee::seal(&kp.public, b"flip me").unwrap();
    let mut bad_count = 0;
    for i in 0..sealed.len() {
        for bit in [0x01u8, 0x80] {
            let mut m = sealed.clone();
            m[i] ^= bit;
            if cute_e2ee::open(&kp.secret, &m).is_ok() {
                bad_count += 1;
            }
        }
    }
    assert_eq!(bad_count, 0, "some bit-flip still decrypted!");
    }))
    .map_err(|_| format!("attack a3_bitflip_anywhere_kills_decryption failed its assertions"))
}

#[test]
fn a3_bitflip_anywhere_kills_decryption() {
    a3_bitflip_anywhere_kills_decryption_attack().expect("attack must hold");
}

// ---------------------------------------------------------------------------
// A4: version-byte confusion — claim a secretbox is a sealed box and vice versa
// ---------------------------------------------------------------------------
pub(crate) fn a4_version_confusion_rejected_attack() -> Result<(), String> {
    // Attack body preserved verbatim from the original #[test]; panics
    // (failed assertions) become Err so the organelle can report them.
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
    let kp = Keypair::generate();
    let mut sealed = cute_e2ee::seal(&kp.public, b"v").unwrap();
    sealed[0] = 0x02; // lie: claim it's a secretbox
    assert!(cute_e2ee::open(&kp.secret, &sealed).is_err());
    let mut sym = cute_e2ee::secretbox_seal(&[2u8; 32], b"v").unwrap();
    sym[0] = 0x01;
    assert!(cute_e2ee::secretbox_open(&[2u8; 32], &sym).is_err());
    }))
    .map_err(|_| format!("attack a4_version_confusion_rejected failed its assertions"))
}

#[test]
fn a4_version_confusion_rejected() {
    a4_version_confusion_rejected_attack().expect("attack must hold");
}

// ---------------------------------------------------------------------------
// A5: vault exfiltration via Debug / audit log
// ---------------------------------------------------------------------------
pub(crate) fn a5_vault_leaks_nothing_via_debug_or_audit_attack() -> Result<(), String> {
    // Attack body preserved verbatim from the original #[test]; panics
    // (failed assertions) become Err so the organelle can report them.
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
    let mut v = vault::Vault::new();
    v.insert("cibc_password", b"S3kret!99".to_vec());
    v.with_secret("attacker-svc", "cibc_password", |_| ()).unwrap();
    let debug = format!("{:?}", v.audit_log());
    assert!(!debug.contains("S3kret!99"), "audit log leaks the value");
    let s = vault::SecretString::new(b"S3kret!99".to_vec());
    assert!(!format!("{:?}", s).contains("S3kret!99"));
    }))
    .map_err(|_| format!("attack a5_vault_leaks_nothing_via_debug_or_audit failed its assertions"))
}

#[test]
fn a5_vault_leaks_nothing_via_debug_or_audit() {
    a5_vault_leaks_nothing_via_debug_or_audit_attack().expect("attack must hold");
}

// ---------------------------------------------------------------------------
// A6: redactor vs split-secret — FINDING F-RT1 (documents a real limitation)
// ---------------------------------------------------------------------------
pub(crate) fn a6_redactor_split_secret_limitation_attack() -> Result<(), String> {
    // Attack body preserved verbatim from the original #[test]; panics
    // (failed assertions) become Err so the organelle can report them.
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
    // The redactor matches whole values. A secret split across a log line
    // boundary ("S3k" + "ret!99") is NOT scrubbed. This is a documented
    // limitation, not a silent hole: the test pins the behavior.
    let mut r = vault::Redactor::new();
    r.register("pw", b"S3kret!99");
    let log = "pw=S3k\nret!99 continued";
    let clean = r.redact(log);
    // FINDING F-RT1: split values evade redaction.
    assert!(
        clean.contains("S3k") || clean.contains("ret!99"),
        "if this ever gets scrubbed, F-RT1 is fixed — update the report"
    );
    }))
    .map_err(|_| format!("attack a6_redactor_split_secret_limitation failed its assertions"))
}

#[test]
fn a6_redactor_split_secret_limitation() {
    a6_redactor_split_secret_limitation_attack().expect("attack must hold");
}

// ---------------------------------------------------------------------------
// A7: airgap splice — chunks from two different exports combined
// ---------------------------------------------------------------------------
pub(crate) fn a7_airgap_splice_rejected_attack() -> Result<(), String> {
    // Attack body preserved verbatim from the original #[test]; panics
    // (failed assertions) become Err so the organelle can report them.
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
    let a = airgap_toolkit::export_armored("a", b"payload AAAA", 4);
    let b = airgap_toolkit::export_armored("b", b"payload BBBB", 4);
    let mut mixed = vec![a[0].clone()];
    mixed.extend(b.into_iter().skip(1));
    assert!(airgap_toolkit::import_armored(&mixed).is_err());
    }))
    .map_err(|_| format!("attack a7_airgap_splice_rejected failed its assertions"))
}

#[test]
fn a7_airgap_splice_rejected() {
    a7_airgap_splice_rejected_attack().expect("attack must hold");
}

// ---------------------------------------------------------------------------
// A8: airgap truncation smuggling — drop the last chunk, claim completeness
// ---------------------------------------------------------------------------
pub(crate) fn a8_airgap_truncation_detected_attack() -> Result<(), String> {
    // Attack body preserved verbatim from the original #[test]; panics
    // (failed assertions) become Err so the organelle can report them.
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
    let chunks = airgap_toolkit::export_armored("t", b"0123456789abcdef", 4);
    let short = &chunks[..chunks.len() - 1];
    assert!(matches!(
        airgap_toolkit::import_armored(short).unwrap_err(),
        airgap_toolkit::AirgapError::MissingChunk(_, _)
    ));
    }))
    .map_err(|_| format!("attack a8_airgap_truncation_detected failed its assertions"))
}

#[test]
fn a8_airgap_truncation_detected() {
    a8_airgap_truncation_detected_attack().expect("attack must hold");
}

// ---------------------------------------------------------------------------
// A9: failclosed — no rule, no allow; rule for other principal doesn't transfer
// ---------------------------------------------------------------------------
pub(crate) fn a9_policy_no_implicit_allow_attack() -> Result<(), String> {
    // Attack body preserved verbatim from the original #[test]; panics
    // (failed assertions) become Err so the organelle can report them.
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
    use failclosed::{Policy, Request, Rule, Verdict};
    let mut p = Policy::deny_by_default();
    p.allow_rule(Rule {
        principal: "governor".into(),
        action: "*".into(),
        resource: "*".into(),
        reason: "gov".into(),
    });
    let (v, _) = p.decide(Request {
        principal: "governor2".into(),
        action: "claim".into(),
        resource: "x".into(),
    });
    assert_eq!(v, Verdict::Deny, "similar name must not inherit");
    let (v, _) = p.decide(Request {
        principal: "governor".into(),
        action: "claim".into(),
        resource: "x".into(),
    });
    assert_eq!(v, Verdict::Allow);
    }))
    .map_err(|_| format!("attack a9_policy_no_implicit_allow failed its assertions"))
}

#[test]
fn a9_policy_no_implicit_allow() {
    a9_policy_no_implicit_allow_attack().expect("attack must hold");
}

// ---------------------------------------------------------------------------
// A10: provenance forgery — rewrite history, re-verify must fail
// ---------------------------------------------------------------------------
pub(crate) fn a10_provenance_history_rewrite_detected_attack() -> Result<(), String> {
    // Attack body preserved verbatim from the original #[test]; panics
    // (failed assertions) become Err so the organelle can report them.
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
    let mut c = provenance::Chain::new();
    c.record("alice", "created", "keys", &cute_e2ee::hash_hex(b"k1"), &[]).unwrap();
    c.record("alice", "created", "backup", &cute_e2ee::hash_hex(b"b1"), &["keys".into()]).unwrap();
    let j = c.to_json();
    let mut v: serde_json::Value = serde_json::from_str(&j).unwrap();
    // attacker rewrites the actor of the backup event
    v["events"][1]["actor"] = serde_json::json!("mallory");
    assert!(provenance::Chain::from_json(&v.to_string()).is_err());
    // attacker tries to APPEND a forged event with a made-up prev_hash
    v = serde_json::from_str(&j).unwrap();
    let mut forged = v["events"][1].clone();
    forged["artifact_id"] = serde_json::json!("evil");
    forged["prev_hash"] = serde_json::json!("deadbeef");
    v["events"].as_array_mut().unwrap().push(forged);
    assert!(provenance::Chain::from_json(&v.to_string()).is_err());
    // attacker swaps in a forged verifying key (key-substitution attack):
    // events signed by the real key no longer verify under the attacker's key.
    v = serde_json::from_str(&j).unwrap();
    v["verifying_key"] = serde_json::json!("00".repeat(32));
    assert!(provenance::Chain::from_json(&v.to_string()).is_err());
    }))
    .map_err(|_| format!("attack a10_provenance_history_rewrite_detected failed its assertions"))
}

#[test]
fn a10_provenance_history_rewrite_detected() {
    a10_provenance_history_rewrite_detected_attack().expect("attack must hold");
}

// ---------------------------------------------------------------------------
// A11: backup — swap two files' blobs inside a valid archive (hash mismatch)
// ---------------------------------------------------------------------------
pub(crate) fn a11_backup_blob_swap_detected_attack() -> Result<(), String> {
    // Attack body preserved verbatim from the original #[test]; panics
    // (failed assertions) become Err so the organelle can report them.
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
    use std::io::Write;
    let src = std::env::temp_dir().join("rt-bk-src");
    let _ = std::fs::remove_dir_all(&src);
    std::fs::create_dir_all(&src).unwrap();
    for (n, data) in [("a.txt", b"AAAA"), ("b.txt", b"BBBB")] {
        let mut f = std::fs::File::create(src.join(n)).unwrap();
        f.write_all(data).unwrap();
    }
    let key = [5u8; 32];
    let blob = backup_crypto::backup(&src, &key).unwrap();
    // decrypt not possible without key; instead corrupt the sealed blob
    let mut bad = blob.clone();
    let mid = bad.len() / 2;
    bad[mid] ^= 0xFF;
    let dest = std::env::temp_dir().join("rt-bk-dest");
    let _ = std::fs::remove_dir_all(&dest);
    assert!(backup_crypto::restore(&bad, &key, &dest).is_err());
    let _ = std::fs::remove_dir_all(&src);
    }))
    .map_err(|_| format!("attack a11_backup_blob_swap_detected failed its assertions"))
}

#[test]
fn a11_backup_blob_swap_detected() {
    a11_backup_blob_swap_detected_attack().expect("attack must hold");
}

// ---------------------------------------------------------------------------
// A12: IPC replay — F-RT2 FIXED (instance-only, R-1).
// The fix: per-call 16-byte nonce + server-side dedup window (NONCE_WINDOW).
// This attack resends the EXACT captured frame bytes; the server must reject
// the duplicate. Claim scope is instance-only: a dedicated re-attack wave
// with mutated replay strategies (cross-connection, window-eviction, nonce
// truncation) is still required before any class-level claim.
// ---------------------------------------------------------------------------
pub(crate) fn a12_ipc_replay_rejected_attack() -> Result<(), String> {
    // Attack body preserved verbatim from the original #[test]; panics
    // (failed assertions) become Err so the organelle can report them.
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
    use base64::prelude::*;
    use failclosed::Rule;
    use ipc::{Call, IpcClient};
    use std::io::Read;
    use std::sync::mpsc;
    use std::time::Duration;

    let sock = std::env::temp_dir().join("rt-ipc.sock");
    let _ = std::fs::remove_file(&sock);
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let mut srv = ipc::IpcServer::new(&sock);
        srv.add_principal("svc", b"tok".to_vec());
        srv.add_handler("transfer", Box::new(|p| Ok(p.clone())));
        srv.policy_mut().allow_rule(Rule {
            principal: "svc".into(),
            action: "transfer".into(),
            resource: "*".into(),
            reason: "t".into(),
        });
        let l = srv.bind().unwrap();
        tx.send(()).unwrap();
        srv.serve_on(l, 1).unwrap();
    });
    rx.recv_timeout(Duration::from_secs(5)).unwrap();
    let sp = std::env::temp_dir().join("rt-ipc.sock");
    let mut c = IpcClient::connect(&sp, "svc", b"tok").unwrap();
    // Capture the exact bytes of one legitimate call (fixed nonce).
    let mut nb = [0u8; 16];
    std::fs::File::open("/dev/urandom").unwrap().read_exact(&mut nb).unwrap();
    let call = Call {
        method: "transfer".into(),
        resource: "ledger".into(),
        params: serde_json::json!({"to": "mallory", "amount": 100}),
        nonce: BASE64_STANDARD.encode(nb),
    };
    let r1 = c.send_call(&call).unwrap();
    assert_eq!(r1, serde_json::json!({"to": "mallory", "amount": 100}));
    // An attacker replaying the captured frame byte-for-byte must be rejected.
    match c.send_call(&call) {
        Err(ipc::IpcError::ReplayDetected) => {}
        _ => panic!("replay was NOT rejected: F-RT2 fix failed its instance check"),
    }
    // The gate is replay-only: a fresh call with a fresh nonce still executes.
    let r3 = c.call("transfer", "ledger", serde_json::json!({"to": "mallory", "amount": 100})).unwrap();
    assert_eq!(r3, serde_json::json!({"to": "mallory", "amount": 100}));
    }))
    .map_err(|_| format!("attack a12_ipc_replay_rejected failed its assertions"))
}

#[test]
fn a12_ipc_replay_rejected() {
    a12_ipc_replay_rejected_attack().expect("attack must hold");
}

// ---------------------------------------------------------------------------
// A13: IPC — authenticated principal cannot reach another principal's method
// ---------------------------------------------------------------------------
pub(crate) fn a13_ipc_principal_isolation_attack() -> Result<(), String> {
    // Attack body preserved verbatim from the original #[test]; panics
    // (failed assertions) become Err so the organelle can report them.
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
    use failclosed::Rule;
    use ipc::{IpcClient, IpcServer};
    use std::sync::mpsc;
    use std::time::Duration;

    let sock = std::env::temp_dir().join("rt-ipc2.sock");
    let _ = std::fs::remove_file(&sock);
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let mut srv = IpcServer::new(&sock);
        srv.add_principal("alice", b"a-tok".to_vec());
        srv.add_principal("bob", b"b-tok".to_vec());
        srv.add_handler("read", Box::new(|_| Ok(serde_json::json!("secret-data"))));
        srv.policy_mut().allow_rule(Rule {
            principal: "alice".into(),
            action: "read".into(),
            resource: "*".into(),
            reason: "t".into(),
        });
        let l = srv.bind().unwrap();
        tx.send(()).unwrap();
        srv.serve_on(l, 1).unwrap();
    });
    rx.recv_timeout(Duration::from_secs(5)).unwrap();
    let sp = std::env::temp_dir().join("rt-ipc2.sock");
    let mut c = IpcClient::connect(&sp, "bob", b"b-tok").unwrap();
    assert!(c.call("read", "x", serde_json::json!({})).is_err());
    }))
    .map_err(|_| format!("attack a13_ipc_principal_isolation failed its assertions"))
}

#[test]
fn a13_ipc_principal_isolation() {
    a13_ipc_principal_isolation_attack().expect("attack must hold");
}

// ---------------------------------------------------------------------------
// A14: key serialization — malformed base64 keys rejected, never panics
// ---------------------------------------------------------------------------
pub(crate) fn a14_malformed_keys_rejected_attack() -> Result<(), String> {
    // Attack body preserved verbatim from the original #[test]; panics
    // (failed assertions) become Err so the organelle can report them.
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
    for bad in ["", "!!!", "AAAA", &"A".repeat(100)] {
        assert!(SecretKey::from_base64(bad).is_err(), "accepted: {}", &bad[..8.min(bad.len())]);
        assert!(PublicKey::from_base64(bad).is_err());
    }
    }))
    .map_err(|_| format!("attack a14_malformed_keys_rejected failed its assertions"))
}

#[test]
fn a14_malformed_keys_rejected() {
    a14_malformed_keys_rejected_attack().expect("attack must hold");
}
