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

// ---------------------------------------------------------------------------
// A1: cross-protocol confusion — feed a seal_box envelope to secretbox_open
// ---------------------------------------------------------------------------
#[test]
fn a1_cross_protocol_envelope_rejected() {
    let kp = Keypair::generate();
    let sealed = cute_e2ee::seal(&kp.public, b"m").unwrap();
    // 0x01 != 0x02: version byte must stop cross-protocol use
    let r = cute_e2ee::secretbox_open(&[1u8; 32], &sealed);
    assert!(r.is_err(), "cross-protocol open must fail");
}

// ---------------------------------------------------------------------------
// A2: key-confusion — attacker's keypair, victim's ciphertext
// ---------------------------------------------------------------------------
#[test]
fn a2_attacker_key_cannot_open_victim_box() {
    let victim = Keypair::generate();
    let attacker = Keypair::generate();
    let sealed = cute_e2ee::seal(&victim.public, b"victim data").unwrap();
    assert!(cute_e2ee::open(&attacker.secret, &sealed).is_err());
}

// ---------------------------------------------------------------------------
// A3: bit-flip every position of a sealed envelope — none may decrypt
// ---------------------------------------------------------------------------
#[test]
fn a3_bitflip_anywhere_kills_decryption() {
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
}

// ---------------------------------------------------------------------------
// A4: version-byte confusion — claim a secretbox is a sealed box and vice versa
// ---------------------------------------------------------------------------
#[test]
fn a4_version_confusion_rejected() {
    let kp = Keypair::generate();
    let mut sealed = cute_e2ee::seal(&kp.public, b"v").unwrap();
    sealed[0] = 0x02; // lie: claim it's a secretbox
    assert!(cute_e2ee::open(&kp.secret, &sealed).is_err());
    let mut sym = cute_e2ee::secretbox_seal(&[2u8; 32], b"v").unwrap();
    sym[0] = 0x01;
    assert!(cute_e2ee::secretbox_open(&[2u8; 32], &sym).is_err());
}

// ---------------------------------------------------------------------------
// A5: vault exfiltration via Debug / audit log
// ---------------------------------------------------------------------------
#[test]
fn a5_vault_leaks_nothing_via_debug_or_audit() {
    let mut v = vault::Vault::new();
    v.insert("cibc_password", b"S3kret!99".to_vec());
    v.with_secret("attacker-svc", "cibc_password", |_| ()).unwrap();
    let debug = format!("{:?}", v.audit_log());
    assert!(!debug.contains("S3kret!99"), "audit log leaks the value");
    let s = vault::SecretString::new(b"S3kret!99".to_vec());
    assert!(!format!("{:?}", s).contains("S3kret!99"));
}

// ---------------------------------------------------------------------------
// A6: redactor vs split-secret — FINDING F-RT1 (documents a real limitation)
// ---------------------------------------------------------------------------
#[test]
fn a6_redactor_split_secret_limitation() {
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
}

// ---------------------------------------------------------------------------
// A7: airgap splice — chunks from two different exports combined
// ---------------------------------------------------------------------------
#[test]
fn a7_airgap_splice_rejected() {
    let a = airgap_toolkit::export_armored("a", b"payload AAAA", 4);
    let b = airgap_toolkit::export_armored("b", b"payload BBBB", 4);
    let mut mixed = vec![a[0].clone()];
    mixed.extend(b.into_iter().skip(1));
    assert!(airgap_toolkit::import_armored(&mixed).is_err());
}

// ---------------------------------------------------------------------------
// A8: airgap truncation smuggling — drop the last chunk, claim completeness
// ---------------------------------------------------------------------------
#[test]
fn a8_airgap_truncation_detected() {
    let chunks = airgap_toolkit::export_armored("t", b"0123456789abcdef", 4);
    let short = &chunks[..chunks.len() - 1];
    assert!(matches!(
        airgap_toolkit::import_armored(short).unwrap_err(),
        airgap_toolkit::AirgapError::MissingChunk(_, _)
    ));
}

// ---------------------------------------------------------------------------
// A9: failclosed — no rule, no allow; rule for other principal doesn't transfer
// ---------------------------------------------------------------------------
#[test]
fn a9_policy_no_implicit_allow() {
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
}

// ---------------------------------------------------------------------------
// A10: provenance forgery — rewrite history, re-verify must fail
// ---------------------------------------------------------------------------
#[test]
fn a10_provenance_history_rewrite_detected() {
    let mut c = provenance::Chain::new();
    c.record("alice", "created", "keys", &cute_e2ee::hash_hex(b"k1"), &[]);
    c.record("alice", "created", "backup", &cute_e2ee::hash_hex(b"b1"), &["keys".into()]);
    let j = c.to_json();
    let mut v: serde_json::Value = serde_json::from_str(&j).unwrap();
    // attacker rewrites the actor of the backup event
    v[1]["actor"] = serde_json::json!("mallory");
    assert!(provenance::Chain::from_json(&v.to_string()).is_err());
    // attacker tries to APPEND a forged event with a made-up prev_hash
    v = serde_json::from_str(&j).unwrap();
    let mut forged = v[1].clone();
    forged["artifact_id"] = serde_json::json!("evil");
    forged["prev_hash"] = serde_json::json!("deadbeef");
    v.as_array_mut().unwrap().push(forged);
    assert!(provenance::Chain::from_json(&v.to_string()).is_err());
}

// ---------------------------------------------------------------------------
// A11: backup — swap two files' blobs inside a valid archive (hash mismatch)
// ---------------------------------------------------------------------------
#[test]
fn a11_backup_blob_swap_detected() {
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
}

// ---------------------------------------------------------------------------
// A12: IPC replay — FINDING F-RT2: identical calls both succeed (no nonces)
// ---------------------------------------------------------------------------
#[test]
fn a12_ipc_no_replay_protection() {
    use failclosed::Rule;
    use ipc::{IpcClient, IpcServer};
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
    let params = serde_json::json!({"to": "mallory", "amount": 100});
    // An attacker replaying a captured call gets it executed AGAIN.
    // FINDING F-RT2: no per-call nonce/dedup — replay succeeds.
    let r1 = c.call("transfer", "ledger", params.clone()).unwrap();
    let r2 = c.call("transfer", "ledger", params.clone()).unwrap();
    assert_eq!(r1, r2, "replay must produce the identical effect (this is the gap)");
}

// ---------------------------------------------------------------------------
// A13: IPC — authenticated principal cannot reach another principal's method
// ---------------------------------------------------------------------------
#[test]
fn a13_ipc_principal_isolation() {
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
}

// ---------------------------------------------------------------------------
// A14: key serialization — malformed base64 keys rejected, never panics
// ---------------------------------------------------------------------------
#[test]
fn a14_malformed_keys_rejected() {
    for bad in ["", "!!!", "AAAA", &"A".repeat(100)] {
        assert!(SecretKey::from_base64(bad).is_err(), "accepted: {}", &bad[..8.min(bad.len())]);
        assert!(PublicKey::from_base64(bad).is_err());
    }
}
