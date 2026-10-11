//! redteam as an organelle (Tier A native migration).
//!
//! The adversarial campaign (sec-014) as executable ops:
//!   attacks  {}    -> inventory of the 14 attacks (id, title, target, expectation)
//!   attack   {id}  -> run one attack, report held / finding-pinned / regression
//!   campaign {}    -> run all 14 in order, summarize
//!
//! Verdict semantics: each attack body is the SAME function the #[test]
//! suite runs (no duplication). Ok(()) means the pinned behavior reproduced.
//! For Held attacks that means the defense held. For FindingPinned attacks
//! (A6/F-RT1) Ok(()) means the documented gap still reproduces —
//! the organelle reports the finding, it does not re-litigate it. Err(())
//! means behavior CHANGED: a regression-net break that needs human review
//! (either a fix landed — update REDTEAM-REPORT.md — or a defense regressed).
//!
//! SCOPE (R-1): every attack is `scope: "instance-only"` until a dedicated
//! re-attack wave with mutated variants signs off the class. A green
//! campaign is a regression net over known behavior, never a clean bill of
//! health for the attack class.
//!
//! Execution personality: in-process computation; A12 spins a temp unix
//! socket for its IPC fixture (local-socket, temp only). No network, no
//! secrets. Stateless: suspend = no-op, kill = drop in-flight.
//! Resource envelope: 1 cpu, 256 MB, 120 s wall-time (A3 flips every bit).

use organelle_host::{CallContext, HostRef, Organelle, OrganelleError};
use organelle_manifest::{
    Authority, Contract, MutationClass, OrganelleManifest, ReceiptPolicy, Transport, Valence,
    MANIFEST_SCHEMA_VERSION, RECEIPT_ALGORITHM,
};
use serde_json::Value;
use std::sync::Arc;

/// What the campaign expects this attack to do when the world is unchanged.
#[derive(Clone, Copy)]
enum Expectation {
    /// Defense must hold: Ok(()) from the attack body = held.
    Held,
    /// Documented gap: Ok(()) = the gap still reproduces (finding pinned).
    FindingPinned(&'static str, &'static str), // (finding id, severity)
}

struct AttackMeta {
    id: &'static str,
    title: &'static str,
    target: &'static str,
    expectation: Expectation,
    /// R-1: "instance-only" until a dedicated re-attack wave signs the class.
    scope: &'static str,
    run: fn() -> Result<(), String>,
}

fn registry() -> Vec<AttackMeta> {
    vec![
        AttackMeta { id: "a1", title: "cross-protocol envelope confusion", target: "cute-e2ee", expectation: Expectation::Held, scope: "instance-only", run: crate::a1_cross_protocol_envelope_rejected_attack },
        AttackMeta { id: "a2", title: "attacker key vs victim ciphertext", target: "cute-e2ee", expectation: Expectation::Held, scope: "instance-only", run: crate::a2_attacker_key_cannot_open_victim_box_attack },
        AttackMeta { id: "a3", title: "bit-flip every position of envelope", target: "cute-e2ee", expectation: Expectation::Held, scope: "instance-only", run: crate::a3_bitflip_anywhere_kills_decryption_attack },
        AttackMeta { id: "a4", title: "version-byte confusion", target: "cute-e2ee", expectation: Expectation::Held, scope: "instance-only", run: crate::a4_version_confusion_rejected_attack },
        AttackMeta { id: "a5", title: "exfil via Debug / audit log", target: "vault", expectation: Expectation::Held, scope: "instance-only", run: crate::a5_vault_leaks_nothing_via_debug_or_audit_attack },
        AttackMeta { id: "a6", title: "split secret vs redactor", target: "vault", expectation: Expectation::FindingPinned("F-RT1", "Medium"), scope: "instance-only", run: crate::a6_redactor_split_secret_limitation_attack },
        AttackMeta { id: "a7", title: "airgap chunk splice across exports", target: "airgap-toolkit", expectation: Expectation::Held, scope: "instance-only", run: crate::a7_airgap_splice_rejected_attack },
        AttackMeta { id: "a8", title: "airgap truncation", target: "airgap-toolkit", expectation: Expectation::Held, scope: "instance-only", run: crate::a8_airgap_truncation_detected_attack },
        AttackMeta { id: "a9", title: "policy name-confusion / implicit allow", target: "failclosed", expectation: Expectation::Held, scope: "instance-only", run: crate::a9_policy_no_implicit_allow_attack },
        AttackMeta { id: "a10", title: "provenance history rewrite + forged append", target: "provenance", expectation: Expectation::Held, scope: "instance-only", run: crate::a10_provenance_history_rewrite_detected_attack },
        AttackMeta { id: "a11", title: "backup blob swap / corruption", target: "backup-crypto", expectation: Expectation::Held, scope: "instance-only", run: crate::a11_backup_blob_swap_detected_attack },
        AttackMeta { id: "a12", title: "IPC call replay (rejected via per-call nonce)", target: "ipc", expectation: Expectation::Held, scope: "instance-only", run: crate::a12_ipc_replay_rejected_attack },
        AttackMeta { id: "a13", title: "IPC principal isolation", target: "ipc", expectation: Expectation::Held, scope: "instance-only", run: crate::a13_ipc_principal_isolation_attack },
        AttackMeta { id: "a14", title: "malformed key encodings", target: "cute-e2ee", expectation: Expectation::Held, scope: "instance-only", run: crate::a14_malformed_keys_rejected_attack },
    ]
}

fn expectation_json(e: Expectation) -> Value {
    match e {
        Expectation::Held => serde_json::json!({"kind": "held"}),
        Expectation::FindingPinned(id, sev) => {
            serde_json::json!({"kind": "finding-pinned", "finding": id, "severity": sev})
        }
    }
}

fn run_one(m: &AttackMeta) -> Value {
    let reproduced = (m.run)().is_ok();
    let (held, finding, severity) = match (reproduced, m.expectation) {
        (true, Expectation::Held) => (true, None, None),
        (true, Expectation::FindingPinned(id, sev)) => (false, Some(id), Some(sev)),
        (false, _) => (false, None, None), // regression-net break: behavior changed
    };
    let mut o = serde_json::json!({
        "id": m.id,
        "title": m.title,
        "target": m.target,
        "expectation": expectation_json(m.expectation),
        "scope": m.scope,
        "reproduced": reproduced,
        "held": held,
    });
    if let Some(f) = finding {
        o["finding"] = Value::from(f);
        o["severity"] = Value::from(severity.unwrap());
    }
    if !reproduced {
        o["regression"] = Value::from(true);
    }
    o
}

fn manifest() -> OrganelleManifest {
    OrganelleManifest {
        schema_version: MANIFEST_SCHEMA_VERSION.to_string(),
        name: "redteam".to_string(),
        codon: "rt".to_string(),
        version: "0.1.0".to_string(),
        description: "adversarial campaign: 14 executable attacks as organelle ops (organelle)".to_string(),
        contracts: vec![
            Contract {
                op: "attacks".to_string(),
                description: "inventory of the 14 attacks (id, title, target, expectation)".to_string(),
                input_schema: serde_json::json!({"type": "object"}),
                mutation_class: None, // organelle-level ReadOnly
                required_capability: None,
            },
            Contract {
                op: "attack".to_string(),
                description: "run one attack by id; report held / finding-pinned / regression".to_string(),
                input_schema: serde_json::json!({
                    "type": "object",
                    "required": ["id"],
                    "properties": {"id": {"type": "string"}}
                }),
                mutation_class: None,
                required_capability: None,
            },
            Contract {
                op: "campaign".to_string(),
                description: "run all 14 attacks in order; summarize held / pinned / regressions".to_string(),
                input_schema: serde_json::json!({"type": "object"}),
                mutation_class: None,
                required_capability: None,
            },
        ],
        authority: Authority {
            mutation_class: MutationClass::ReadOnly,
            declared_valence: Valence::Proven, // deterministic executable assertions
            required_capability: None,
            granted_capabilities: vec![],
        },
        transports: Transport::all().to_vec(),
        receipt_policy: ReceiptPolicy {
            content_addressed: true,
            algorithm: RECEIPT_ALGORITHM.to_string(),
            chain: true,
        },
    }
}

pub struct RedteamOrganelle {
    manifest: OrganelleManifest,
}

pub fn organelle() -> Arc<dyn Organelle> {
    Arc::new(RedteamOrganelle { manifest: manifest() })
}

impl Organelle for RedteamOrganelle {
    fn manifest(&self) -> OrganelleManifest {
        self.manifest.clone()
    }

    fn handle(
        &self,
        _ctx: &CallContext,
        _host: &dyn HostRef,
        op: &str,
        input: Value,
    ) -> Result<Value, OrganelleError> {
        match op {
            "attacks" => {
                let list: Vec<Value> = registry()
                    .iter()
                    .map(|m| {
                        serde_json::json!({
                            "id": m.id,
                            "title": m.title,
                            "target": m.target,
                            "expectation": expectation_json(m.expectation),
                        })
                    })
                    .collect();
                Ok(serde_json::json!({ "count": list.len(), "attacks": list }))
            }
            "attack" => {
                let id = input
                    .get("id")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| OrganelleError::failed("missing required input: id"))?;
                registry()
                    .iter()
                    .find(|m| m.id == id)
                    .map(run_one)
                    .ok_or_else(|| {
                        OrganelleError::not_found(format!("unknown attack id '{id}'. ids: a1..a14"))
                    })
            }
            "campaign" => {
                let reg = registry();
                let results: Vec<Value> = reg.iter().map(run_one).collect();
                let held = results.iter().filter(|r| r["held"].as_bool().unwrap_or(false)).count();
                let pinned = results
                    .iter()
                    .filter(|r| r.get("finding").is_some())
                    .count();
                let regressions: Vec<&str> = reg
                    .iter()
                    .zip(results.iter())
                    .filter(|(_, r)| !r["reproduced"].as_bool().unwrap_or(false))
                    .map(|(m, _)| m.id)
                    .collect();
                Ok(serde_json::json!({
                    "total": reg.len(),
                    "held": held,
                    "findings_pinned": pinned,
                    "regressions": regressions,
                    "regression_count": regressions.len(),
                    "results": results,
                }))
            }
            _ => Err(OrganelleError::not_found(format!("unknown op {op}"))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use organelle_host::Host;
    use organelle_manifest::validate_manifest_json;

    fn manifest_json() -> Value {
        let txt = include_str!("../organelles/redteam.manifest.json");
        serde_json::from_str(txt).expect("manifest JSON parses")
    }

    #[test]
    fn static_manifest_validates() {
        let v = manifest_json();
        let m = validate_manifest_json(&v).expect("static manifest must validate");
        assert_eq!(m.name, "redteam");
        assert_eq!(m.codon, "rt");
    }

    #[test]
    fn rust_manifest_matches_static_json() {
        let from_rust = serde_json::to_value(manifest()).unwrap();
        let from_file = manifest_json();
        assert_eq!(from_rust, from_file, "Rust manifest() and organelles/*.json must agree");
    }

    #[test]
    fn registers_and_serves_through_host_with_receipts() {
        let host = Host::new();
        host.register(organelle()).expect("registration must succeed");
        let ctx = CallContext::new("redteam-test", vec![]);

        let inv = host.call(&ctx, "rt", "attacks", serde_json::json!({})).expect("attacks");
        assert_eq!(inv.output["count"], serde_json::json!(14));

        // a pinned finding reports as finding, not held
        let a6 = host
            .call(&ctx, "rt", "attack", serde_json::json!({"id": "a6"}))
            .expect("attack a6");
        assert_eq!(a6.output["reproduced"], serde_json::json!(true));
        assert_eq!(a6.output["held"], serde_json::json!(false));
        assert_eq!(a6.output["finding"], serde_json::json!("F-RT1"));

        // a held attack reports held
        let a1 = host
            .call(&ctx, "rt", "attack", serde_json::json!({"id": "a1"}))
            .expect("attack a1");
        assert_eq!(a1.output["held"], serde_json::json!(true));

        // unknown id -> clean failure, still receipted
        assert!(host
            .call(&ctx, "rt", "attack", serde_json::json!({"id": "a99"}))
            .is_err());

        // full campaign: 13 held + 1 pinned (F-RT1 only; F-RT2 fixed), 0 regressions
        let camp = host.call(&ctx, "rt", "campaign", serde_json::json!({})).expect("campaign");
        assert_eq!(camp.output["total"], serde_json::json!(14));
        assert_eq!(camp.output["held"], serde_json::json!(13));
        assert_eq!(camp.output["findings_pinned"], serde_json::json!(1));
        assert_eq!(camp.output["regression_count"], serde_json::json!(0));

        let n = host.verify_chain().expect("receipt chain must verify");
        assert!(n >= 6, "register + 5 calls = >=6 receipts, got {n}");
    }
}
