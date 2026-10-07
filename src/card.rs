//! Building gaia documents (the publish side). Verification lives in `verify`.

use crate::did;
use crate::doc::Signed;
use anyhow::Result;
use ed25519_dalek::SigningKey;
use serde_json::{json, Value};

/// A certificate `gaia-cert {v:1, iss, aud, cap, expMs}` signed by `iss` (namespace gaia-cert).
pub fn make_cert(issuer: &SigningKey, aud: &str, cap: &str, exp_ms: i64) -> Result<Signed> {
    let iss = did::encode(&issuer.verifying_key());
    Signed::sign(issuer, "cert", &json!({"type": "gaia-cert", "v": 1, "iss": iss, "aud": aud, "cap": cap, "expMs": exp_ms}))
}

pub struct CardInput<'a> {
    pub kind: &'a str,
    pub name: &'a str,
    pub entity: &'a str,
    pub root: &'a str,
    pub handle: &'a str,
    pub next_root_hash: &'a str,
    pub node_did: &'a str,
    pub cert: &'a Signed,
    pub body: Value,
    pub seq: i64,
    pub prev: Option<String>,
    pub issued_ms: i64,
    pub exp_ms: i64,
    pub rotation: Option<Value>,
}

pub fn build_card(c: &CardInput) -> Value {
    let mut v = json!({
        "type": "gaia-card", "v": 1, "kind": c.kind, "name": c.name,
        "entity": c.entity, "root": c.root, "handle": c.handle, "next_root_hash": c.next_root_hash,
        "node": {"did": c.node_did, "cert": c.cert.to_json()},
        "body": c.body, "seq": c.seq, "prev": c.prev, "issuedMs": c.issued_ms, "expMs": c.exp_ms,
    });
    if let Some(r) = &c.rotation {
        v["rotation"] = r.clone();
    }
    v
}

/// A D24 pre-rotation object: the NEW root signs the rotation statement.
pub fn prerotation(new_root: &SigningKey, entity: &str, from: &str, seq: i64) -> Value {
    let to = did::encode(&new_root.verifying_key());
    let stmt = crate::verify::rotation_statement(entity, from, &to, seq);
    let sig = crate::sshsig::sign(new_root, &crate::doc::namespace("rotation"), stmt.as_bytes());
    json!({"kind": "prerotation", "from": from, "to": to, "sig": sig})
}

/// A gaia-attestation document (unsigned).
#[allow(clippy::too_many_arguments)]
pub fn build_attestation(
    entity: &str, root: &str, repo_id: &str, seq: i64, prev: Option<String>,
    refs: &std::collections::BTreeMap<String, String>, bundles: Value, graveyard: (String, i64),
    node_did: &str, cert: &Signed, issued_ms: i64, exp_ms: i64,
) -> Value {
    json!({
        "type": "gaia-attestation", "v": 1, "entity": entity, "root": root, "repo_id": repo_id,
        "seq": seq, "prev": prev, "refs": refs, "bundles": bundles,
        "graveyard": {"digest": graveyard.0, "count": graveyard.1},
        "node": {"did": node_did, "cert": cert.to_json()},
        "issuedMs": issued_ms, "expMs": exp_ms,
    })
}
