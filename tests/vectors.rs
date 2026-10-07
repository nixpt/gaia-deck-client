//! The shared gaia test vectors (deck12-edge docs/gaia-vectors, copied as data into
//! tests/vectors/). gaia-deck must accept every valid vector with the stated facts and refuse
//! every invalid one with exactly the labelled `code`.

use gaia_deck::doc::Signed;
use gaia_deck::verify;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::process::Command;

fn dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/vectors")
}

fn load(rel: &str) -> Signed {
    let v: Value = serde_json::from_str(&std::fs::read_to_string(dir().join(rel)).unwrap()).unwrap();
    Signed::from_json(&v).unwrap()
}

fn list(v: &Value) -> Vec<Signed> {
    v.as_array().map(|a| a.iter().map(|p| load(p.as_str().unwrap())).collect()).unwrap_or_default()
}

fn run(v: &Value, now: i64) -> Result<Value, verify::Refusal> {
    let inputs = &v["inputs"];
    match v["kind"].as_str().unwrap() {
        "card" => {
            let c = verify::card(&load(inputs["card"].as_str().unwrap()), now)?;
            Ok(json!({"kind": c.kind, "entity": c.entity, "seq": c.seq}))
        }
        "chain" => {
            let ec = inputs.get("entityChain").map(list);
            let c = verify::chain(&list(&inputs["cards"]), ec.as_deref(), now)?;
            Ok(json!({"entity": c.entity, "root": c.root, "seq": c.seq}))
        }
        "publication" => {
            let repo = tempfile::tempdir().unwrap();
            assert!(Command::new("git").args(["init", "-q"]).current_dir(repo.path()).status().unwrap().success());
            let files = inputs["bundles"].as_object().unwrap().clone();
            let mut fetch = |cid: &str| -> Result<Vec<u8>, String> {
                let f = files.get(cid).and_then(Value::as_str).ok_or("not served")?;
                std::fs::read(dir().join(f)).map_err(|e| e.to_string())
            };
            let mut history = list(&inputs["history"]);
            if let Some(p) = inputs.get("prevAttestation").and_then(Value::as_str) {
                history.push(load(p));
            }
            let p = verify::publication(
                &verify::PubInput {
                    repo_cards: &[load(inputs["repoCard"].as_str().unwrap())],
                    attestation: &load(inputs["attestation"].as_str().unwrap()),
                    entity_chain: &list(&inputs["entityChain"]),
                    history: &history,
                    prev_required: true,
                    full_history: inputs.get("history").is_some(),
                    seen: inputs.get("seen").and_then(Value::as_i64),
                    now_ms: now,
                },
                repo.path(),
                &mut fetch,
            )?;
            Ok(json!({"repoId": p.attestation.repo_id, "seq": p.attestation.seq, "refs": p.refs, "chain": p.prev_link,
                "graveyard": p.attestation.m["graveyard"]}))
        }
        "sources" => {
            let s = verify::sources(&list(&inputs["attestations"]))?;
            Ok(json!({"seq": s.seq, "lagging": s.lagging, "warnings": s.warnings}))
        }
        "digest" => {
            let lines: Vec<String> = inputs["refs"].as_array().unwrap().iter().map(|x| x.as_str().unwrap().to_string()).collect();
            let (digest, count) = verify::graveyard_digest(&lines);
            Ok(json!({"digest": digest, "count": count}))
        }
        k => panic!("unknown vector kind {k}"),
    }
}

#[test]
fn shared_vectors() {
    let m: Value = serde_json::from_str(&std::fs::read_to_string(dir().join("manifest.json")).unwrap()).unwrap();
    let mut pass = 0;
    let mut fails = Vec::new();
    let vectors = m["vectors"].as_array().unwrap();
    for v in vectors {
        let now = v.get("now").and_then(Value::as_i64).unwrap_or(m["now"].as_i64().unwrap());
        let exp = &v["expect"];
        let got = run(v, now);
        let ok = match (&got, exp["ok"].as_bool().unwrap()) {
            (Ok(facts), true) => exp.as_object().unwrap().iter().filter(|(k, _)| *k != "ok").all(|(k, x)| &facts[k] == x),
            (Err(r), false) => r.code == exp["code"].as_str().unwrap(),
            _ => false,
        };
        if ok {
            pass += 1;
        } else {
            fails.push(format!("{}: expected {} got {:?}", v["id"], exp, got));
        }
    }
    eprintln!("gaia vectors: {pass}/{} pass", vectors.len());
    assert!(fails.is_empty(), "{} vector(s) disagree:\n{}", fails.len(), fails.join("\n"));
}

/// The manifest's own repo graveyard: recompute it from the shipped ref list.
#[test]
fn manifest_graveyard_digest() {
    let m: Value = serde_json::from_str(&std::fs::read_to_string(dir().join("manifest.json")).unwrap()).unwrap();
    let lines: Vec<String> = m["repo"]["graveyardRefs"].as_array().unwrap().iter().map(|x| x.as_str().unwrap().to_string()).collect();
    let (d, c) = verify::graveyard_digest(&lines);
    assert_eq!(json!({"digest": d, "count": c}), m["repo"]["graveyard"]);
}

/// ed25519 SSHSIG is deterministic: our signer must reproduce the vector signature byte for byte.
#[test]
fn signer_reproduces_vector_signature() {
    let sd = load("docs/card-user.json");
    let pem = std::fs::read_to_string(dir().join("keys/alice-node")).unwrap();
    let key = gaia_deck::keys::from_openssh(&pem).unwrap();
    let again = gaia_deck::sshsig::sign(&key, "deck12-edge/gaia-card@v1", sd.doc.as_bytes());
    assert_eq!(again, sd.sig);
}
