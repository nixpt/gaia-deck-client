//! The shared gaia test vectors (deck12-edge docs/gaia-vectors, copied as data into
//! tests/vectors/). gaia-deck must accept every valid vector with the stated facts and refuse
//! every invalid one with exactly the labelled `code`.

use gaia_deck::doc::Signed;
use gaia_deck::verify;
use serde_json::Value;
use std::path::{Path, PathBuf};
use std::process::Command;

fn dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/vectors")
}

fn load(rel: &str) -> Signed {
    let v: Value = serde_json::from_str(&std::fs::read_to_string(dir().join(rel)).unwrap()).unwrap();
    Signed::from_json(&v).unwrap()
}

fn run(v: &Value, now: i64) -> Result<Value, verify::Refusal> {
    let inputs = &v["inputs"];
    match v["kind"].as_str().unwrap() {
        "card" => {
            let c = verify::card(&load(inputs["card"].as_str().unwrap()), now)?;
            Ok(serde_json::json!({"kind": c.kind, "entity": c.entity, "seq": c.seq}))
        }
        "chain" => {
            let cards: Vec<Signed> = inputs["cards"].as_array().unwrap().iter().map(|p| load(p.as_str().unwrap())).collect();
            let c = verify::chain(&cards, now)?;
            Ok(serde_json::json!({"entity": c.entity, "root": c.root, "seq": c.seq}))
        }
        "publication" => {
            let repo = tempfile::tempdir().unwrap();
            assert!(Command::new("git").args(["init", "-q"]).current_dir(repo.path()).status().unwrap().success());
            let files = inputs["bundles"].as_object().unwrap().clone();
            let mut fetch = |cid: &str| -> Result<Vec<u8>, String> {
                let f = files.get(cid).and_then(Value::as_str).ok_or("not served")?;
                std::fs::read(dir().join(f)).map_err(|e| e.to_string())
            };
            let prev = inputs.get("prevAttestation").and_then(Value::as_str).map(load);
            let p = verify::publication(
                &load(inputs["repoCard"].as_str().unwrap()),
                &load(inputs["attestation"].as_str().unwrap()),
                prev.as_ref(),
                true,
                inputs.get("seen").and_then(Value::as_i64),
                now,
                repo.path(),
                &mut fetch,
            )?;
            Ok(serde_json::json!({"repoId": p.attestation.repo_id, "seq": p.attestation.seq, "refs": p.refs,
                "graveyard": p.attestation.m["graveyard"]}))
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

/// ed25519 SSHSIG is deterministic: our signer must reproduce the vector signature byte for byte.
#[test]
fn signer_reproduces_vector_signature() {
    let keys: Value = serde_json::from_str(&std::fs::read_to_string(dir().join("keys/keys.json")).unwrap()).unwrap();
    let _ = keys;
    let sd = load("docs/card-user.json");
    let pem = std::fs::read_to_string(dir().join("keys/alice-node")).unwrap();
    let key = gaia_deck::keys::from_openssh(&pem).unwrap();
    let again = gaia_deck::sshsig::sign(&key, "deck12-edge/gaia-card@v1", sd.doc.as_bytes());
    assert_eq!(again, sd.sig);
}
