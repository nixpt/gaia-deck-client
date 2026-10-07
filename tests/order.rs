//! Order cases the shared vectors do not distinguish (GAIA.md 13.4 as revised by #40), built from
//! the vector documents and re-signed with the published TEST keys.

use gaia_deck::doc::Signed;
use gaia_deck::verify;
use serde_json::Value;
use std::path::{Path, PathBuf};

fn dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/vectors")
}
fn load(rel: &str) -> Signed {
    Signed::from_json(&serde_json::from_str(&std::fs::read_to_string(dir().join(rel)).unwrap()).unwrap()).unwrap()
}
fn key(name: &str) -> ed25519_dalek::SigningKey {
    gaia_deck::keys::from_openssh(&std::fs::read_to_string(dir().join("keys").join(name)).unwrap()).unwrap()
}
fn now() -> i64 {
    let m: Value = serde_json::from_str(&std::fs::read_to_string(dir().join("manifest.json")).unwrap()).unwrap();
    m["now"].as_i64().unwrap()
}
fn resign(rel: &str, f: impl FnOnce(&mut Value)) -> Signed {
    let mut v: Value = serde_json::from_str(&load(rel).doc).unwrap();
    f(&mut v);
    Signed::sign(&key("alice-node"), "card", &v).unwrap()
}

#[test]
fn repo_card_name_must_equal_body_repo_id() {
    let sd = resign("docs/card-repo.json", |v| v["name"] = Value::String("sha256-other".into()));
    assert_eq!(verify::card(&sd, now()).unwrap_err().code, "bad-name");
}

#[test]
fn closed_top_level_comes_before_the_cert_chain() {
    // An unknown top-level field AND a node cert from another root: step 4 (unknown-field) wins
    // over step 5 (bad-cert).
    let other = key("acme-root");
    let sd = resign("docs/card-user.json", |v| {
        v["extra"] = Value::Bool(true);
        let node = v["node"]["did"].as_str().unwrap().to_string();
        v["node"]["cert"] = gaia_deck::card::make_cert(&other, &node, "entity.node", now() + 86_400_000).unwrap().to_json();
    });
    assert_eq!(verify::card(&sd, now()).unwrap_err().code, "unknown-field");
}

#[test]
fn the_node_certs_top_level_is_closed_too() {
    let sd = resign("docs/card-user.json", |v| {
        let mut c: Value = serde_json::from_str(v["node"]["cert"]["doc"].as_str().unwrap()).unwrap();
        c["extra"] = Value::Bool(true);
        let cert = Signed::sign(&key("alice-root"), "cert", &c).unwrap();
        v["node"]["cert"] = cert.to_json();
    });
    assert_eq!(verify::card(&sd, now()).unwrap_err().code, "unknown-field");
}
