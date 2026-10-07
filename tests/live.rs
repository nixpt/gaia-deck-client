//! Opt-in checks against a LIVE anchor. READ-ONLY toward the live anchor: a local rogue mirror
//! (tests/common) is filled from the live anchor's answers and tampered with locally. Nothing is
//! ever written to the live anchor.
//!
//!   GAIA_LIVE_ANCHOR=https://... GAIA_LIVE_REPO=sha256:... cargo test --test live -- --ignored
//!   (+ GAIA_LIVE_HOME=<publisher home> to also run the equivocation case, which signs a
//!    different attestation with the home's node key and serves it ONLY from the local mirror)

mod common;
use common::*;
use gaia_deck::anchor::{enc, Anchor};
use gaia_deck::doc::{sha256_tag, Signed};
use serde_json::{json, Value};

fn env(k: &str) -> Option<String> {
    std::env::var(k).ok().filter(|s| !s.is_empty())
}

/// Copy everything a reader needs for `repo` from the live anchor into a local mock.
fn replicate(live: &str, repo: &str) -> Mock {
    let a = Anchor::new(live);
    let m = Mock::start();
    let ans = a.get(&format!("/v1/gaia/repos/{}", enc(repo))).unwrap();
    let card = ans["repoCard"].clone();
    let doc: Value = serde_json::from_str(card["doc"].as_str().unwrap()).unwrap();
    let entity = doc["entity"].as_str().unwrap().to_string();
    let mut s = m.store.lock().unwrap();
    for kind in ["user", "org", "project", "agent", "deck"] {
        if let Ok(v) = a.get(&format!("/v1/gaia/cards/{}/{}?history=1", enc(&entity), kind)) {
            s.cards.insert((entity.clone(), kind.into(), String::new()), v["versions"].as_array().unwrap().clone());
        }
    }
    let rc = a.get(&format!("/v1/gaia/cards/{}/repo?name={}&history=1", enc(&entity), enc(repo))).unwrap();
    s.cards.insert((entity.clone(), "repo".into(), repo.into()), rc["versions"].as_array().unwrap().clone());
    let hist = a.get(&format!("/v1/gaia/repos/{}/attestations", enc(repo))).unwrap();
    s.history.insert(repo.into(), hist["attestations"].as_array().unwrap().clone());
    s.repos.insert(repo.into(), (card, ans["attestation"].clone()));
    let att: Value = serde_json::from_str(ans["attestation"]["doc"].as_str().unwrap()).unwrap();
    let mut cids: Vec<String> = att["bundles"]["incr"].as_array().unwrap().iter().map(|b| b["cid"].as_str().unwrap().to_string()).collect();
    cids.insert(0, att["bundles"]["base"]["cid"].as_str().unwrap().to_string());
    for cid in cids {
        let b = a.get_bytes(&format!("/v1/gaia/bundles/{}", enc(&cid))).unwrap();
        s.bundles.insert(cid, b);
    }
    drop(s);
    m
}

#[test]
#[ignore]
fn live_rogue_mirror() {
    let (Some(live), Some(repo)) = (env("GAIA_LIVE_ANCHOR"), env("GAIA_LIVE_REPO")) else {
        eprintln!("set GAIA_LIVE_ANCHOR and GAIA_LIVE_REPO");
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let mirror = replicate(&live, &repo);

    // 0. An honest mirror next to the live anchor: two sources agree, no warning.
    let j = run(&tmp.path().join("r0"), &live, None, &["--mirror", &mirror.url, "verify", &repo]).ok().json();
    assert_eq!(j["sources"], 2, "{j}");
    eprintln!("honest mirror + live: ok, sources 2, warnings {}", j["warnings"]);

    // 1. The mirror swaps the bundle bytes (another valid git bundle); the reader's anchor is the
    //    mirror, the live anchor is its second source.
    let other = tmp.path().join("other");
    make_repo(&other);
    let p = tmp.path().join("x.bundle");
    git(&other, &["bundle", "create", p.to_str().unwrap(), "--branches", "--tags"]);
    let swapped = std::fs::read(&p).unwrap();
    {
        let mut s = mirror.store.lock().unwrap();
        let cid = s.bundles.keys().next().unwrap().clone();
        s.bundles.insert(cid, swapped);
    }
    let o = run(&tmp.path().join("r1"), &mirror.url, None, &["--mirror", &live, "verify", &repo]);
    o.refused("cid-mismatch");
    eprintln!("rogue mirror swapping bundle bytes: {}", o.stderr.lines().last().unwrap_or(""));

    // 2. Equivocation: the mirror serves a DIFFERENT validly signed seq-N attestation (signed with
    //    the home's node key here, standing in for a compromised or equivocating home). Served only
    //    by the local mirror; never posted anywhere.
    if let Some(home) = env("GAIA_LIVE_HOME") {
        let key = gaia_deck::keys::Identity::load(std::path::Path::new(&home)).unwrap().node_key().unwrap();
        let mut s = mirror.store.lock().unwrap();
        let att = &mut s.repos.get_mut(&repo).unwrap().1;
        let mut v: Value = serde_json::from_str(att["doc"].as_str().unwrap()).unwrap();
        v["issuedMs"] = json!(v["issuedMs"].as_i64().unwrap() - 1);
        *att = Signed::sign(&key, "attestation", &v).unwrap().to_json();
        let cid = sha256_tag(att["doc"].as_str().unwrap().as_bytes());
        drop(s);
        let o = run(&tmp.path().join("r2"), &live, None, &["--mirror", &mirror.url, "verify", &repo]);
        o.refused("equivocation");
        eprintln!("equivocating mirror ({cid}): {}", o.stderr.lines().last().unwrap_or(""));
    }
}
