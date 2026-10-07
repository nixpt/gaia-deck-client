//! Test support: a minimal gaia anchor built from the observed HTTP shape (GAIA.md has none), in
//! memory, that checks NOTHING. It plays the rogue anchor / mirror: tests reach into its store and
//! tamper, then run the real CLI binary as a reader and expect a refusal.

#![allow(dead_code)]

use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};

#[derive(Default)]
pub struct Store {
    /// (entity, kind, name) -> versions (signed {doc,sig}), in publish order
    pub cards: BTreeMap<(String, String, String), Vec<Value>>,
    /// repo_id -> (repoCard, attestation)
    pub repos: BTreeMap<String, (Value, Value)>,
    /// repo_id -> every attestation published, oldest first (served by /attestations)
    pub history: BTreeMap<String, Vec<Value>>,
    /// serve the history route at all (an older anchor does not)
    pub no_history: bool,
    /// cid -> bytes served (tests may overwrite with other bytes: a substituting mirror)
    pub bundles: BTreeMap<String, Vec<u8>>,
}

pub struct Mock {
    pub url: String,
    pub store: Arc<Mutex<Store>>,
}

fn doc_field(sd: &Value, k: &str) -> String {
    serde_json::from_str::<Value>(sd["doc"].as_str().unwrap_or("{}")).ok().and_then(|v| v[k].as_str().map(String::from)).unwrap_or_default()
}

impl Store {
    pub fn put_card(&mut self, sd: Value) {
        let key = (doc_field(&sd, "entity"), doc_field(&sd, "kind"), doc_field(&sd, "name"));
        self.cards.entry(key).or_default().push(sd);
    }
}

fn hex_sha256(b: &[u8]) -> String {
    use sha2::Digest;
    hex::encode(sha2::Sha256::digest(b))
}

fn decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            out.push(u8::from_str_radix(&s[i + 1..i + 3], 16).unwrap());
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8(out).unwrap()
}

fn handle(store: &Arc<Mutex<Store>>, method: &str, target: &str, body: &[u8]) -> (u16, String, Vec<u8>) {
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    let q: BTreeMap<String, String> = query.split('&').filter(|s| !s.is_empty())
        .map(|kv| { let (k, v) = kv.split_once('=').unwrap_or((kv, "")); (k.to_string(), decode(v)) }).collect();
    let seg: Vec<String> = path.trim_start_matches('/').split('/').map(decode).collect();
    let ok = |v: Value| (200, "application/json".to_string(), serde_json::to_vec(&json!({"answer": v})).unwrap());
    let nf = || (404, "application/json".to_string(), br#"{"error":{"code":"not-found","message":"none"}}"#.to_vec());
    let mut s = store.lock().unwrap();
    match (method, seg.iter().map(String::as_str).collect::<Vec<_>>().as_slice()) {
        ("GET", ["v1", "gaia", "cards", entity, kind]) => {
            let name = q.get("name").cloned().unwrap_or_default();
            match s.cards.get(&(entity.to_string(), kind.to_string(), name)) {
                Some(v) if !v.is_empty() => ok(json!({"versions": v, "card": v.last().unwrap()})),
                _ => nf(),
            }
        }
        ("GET", ["v1", "gaia", "repos", id, "attestations"]) if !s.no_history => match s.history.get(*id) {
            Some(h) => ok(json!({"attestations": h})),
            None => nf(),
        },
        ("GET", ["v1", "gaia", "repos", id]) => match s.repos.get(*id) {
            Some((c, a)) => ok(json!({"repoCard": c, "attestation": a})),
            None => nf(),
        },
        ("GET", ["v1", "gaia", "bundles", cid]) => match s.bundles.get(*cid) {
            Some(b) => (200, "application/octet-stream".into(), b.clone()),
            None => nf(),
        },
        ("GET", ["v1", "gaia", "search"]) => {
            let results: Vec<Value> = s.cards.values().filter_map(|v| v.last().cloned()).map(|c| {
                let cid = format!("sha256:{}", hex_sha256(c["doc"].as_str().unwrap().as_bytes()));
                json!({"entity": doc_field(&c, "entity"), "kind": doc_field(&c, "kind"), "name": doc_field(&c, "name"),
                       "handle": doc_field(&c, "handle"), "level": "pinned", "cid": cid})
            }).collect();
            ok(json!({"results": results}))
        }
        ("POST", ["v1", "gaia", "cards"]) => {
            let v: Value = serde_json::from_slice(body).unwrap();
            s.put_card(v["card"].clone());
            ok(json!({"stored": true}))
        }
        ("POST", ["v1", "gaia", "repos"]) => {
            use base64::Engine;
            let v: Value = serde_json::from_slice(body).unwrap();
            let id = doc_field(&v["attestation"], "repo_id");
            let card = v["repoCard"].clone();
            let known = s.cards.get(&(doc_field(&card, "entity"), "repo".into(), doc_field(&card, "name")))
                .map(|vs| vs.contains(&card)).unwrap_or(false);
            if !known {
                s.put_card(card.clone());
            }
            for b in v["bundles"].as_array().unwrap() {
                let bytes = base64::engine::general_purpose::STANDARD.decode(b["data"].as_str().unwrap()).unwrap();
                s.bundles.insert(b["cid"].as_str().unwrap().to_string(), bytes);
            }
            s.history.entry(id.clone()).or_default().push(v["attestation"].clone());
            s.repos.insert(id.clone(), (card, v["attestation"].clone()));
            ok(json!({"repo_id": id}))
        }
        _ => nf(),
    }
}

impl Mock {
    pub fn start() -> Mock {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", l.local_addr().unwrap());
        let store = Arc::new(Mutex::new(Store::default()));
        let st = store.clone();
        std::thread::spawn(move || {
            for conn in l.incoming() {
                let Ok(mut c) = conn else { continue };
                let st = st.clone();
                std::thread::spawn(move || {
                    let mut r = BufReader::new(c.try_clone().unwrap());
                    let mut line = String::new();
                    if r.read_line(&mut line).is_err() { return; }
                    let mut parts = line.split_whitespace();
                    let (m, t) = (parts.next().unwrap_or("").to_string(), parts.next().unwrap_or("").to_string());
                    let mut len = 0usize;
                    loop {
                        let mut h = String::new();
                        r.read_line(&mut h).unwrap();
                        let h = h.trim_end();
                        if h.is_empty() { break; }
                        if let Some((k, v)) = h.split_once(':') {
                            if k.eq_ignore_ascii_case("content-length") { len = v.trim().parse().unwrap(); }
                        }
                    }
                    let mut body = vec![0u8; len];
                    r.read_exact(&mut body).unwrap();
                    let (code, ct, out) = handle(&st, &m, &t, &body);
                    let head = format!("HTTP/1.1 {code} X\r\ncontent-type: {ct}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n", out.len());
                    let _ = c.write_all(head.as_bytes());
                    let _ = c.write_all(&out);
                });
            }
        });
        Mock { url, store }
    }
}

pub fn bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_gaia-deck"))
}

pub struct Out {
    pub code: i32,
    pub stdout: String,
    pub stderr: String,
}
impl Out {
    pub fn json(&self) -> Value {
        serde_json::from_str(&self.stdout).unwrap_or_else(|_| panic!("not JSON: {}\nstderr: {}", self.stdout, self.stderr))
    }
    /// Exit 4 with exactly this refusal code.
    pub fn refused(&self, code: &str) {
        assert_eq!(self.code, 4, "expected INTEGRITY ERROR {code}, got exit {}\nstdout: {}\nstderr: {}", self.code, self.stdout, self.stderr);
        assert!(self.stderr.contains(&format!("INTEGRITY ERROR {code}:")), "expected code {code}, stderr: {}", self.stderr);
    }
    pub fn ok(&self) -> &Self {
        assert_eq!(self.code, 0, "expected success\nstdout: {}\nstderr: {}", self.stdout, self.stderr);
        self
    }
}

pub fn run(home: &Path, anchor: &str, now: Option<i64>, args: &[&str]) -> Out {
    let mut c = Command::new(bin());
    c.env("GAIA_DECK_HOME", home).env("GAIA_ANCHOR", anchor).env_remove("GAIA_DECK_NOW_MS").args(args);
    if let Some(n) = now {
        c.env("GAIA_DECK_NOW_MS", n.to_string());
    }
    let o = c.output().unwrap();
    Out { code: o.status.code().unwrap_or(-1), stdout: String::from_utf8_lossy(&o.stdout).into(), stderr: String::from_utf8_lossy(&o.stderr).into() }
}

pub fn git(dir: &Path, args: &[&str]) -> String {
    let o = Command::new("git").arg("-C").arg(dir)
        .args(["-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false", "-c", "tag.gpgsign=false"])
        .args(args).output().unwrap();
    assert!(o.status.success(), "git {args:?}: {}", String::from_utf8_lossy(&o.stderr));
    String::from_utf8_lossy(&o.stdout).trim().to_string()
}

/// A small public repo with one commit, a tag, and (deliberately) a graveyard ref and a deck ref.
pub fn make_repo(dir: &Path) {
    std::fs::create_dir_all(dir).unwrap();
    git(dir, &["init", "-q", "-b", "main"]);
    std::fs::write(dir.join("README.md"), "hello gaia\n").unwrap();
    git(dir, &["add", "-A"]);
    git(dir, &["commit", "-qm", "first"]);
    git(dir, &["tag", "v1"]);
    std::fs::write(dir.join("secret.txt"), "a secret force-pushed away\n").unwrap();
    git(dir, &["add", "-A"]);
    git(dir, &["commit", "-qm", "oops"]);
    git(dir, &["update-ref", "refs/deck/graveyard/1/refs/heads/main", "HEAD"]);
    git(dir, &["update-ref", "refs/deck/meta/x", "HEAD"]);
    git(dir, &["reset", "-q", "--hard", "HEAD~1"]);
    git(dir, &["config", "gaia.visibility", "public"]);
    git(dir, &["config", "gaia.publish", "true"]);
}

/// A publisher home with keys, a user card, and a published repo. Returns (entity, repo_id).
pub fn publish_all(home: &Path, repo: &Path, anchor: &str, now: Option<i64>) -> (String, String) {
    run(home, anchor, now, &["keygen", "--vault", "file"]).ok();
    let entity = run(home, anchor, now, &["whoami"]).ok().json()["entity"].as_str().unwrap().to_string();
    run(home, anchor, now, &["card", "publish", "--handle", "alice"]).ok();
    let p = run(home, anchor, now, &["repo", "publish", repo.to_str().unwrap(), "--name", "tiny"]);
    let rid = p.ok().json()["repo_id"].as_str().unwrap().to_string();
    (entity, rid)
}
