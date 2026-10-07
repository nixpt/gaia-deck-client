//! Pure verification with stable refusal codes, in the order the gaia vectors README fixes
//! (so every implementation refuses a given input with the same code). No network, no clock
//! reads, no local state: callers pass `now_ms`, `seen`, and the bytes.

use crate::doc::Signed;
use crate::{canon, did, git, sshsig};
use serde_json::{Map, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

pub const CARD_MAX_BYTES: usize = 64 * 1024;
pub const CARD_MAX_LIFE_MS: i64 = 90 * 24 * 3600 * 1000;
pub const ATTEST_MAX_LIFE_MS: i64 = 24 * 3600 * 1000;
pub const FUTURE_SKEW_MS: i64 = 5 * 60 * 1000;
pub const KINDS: &[&str] = &["user", "org", "project", "agent", "repo", "deck"];

/// A refusal: a stable `code` (the contract) and a human message (not the contract).
#[derive(Debug, Clone, PartialEq)]
pub struct Refusal {
    pub code: &'static str,
    pub msg: String,
}
impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(f, "{}: {}", self.code, self.msg)
    }
}
impl std::error::Error for Refusal {}

pub type R<T> = Result<T, Refusal>;

pub fn refuse<T>(code: &'static str, msg: impl Into<String>) -> R<T> {
    Err(Refusal { code, msg: msg.into() })
}

fn field<'a>(m: &'a Map<String, Value>, k: &str, code: &'static str) -> R<&'a Value> {
    m.get(k).ok_or_else(|| Refusal { code, msg: format!("field {k} missing") })
}
fn st<'a>(m: &'a Map<String, Value>, k: &str, code: &'static str) -> R<&'a str> {
    field(m, k, code)?.as_str().ok_or_else(|| Refusal { code, msg: format!("field {k} is not a string") })
}
fn int(m: &Map<String, Value>, k: &str, code: &'static str) -> R<i64> {
    field(m, k, code)?.as_i64().ok_or_else(|| Refusal { code, msg: format!("field {k} is not an integer") })
}

pub fn is_cid(s: &str) -> bool {
    s.len() == 71 && s.starts_with("sha256:") && s[7..].bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Step 1 for any signed document: canonical form.
fn canonical(sd: &Signed) -> R<Map<String, Value>> {
    match canon::parse_canonical(&sd.doc) {
        Ok(Value::Object(m)) => Ok(m),
        Ok(_) => refuse("not-canonical", "document is not a JSON object"),
        Err(e) => refuse("not-canonical", format!("{e:#}")),
    }
}

fn sig_ok(sd: &Signed, ns_kind: &str, signer: &str) -> bool {
    match did::decode(signer) {
        Ok(pk) => sshsig::verify(&sd.sig, &crate::doc::namespace(ns_kind), sd.doc.as_bytes(), &pk).is_ok(),
        Err(_) => false,
    }
}

/// A `gaia-cert` `{type, v, iss, aud, cap, expMs}` from `iss` to `aud` for `cap`, unexpired at `now`.
pub fn check_cert(cert: Option<&Value>, iss: &str, aud: &str, cap: &str, now_ms: i64) -> R<()> {
    let cert = cert.ok_or_else(|| Refusal { code: "bad-cert", msg: "certificate missing".into() })?;
    let sd = Signed::from_json(cert).map_err(|e| Refusal { code: "bad-cert", msg: format!("{e:#}") })?;
    let m = canonical(&sd).map_err(|r| Refusal { code: "bad-cert", msg: r.msg })?;
    if m.get("type").and_then(Value::as_str) != Some("gaia-cert") {
        return refuse("bad-cert", "not a gaia-cert");
    }
    if m.get("iss").and_then(Value::as_str) != Some(iss) {
        return refuse("bad-cert", format!("certificate issuer is not {iss}"));
    }
    if m.get("aud").and_then(Value::as_str) != Some(aud) {
        return refuse("bad-cert", format!("certificate audience is not {aud}"));
    }
    if m.get("cap").and_then(Value::as_str) != Some(cap) {
        return refuse("bad-cert", format!("certificate cap is not {cap}"));
    }
    if !sig_ok(&sd, "cert", iss) {
        return refuse("bad-cert", format!("certificate is not signed by {iss}"));
    }
    let exp = m.get("expMs").and_then(Value::as_i64).ok_or_else(|| Refusal { code: "bad-cert", msg: "expMs missing".into() })?;
    if exp <= now_ms {
        return refuse("cert-expired", "certificate expired");
    }
    Ok(())
}

/// Steps 1-4 shared by cards and attestations: canonical, type (+ v 1), cert chain, node signature.
fn signed_doc(sd: &Signed, type_: &str, ns_kind: &str, cert_now: i64) -> R<Map<String, Value>> {
    let m = canonical(sd)?;
    if m.get("type").and_then(Value::as_str) != Some(type_) || m.get("v").and_then(Value::as_i64) != Some(1) {
        return refuse("bad-type", format!("expected a {type_} v1 document"));
    }
    let root = m.get("root").and_then(Value::as_str).unwrap_or("");
    let node = m.get("node").and_then(Value::as_object).ok_or_else(|| Refusal { code: "bad-cert", msg: "node missing".into() })?;
    let node_did = node.get("did").and_then(Value::as_str).unwrap_or("");
    check_cert(node.get("cert"), root, node_did, "entity.node", cert_now)?;
    if !sig_ok(sd, ns_kind, node_did) {
        return refuse("bad-signature", format!("{type_} signature does not verify under its node key"));
    }
    Ok(m)
}

#[derive(Clone, Debug)]
pub struct Card {
    pub signed: Signed,
    pub m: Map<String, Value>,
    pub kind: String,
    pub name: String,
    pub entity: String,
    pub root: String,
    pub handle: String,
    pub seq: i64,
    pub issued_ms: i64,
    pub exp_ms: i64,
    pub cid: String,
}
impl Card {
    pub fn body(&self) -> Map<String, Value> {
        self.m.get("body").and_then(Value::as_object).cloned().unwrap_or_default()
    }
    pub fn id(&self) -> String {
        if self.name.is_empty() { format!("gaia:{}:{}", self.kind, self.entity) } else { format!("gaia:{}:{}:{}", self.kind, self.entity, self.name) }
    }
}

fn threshold(b: &Map<String, Value>, key: &str, list: &str) -> R<()> {
    let t = b.get(key).and_then(Value::as_object).ok_or_else(|| Refusal { code: "bad-threshold", msg: format!("{key} missing") })?;
    let th = t.get("threshold").and_then(Value::as_i64).unwrap_or(0);
    let mut set = BTreeSet::new();
    for x in t.get(list).and_then(Value::as_array).map(|a| a.as_slice()).unwrap_or(&[]) {
        let d = x.as_str().unwrap_or("");
        if did::decode(d).is_err() {
            return refuse("bad-threshold", format!("{key}.{list}: {d} is not a did:key"));
        }
        set.insert(d);
    }
    if th < 1 || th as usize > set.len() {
        return refuse("bad-threshold", format!("{key}: need 1 <= threshold <= n (threshold {th}, n {})", set.len()));
    }
    Ok(())
}

/// The card rules. `check_now`: whether the card must be live at `now_ms` (the newest card of a
/// chain, a lone card); `false` checks a historical link at its own issue time.
pub fn card_at(sd: &Signed, now_ms: i64, check_now: bool) -> R<Card> {
    if sd.doc.len() > CARD_MAX_BYTES {
        return refuse("too-large", "card exceeds 64 KiB");
    }
    let pre = canonical(sd)?;
    let issued = pre.get("issuedMs").and_then(Value::as_i64).unwrap_or(0);
    let at = if check_now { now_ms } else { issued };
    let m = signed_doc(sd, "gaia-card", "card", at)?;
    let kind = st(&m, "kind", "bad-kind")?.to_string();
    if !KINDS.contains(&kind.as_str()) {
        return refuse("bad-kind", format!("unknown kind {kind}"));
    }
    let exp = int(&m, "expMs", "bad-times")?;
    let issued = int(&m, "issuedMs", "bad-times")?;
    if check_now && exp <= now_ms {
        return refuse("expired", "card expired");
    }
    if exp <= issued || exp - issued > CARD_MAX_LIFE_MS {
        return refuse("bad-times", "card life must be positive and at most 90 days");
    }
    if issued > now_ms + FUTURE_SKEW_MS {
        return refuse("bad-times", "card issued in the future");
    }
    if !is_cid(m.get("next_root_hash").and_then(Value::as_str).unwrap_or("")) {
        return refuse("bad-next-root", "next_root_hash is not a sha256 CID");
    }
    let body = m.get("body").and_then(Value::as_object).cloned().unwrap_or_default();
    match kind.as_str() {
        "org" => threshold(&body, "admins", "keys")?,
        "project" => threshold(&body, "maintainers", "members")?,
        "agent" => {
            let owner = body.get("owner").and_then(Value::as_object).ok_or_else(|| Refusal { code: "bad-cert", msg: "agent owner missing".into() })?;
            let ent = owner.get("entity").and_then(Value::as_str).unwrap_or("");
            let agent = body.get("did").and_then(Value::as_str).unwrap_or("");
            check_cert(owner.get("cert"), ent, agent, "entity.agent", at).map_err(|r| Refusal { code: "bad-cert", msg: r.msg })?;
        }
        _ => {}
    }
    let entity = st(&m, "entity", "bad-entity")?.to_string();
    let root = st(&m, "root", "bad-cert")?.to_string();
    Ok(Card {
        cid: sd.cid(),
        signed: sd.clone(),
        kind,
        name: m.get("name").and_then(Value::as_str).unwrap_or("").to_string(),
        handle: m.get("handle").and_then(Value::as_str).unwrap_or("").to_string(),
        entity,
        root,
        seq: m.get("seq").and_then(Value::as_i64).unwrap_or(0),
        issued_ms: issued,
        exp_ms: exp,
        m,
    })
}

pub fn card(sd: &Signed, now_ms: i64) -> R<Card> {
    card_at(sd, now_ms, true)
}

/// The rotation statement both rotation kinds sign (canonical JSON, `gaia-rotation` namespace).
pub fn rotation_statement(entity: &str, from: &str, to: &str, seq: i64) -> String {
    canon::to_canonical(&serde_json::json!({"v": 1, "type": "gaia-rotation", "entity": entity, "from": from, "to": to, "seq": seq})).unwrap()
}

fn sshsig_ok(sig: &str, signer: &str, msg: &str) -> bool {
    match did::decode(signer) {
        Ok(pk) => sshsig::verify(sig, &crate::doc::namespace("rotation"), msg.as_bytes(), &pk).is_ok(),
        Err(_) => false,
    }
}

/// A card chain, oldest first. Historical links are checked at their own issue time; the newest
/// card must be live at `now_ms` (see the spec-gap note in the README about expired history).
pub fn chain(cards: &[Signed], now_ms: i64) -> R<Card> {
    if cards.is_empty() {
        return refuse("bad-seq", "empty card chain");
    }
    let mut prev: Option<Card> = None;
    for (idx, sd) in cards.iter().enumerate() {
        let c = card_at(sd, now_ms, idx + 1 == cards.len())?;
        match &prev {
            None => {
                if c.seq != 1 || c.m.get("prev") != Some(&Value::Null) {
                    return refuse("bad-seq", format!("the first card must be seq 1 with prev null (got seq {})", c.seq));
                }
                if c.entity != c.root {
                    return refuse("bad-entity", "the first card's entity must be its root (the inception root)");
                }
            }
            Some(p) => {
                if c.seq <= p.seq {
                    return refuse("rollback", format!("seq {} after seq {}", c.seq, p.seq));
                }
                if c.seq != p.seq + 1 || c.m.get("prev").and_then(Value::as_str) != Some(p.cid.as_str()) {
                    return refuse("bad-chain", format!("seq {} does not hash-link to seq {}", c.seq, p.seq));
                }
                if c.entity != p.entity || c.kind != p.kind || c.name != p.name {
                    return refuse("bad-entity", "the chain changes entity");
                }
                if c.root != p.root {
                    rotation(p, &c)?;
                }
            }
        }
        prev = Some(c);
    }
    Ok(prev.unwrap())
}

fn rotation(p: &Card, c: &Card) -> R<()> {
    let r = match c.m.get("rotation").and_then(Value::as_object) {
        Some(r) if r.get("from").and_then(Value::as_str) == Some(&p.root) && r.get("to").and_then(Value::as_str) == Some(&c.root) => r,
        _ => return refuse("root-changed", format!("root changed {} -> {} without a matching rotation: possible hijack", p.root, c.root)),
    };
    let stmt = rotation_statement(&c.entity, &p.root, &c.root, c.seq);
    match r.get("kind").and_then(Value::as_str) {
        Some("prerotation") => {
            let committed = p.m.get("next_root_hash").and_then(Value::as_str).unwrap_or("");
            if crate::doc::sha256_tag(c.root.as_bytes()) != committed {
                return refuse("rotation-not-committed", "the new root is not the one pre-committed by next_root_hash (D24)");
            }
            if !sshsig_ok(r.get("sig").and_then(Value::as_str).unwrap_or(""), &c.root, &stmt) {
                return refuse("bad-rotation", "rotation statement is not signed by the new root");
            }
            Ok(())
        }
        Some("threshold") if c.kind == "project" => {
            let pb = p.body();
            let maint = pb.get("maintainers").and_then(Value::as_object).cloned().unwrap_or_default();
            let th = maint.get("threshold").and_then(Value::as_i64).unwrap_or(i64::MAX);
            let members: BTreeSet<&str> = maint.get("members").and_then(Value::as_array).map(|a| a.iter().filter_map(Value::as_str).collect()).unwrap_or_default();
            let mut ok = BTreeSet::new();
            for a in r.get("approvals").and_then(Value::as_array).map(|a| a.as_slice()).unwrap_or(&[]) {
                let by = a.get("by").and_then(Value::as_str).unwrap_or("");
                if members.contains(by) && sshsig_ok(a.get("sig").and_then(Value::as_str).unwrap_or(""), by, &stmt) {
                    ok.insert(by);
                }
            }
            if (ok.len() as i64) < th {
                return refuse("threshold-not-met", format!("{} distinct valid maintainer approvals, threshold {th}", ok.len()));
            }
            Ok(())
        }
        _ => refuse("bad-rotation", "unknown rotation kind (threshold rotation is a project power only)"),
    }
}

// ------------------------------------------------------------------ attestations

#[derive(Clone, Debug, PartialEq)]
pub struct BundleRef {
    pub cid: String,
    pub from: Option<i64>,
    pub to: i64,
    pub bytes: i64,
}

#[derive(Clone, Debug)]
pub struct Attestation {
    pub signed: Signed,
    pub m: Map<String, Value>,
    pub entity: String,
    pub root: String,
    pub repo_id: String,
    pub seq: i64,
    pub prev: Option<String>,
    pub refs: BTreeMap<String, String>,
    pub base: Option<BundleRef>,
    pub incr: Vec<BundleRef>,
    pub issued_ms: i64,
    pub exp_ms: i64,
    pub cid: String,
}
impl Attestation {
    pub fn bundles(&self) -> Vec<BundleRef> {
        self.base.iter().cloned().chain(self.incr.iter().cloned()).collect()
    }
}

fn bundle_ref(v: &Value, base: bool) -> R<BundleRef> {
    let bad = |m: &str| Refusal { code: "bad-bundle", msg: m.to_string() };
    let m = v.as_object().ok_or_else(|| bad("bundle entry is not an object"))?;
    let cid = m.get("cid").and_then(Value::as_str).filter(|c| is_cid(c)).ok_or_else(|| bad("bundle cid is not a sha256 CID"))?.to_string();
    let bytes = m.get("bytes").and_then(Value::as_i64).ok_or_else(|| bad("bundle bytes missing"))?;
    if base {
        Ok(BundleRef { cid, from: None, to: m.get("seq").and_then(Value::as_i64).ok_or_else(|| bad("base seq missing"))?, bytes })
    } else {
        let from = m.get("from").and_then(Value::as_i64).ok_or_else(|| bad("incr from missing"))?;
        let to = m.get("to").and_then(Value::as_i64).ok_or_else(|| bad("incr to missing"))?;
        Ok(BundleRef { cid, from: Some(from), to, bytes })
    }
}

/// Attestation document checks that do not need the repo card: steps 1-4 (signature chain) plus
/// refs (`non-public-ref`), graveyard (`no-graveyard-digest`), times (`bad-times`, `stale` when
/// `check_now`). Returned parsed.
pub fn attestation_doc(sd: &Signed, now_ms: i64) -> R<Attestation> {
    let pre = canonical(sd)?;
    let issued = pre.get("issuedMs").and_then(Value::as_i64).unwrap_or(0);
    // The node cert must cover the attestation's issue time; whether the attestation itself is
    // live is the `stale` check below.
    let _ = now_ms;
    let m = signed_doc(sd, "gaia-attestation", "attestation", issued)?;
    let mut refs = BTreeMap::new();
    if let Some(r) = m.get("refs").and_then(Value::as_object) {
        for (k, v) in r {
            refs.insert(k.clone(), v.as_str().unwrap_or("").to_string());
        }
    }
    let b = m.get("bundles").and_then(Value::as_object).cloned().unwrap_or_default();
    let base = match b.get("base") {
        None | Some(Value::Null) => None,
        Some(x) => Some(bundle_ref(x, true)?),
    };
    let mut incr = Vec::new();
    for x in b.get("incr").and_then(Value::as_array).map(|a| a.as_slice()).unwrap_or(&[]) {
        incr.push(bundle_ref(x, false)?);
    }
    Ok(Attestation {
        cid: sd.cid(),
        signed: sd.clone(),
        entity: m.get("entity").and_then(Value::as_str).unwrap_or("").to_string(),
        root: m.get("root").and_then(Value::as_str).unwrap_or("").to_string(),
        repo_id: m.get("repo_id").and_then(Value::as_str).unwrap_or("").to_string(),
        seq: m.get("seq").and_then(Value::as_i64).unwrap_or(0),
        prev: m.get("prev").and_then(Value::as_str).map(String::from),
        refs,
        base,
        incr,
        issued_ms: issued,
        exp_ms: m.get("expMs").and_then(Value::as_i64).unwrap_or(0),
        m,
    })
}

fn attestation_rules(a: &Attestation, now_ms: i64, check_now: bool) -> R<()> {
    for (k, oid) in &a.refs {
        if !git::is_public_ref(k) {
            return refuse("non-public-ref", format!("attestation names {k} (D47: heads and tags only)"));
        }
        if oid.len() != 40 || !oid.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
            return refuse("bad-type", format!("ref {k} has a bad oid"));
        }
    }
    match a.m.get("graveyard").and_then(Value::as_object) {
        Some(g) if g.get("digest").and_then(Value::as_str).map(is_cid).unwrap_or(false) && g.get("count").and_then(Value::as_i64).map(|c| c >= 0).unwrap_or(false) => {}
        _ => return refuse("no-graveyard-digest", "attestation lacks graveyard {digest, count} (D47)"),
    }
    if a.exp_ms <= a.issued_ms || a.exp_ms - a.issued_ms > ATTEST_MAX_LIFE_MS {
        return refuse("bad-times", "attestation life must be positive and at most 24 h (D26)");
    }
    if a.issued_ms > now_ms + FUTURE_SKEW_MS {
        return refuse("bad-times", "attestation issued in the future");
    }
    if check_now && a.exp_ms <= now_ms {
        return refuse("stale", format!("attestation seq {} expired {} min ago (D26)", a.seq, (now_ms - a.exp_ms) / 60_000));
    }
    Ok(())
}

/// The repo card and attestation agree (step 3) and the repo is public (step 4).
fn card_matches(c: &Card, a: &Attestation) -> R<()> {
    let b = c.body();
    if c.kind != "repo" || c.entity != a.entity || c.root != a.root
        || b.get("repo_id").and_then(Value::as_str) != Some(a.repo_id.as_str()) || c.name != a.repo_id
    {
        return refuse("bad-entity", "repo card and attestation disagree on entity, root or repo_id");
    }
    if b.get("visibility").and_then(Value::as_str) != Some("public") || b.get("publish") != Some(&Value::Bool(true)) {
        return refuse("not-public", "repo card is not visibility public + publish true (D30/G12)");
    }
    Ok(())
}

/// Bundles (step 9) and the final ref state (step 10). Unbundles into `repo` (an initialised
/// git repo the caller owns). `fetch(cid)` returns the bytes some untrusted source served.
pub fn bundles(
    a: &Attestation,
    repo: &Path,
    fetch: &mut dyn FnMut(&str) -> Result<Vec<u8>, String>,
) -> R<BTreeMap<String, String>> {
    let mut overlay: BTreeMap<String, String> = BTreeMap::new();
    for (idx, b) in a.bundles().iter().enumerate() {
        let bytes = fetch(&b.cid).map_err(|e| Refusal { code: "bad-bundle", msg: format!("bundle {} unavailable: {e}", b.cid) })?;
        let got = crate::doc::sha256_tag(&bytes);
        if got != b.cid {
            return refuse("cid-mismatch", format!("bundle {} hashes to {got}: the source substituted its bytes", b.cid));
        }
        if bytes.len() as i64 != b.bytes {
            return refuse("bad-bundle", format!("bundle {} is {} bytes, attested {}", b.cid, bytes.len(), b.bytes));
        }
        let h = git::parse_bundle(&bytes).map_err(|e| Refusal { code: "bad-bundle", msg: format!("{e:#}") })?;
        if h.version != 2 {
            return refuse("bad-bundle", "not a v2 git bundle");
        }
        for name in h.refs.keys() {
            if !git::is_public_ref(name) {
                return refuse("non-public-ref", format!("bundle {} carries {name} (D47)", b.cid));
            }
        }
        git::check_pack(&bytes, &h).map_err(|e| Refusal { code: "bad-bundle", msg: format!("{e:#}") })?;
        if idx == 0 && !h.prerequisites.is_empty() {
            return refuse("bad-bundle", "the base bundle has prerequisites");
        }
        let tmp = tempfile::NamedTempFile::new().map_err(|e| Refusal { code: "bad-bundle", msg: e.to_string() })?;
        std::fs::write(tmp.path(), &bytes).map_err(|e| Refusal { code: "bad-bundle", msg: e.to_string() })?;
        let p = tmp.path().display().to_string();
        let unb = (|| -> anyhow::Result<()> {
            git::git(repo, &["bundle", "verify", "-q", &p])?;
            if h.refs.is_empty() {
                return Ok(());
            }
            let mut args: Vec<String> = vec!["fetch".into(), "-q".into(), "--no-tags".into(), "--no-write-fetch-head".into(), p.clone()];
            for name in h.refs.keys() {
                args.push(format!("+{name}:refs/gaia-import/{idx}/{name}"));
            }
            let a: Vec<&str> = args.iter().map(String::as_str).collect();
            git::git(repo, &a)?;
            Ok(())
        })();
        unb.map_err(|e| Refusal { code: "bad-bundle", msg: format!("bundle {} does not unbundle: {e:#}", b.cid) })?;
        for (name, oid) in h.refs {
            overlay.insert(name, oid);
        }
    }
    if overlay != a.refs {
        return refuse("refs-mismatch", format!("unbundled refs {:?} are not exactly the attested refs {:?}", overlay, a.refs));
    }
    for oid in a.refs.values() {
        if !git::has_object(repo, oid) {
            return refuse("refs-mismatch", format!("attested object {oid} is missing after unbundle"));
        }
    }
    Ok(overlay)
}

pub struct Publication {
    pub card: Card,
    pub attestation: Attestation,
    pub refs: BTreeMap<String, String>,
}

/// A whole publication, steps 1-10 in order. `repo` must be a fresh, initialised git repo.
pub fn publication(
    repo_card: &Signed,
    att: &Signed,
    prev: Option<&Signed>,
    prev_required: bool,
    seen: Option<i64>,
    now_ms: i64,
    repo: &Path,
    fetch: &mut dyn FnMut(&str) -> Result<Vec<u8>, String>,
) -> R<Publication> {
    let c = card(repo_card, now_ms)?; // 1
    let a = attestation_doc(att, now_ms)?; // 2
    card_matches(&c, &a)?; // 3, 4
    attestation_rules(&a, now_ms, true)?; // 5, 6, 7
    if let Some(s) = seen {
        if s > a.seq {
            return refuse("rollback", format!("seq {} is below seq {s} already seen", a.seq));
        }
    }
    match (&a.prev, prev) {
        (None, _) if a.seq == 1 => {}
        (None, _) => return refuse("bad-chain", "prev is null but seq is not 1"),
        (Some(p), Some(psd)) => {
            let pa = attestation_doc(psd, now_ms)?;
            if *p != pa.cid || pa.repo_id != a.repo_id || pa.seq >= a.seq {
                return refuse("bad-chain", "prev is not the CID of an older attestation of this repo");
            }
        }
        (Some(_), None) if !prev_required => {}
        (Some(_), None) => return refuse("bad-chain", "prev given but the previous attestation is not available"),
    }
    let refs = bundles(&a, repo, fetch)?; // 9, 10
    Ok(Publication { card: c, attestation: a, refs })
}

/// A whole attestation history, oldest first, for one repo under the repo card's roots.
pub fn attestation_chain(atts: &[Signed], c: &Card, roots: &[String], now_ms: i64) -> R<Vec<Attestation>> {
    let mut out: Vec<Attestation> = Vec::new();
    for (i, sd) in atts.iter().enumerate() {
        let a = attestation_doc(sd, now_ms)?;
        if a.repo_id != c.name || a.entity != c.entity || !roots.contains(&a.root) {
            return refuse("bad-entity", "attestation is not this repo's home's");
        }
        attestation_rules(&a, now_ms, i + 1 == atts.len())?;
        match out.last() {
            None if a.seq != 1 || a.prev.is_some() => return refuse("bad-seq", "attestation history does not start at seq 1"),
            None => {}
            Some(p) if a.seq <= p.seq => return refuse("rollback", "attestation seq goes backwards"),
            Some(p) if a.seq != p.seq + 1 || a.prev.as_deref() != Some(p.cid.as_str()) => {
                return refuse("bad-chain", format!("attestation seq {} does not hash-link to seq {}", a.seq, p.seq))
            }
            _ => {}
        }
        out.push(a);
    }
    if out.is_empty() {
        return refuse("bad-seq", "no attestation");
    }
    Ok(out)
}
