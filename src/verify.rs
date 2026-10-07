//! Pure verification with stable refusal codes, in the order GAIA.md section 13.4 fixes (so
//! every implementation refuses a given input with the same code). No network, no clock reads,
//! no local state: callers pass `now_ms`, `seen`, and the bytes.

use crate::doc::{sha256_tag, Signed};
use crate::{canon, did, git, sshsig};
use serde_json::{Map, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

pub const DOC_MAX_BYTES: usize = 65_536;
pub const CARD_MAX_LIFE_MS: i64 = 90 * 24 * 3600 * 1000;
pub const ATTEST_MAX_LIFE_MS: i64 = 24 * 3600 * 1000;
pub const FUTURE_SKEW_MS: i64 = 5 * 60 * 1000;
pub const KINDS: &[&str] = &["user", "org", "project", "agent", "repo", "deck"];
const CARD_FIELDS: &[&str] = &[
    "v", "type", "kind", "name", "entity", "root", "handle", "next_root_hash", "node", "body", "seq", "prev", "issuedMs", "expMs", "rotation",
];
const ATT_FIELDS: &[&str] = &[
    "v", "type", "entity", "root", "repo_id", "seq", "prev", "refs", "bundles", "graveyard", "node", "issuedMs", "expMs",
];
const CERT_FIELDS: &[&str] = &["v", "type", "iss", "aud", "cap", "expMs"];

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

fn s_of<'a>(m: &'a Map<String, Value>, k: &str) -> &'a str {
    m.get(k).and_then(Value::as_str).unwrap_or("")
}
fn i_of(m: &Map<String, Value>, k: &str) -> Option<i64> {
    m.get(k).and_then(Value::as_i64)
}

pub fn is_cid(s: &str) -> bool {
    s.len() == 71 && s.starts_with("sha256:") && s[7..].bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}
pub fn is_oid(s: &str) -> bool {
    s.len() == 40 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// `repo_id = "sha256:" + hex(SHA-256("<lineage>\n<home entity DID>"))`, no trailing newline.
pub fn repo_id(lineage: &str, entity: &str) -> String {
    sha256_tag(format!("{lineage}\n{entity}").as_bytes())
}

/// The graveyard digest (13.2): one `"<oid> <refname>\n"` line per ref, sorted bytewise, every
/// line LF-terminated; the empty set hashes the empty string. `lines` are `"<oid> <refname>"`.
pub fn graveyard_digest(lines: &[String]) -> (String, i64) {
    let mut ls: Vec<String> = lines.iter().map(|l| format!("{l}\n")).collect();
    ls.sort();
    (sha256_tag(ls.concat().as_bytes()), ls.len() as i64)
}

/// Size and canonical form: the first steps for any document. (Size first: nothing larger than
/// the cap is parsed at all.)
fn parse_doc(sd: &Signed) -> R<Map<String, Value>> {
    if sd.doc.len() > DOC_MAX_BYTES {
        return refuse("too-large", format!("doc is {} bytes, the cap is {DOC_MAX_BYTES}", sd.doc.len()));
    }
    match canon::parse_canonical(&sd.doc) {
        Ok(Value::Object(m)) => Ok(m),
        Ok(_) => refuse("not-canonical", "document is not a JSON object"),
        Err(e) => refuse("not-canonical", format!("{e:#}")),
    }
}

/// Closed top level (13.2), document step 4 of 13.4: after type/v, before the cert chain
/// (`card-wrong-document-type` is `bad-type`, not `unknown-field`, because type comes first).
fn closed(m: &Map<String, Value>, allowed: &[&str]) -> R<()> {
    match m.keys().find(|k| !allowed.contains(&k.as_str())) {
        Some(k) => refuse("unknown-field", format!("unknown top-level field {k:?}")),
        None => Ok(()),
    }
}

fn sig_ok(sd: &Signed, ns_kind: &str, signer: &str) -> bool {
    match did::decode(signer) {
        Ok(pk) => sshsig::verify(&sd.sig, &crate::doc::namespace(ns_kind), sd.doc.as_bytes(), &pk).is_ok(),
        Err(_) => false,
    }
}

/// A `gaia-cert {v, type, iss, aud, cap, expMs}` from `iss` to `aud` for `cap`, unexpired at `at`.
pub fn check_cert(cert: Option<&Value>, iss: &str, aud: &str, cap: &str, at: i64) -> R<()> {
    let bad = |m: String| Refusal { code: "bad-cert", msg: m };
    let cert = cert.ok_or_else(|| bad("certificate missing".into()))?;
    let sd = Signed::from_json(cert).map_err(|e| bad(format!("{e:#}")))?;
    let m = parse_doc(&sd).map_err(|r| bad(format!("certificate: {r}")))?;
    closed(&m, CERT_FIELDS).map_err(|r| bad(format!("certificate: {r}")))?;
    if s_of(&m, "type") != "gaia-cert" || i_of(&m, "v") != Some(1) {
        return Err(bad("not a gaia-cert v1".into()));
    }
    if s_of(&m, "iss") != iss {
        return Err(bad(format!("certificate issuer is not {iss}")));
    }
    if s_of(&m, "aud") != aud {
        return Err(bad(format!("certificate audience is not {aud}")));
    }
    if s_of(&m, "cap") != cap {
        return Err(bad(format!("certificate cap is not {cap}")));
    }
    if !sig_ok(&sd, "cert", iss) {
        return Err(bad(format!("certificate is not signed by {iss}")));
    }
    let exp = i_of(&m, "expMs").ok_or_else(|| bad("expMs missing".into()))?;
    if exp <= at {
        return refuse("cert-expired", "certificate expired");
    }
    Ok(())
}

/// Document steps 1-6 (13.4), shared by cards and attestations: 1 size, 2 canonical, 3 type + v 1,
/// 4 closed top level (the node cert's top level too), 5 the node certificate under `root`
/// (unexpired at `cert_at`), 6 the node signature.
fn signed_doc(sd: &Signed, type_: &str, ns_kind: &str, allowed: &[&str], cert_at: i64) -> R<Map<String, Value>> {
    let m = parse_doc(sd)?;
    if s_of(&m, "type") != type_ || i_of(&m, "v") != Some(1) {
        return refuse("bad-type", format!("expected a {type_} v1 document"));
    }
    closed(&m, allowed)?;
    // "the cert's top level is closed too" (13.4 step 4): a cert that parses but carries an extra
    // top-level field is unknown-field here; anything else wrong with the cert is step 5's bad-cert.
    if let Some(cdoc) = m.get("node").and_then(|n| n.get("cert")).and_then(|c| c.get("doc")).and_then(Value::as_str) {
        if let Ok(Value::Object(cm)) = canon::parse_canonical(cdoc) {
            closed(&cm, CERT_FIELDS)?;
        }
    }
    let root = s_of(&m, "root");
    let node = m.get("node").and_then(Value::as_object).ok_or_else(|| Refusal { code: "bad-cert", msg: "node missing".into() })?;
    let node_did = s_of(node, "did");
    check_cert(node.get("cert"), root, node_did, "entity.node", cert_at)?;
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
        if self.name.is_empty() {
            format!("gaia:{}:{}", self.kind, self.entity)
        } else {
            format!("gaia:{}:{}:{}", self.kind, self.entity, self.name)
        }
    }
}

fn threshold(b: &Map<String, Value>, key: &str, list: &str) -> R<()> {
    let t = b.get(key).and_then(Value::as_object).ok_or_else(|| Refusal { code: "bad-threshold", msg: format!("{key} missing") })?;
    let th = i_of(t, "threshold").unwrap_or(0);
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

fn name_ok(kind: &str, name: &str) -> bool {
    if kind != "repo" {
        return name.is_empty();
    }
    !name.is_empty() && name.len() <= 128 && name.bytes().all(|b| b.is_ascii_alphanumeric() || b"._:-".contains(&b))
}

/// The card rules (13.4). `head`: the card must be live at `now_ms`; otherwise (an earlier link
/// of a chain) it is verified as of its own `issuedMs` (13.3, historic verification).
pub fn card_at(sd: &Signed, now_ms: i64, head: bool) -> R<Card> {
    let pre = parse_doc(sd)?;
    let issued = i_of(&pre, "issuedMs").unwrap_or(0);
    let at = if head { now_ms } else { issued };
    let m = signed_doc(sd, "gaia-card", "card", CARD_FIELDS, at)?;
    let kind = s_of(&m, "kind").to_string();
    if !KINDS.contains(&kind.as_str()) {
        return refuse("bad-kind", format!("unknown kind {kind:?}"));
    }
    let repo_id_in_body = m.get("body").and_then(|b| b.get("repo_id")).and_then(Value::as_str);
    let name = match m.get("name").and_then(Value::as_str) {
        Some(n) if name_ok(&kind, n) && (kind != "repo" || repo_id_in_body == Some(n)) => n.to_string(),
        _ => return refuse("bad-name", "name must be \"\" (non-repo) or equal body.repo_id (repo)"),
    };
    let exp = i_of(&m, "expMs").ok_or_else(|| Refusal { code: "bad-times", msg: "expMs missing".into() })?;
    let issued = i_of(&m, "issuedMs").ok_or_else(|| Refusal { code: "bad-times", msg: "issuedMs missing".into() })?;
    if head && exp <= now_ms {
        return refuse("expired", "card expired");
    }
    if exp <= issued || exp - issued > CARD_MAX_LIFE_MS {
        return refuse("bad-times", "card life must be positive and at most 90 days");
    }
    if issued > now_ms + FUTURE_SKEW_MS {
        return refuse("bad-times", "card issued in the future");
    }
    if !is_cid(s_of(&m, "next_root_hash")) {
        return refuse("bad-next-root", "next_root_hash is not a sha256 CID");
    }
    let body = m.get("body").and_then(Value::as_object).cloned().unwrap_or_default();
    let entity = s_of(&m, "entity").to_string();
    match kind.as_str() {
        "org" => threshold(&body, "admins", "keys")?,
        "project" => threshold(&body, "maintainers", "members")?,
        "agent" => {
            let owner = body.get("owner").and_then(Value::as_object).ok_or_else(|| Refusal { code: "bad-cert", msg: "agent owner missing".into() })?;
            check_cert(owner.get("cert"), s_of(owner, "entity"), s_of(&body, "did"), "entity.agent", at)
                .map_err(|r| Refusal { code: "bad-cert", msg: r.msg })?;
        }
        "repo" => {
            let lineage = s_of(&body, "lineage");
            if body.get("default_branch").and_then(Value::as_str).map(str::is_empty).unwrap_or(true) || !is_oid(lineage) {
                return refuse("malformed", "a repo card body needs default_branch and a 40-hex lineage");
            }
            if s_of(&body, "repo_id") != repo_id(lineage, &entity) {
                return refuse("bad-lineage", "repo_id is not sha256(\"<lineage>\\n<entity>\")");
            }
        }
        _ => {}
    }
    Ok(Card {
        cid: sd.cid(),
        signed: sd.clone(),
        kind,
        name,
        handle: s_of(&m, "handle").to_string(),
        entity,
        root: s_of(&m, "root").to_string(),
        seq: i_of(&m, "seq").unwrap_or(0),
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

fn rotation_sig_ok(sig: &str, signer: &str, msg: &str) -> bool {
    match did::decode(signer) {
        Ok(pk) => sshsig::verify(sig, &crate::doc::namespace("rotation"), msg.as_bytes(), &pk).is_ok(),
        Err(_) => false,
    }
}

/// A verified entity chain: its links (for "root at time t") and its head.
#[derive(Clone, Debug)]
pub struct EntityChain {
    pub links: Vec<Card>,
}
impl EntityChain {
    pub fn head(&self) -> &Card {
        self.links.last().unwrap()
    }
    pub fn entity(&self) -> &str {
        &self.head().entity
    }
    pub fn current_root(&self) -> &str {
        &self.head().root
    }
    /// The entity's root as of time `t`: the root of the newest link issued at or before `t`.
    pub fn root_at(&self, t: i64) -> Option<&str> {
        self.links.iter().filter(|c| c.issued_ms <= t).last().map(|c| c.root.as_str())
    }
}

fn links(cards: &[Signed], now_ms: i64) -> R<Vec<Card>> {
    if cards.is_empty() {
        return refuse("bad-seq", "empty card chain");
    }
    cards.iter().enumerate().map(|(i, sd)| card_at(sd, now_ms, i + 1 == cards.len())).collect()
}

/// A non-repo (entity) chain from the inception root.
pub fn entity_chain(cards: &[Signed], now_ms: i64) -> R<EntityChain> {
    let ls = links(cards, now_ms)?;
    walk(&ls, None)?;
    if ls[0].kind == "repo" {
        return refuse("bad-kind", "an entity chain cannot be a repo chain");
    }
    Ok(EntityChain { links: ls })
}

/// A card chain, oldest first. A repo chain needs the entity chain it is bound to (13.3).
pub fn chain(cards: &[Signed], entity: Option<&[Signed]>, now_ms: i64) -> R<Card> {
    let ls = links(cards, now_ms)?;
    let ec = if ls[0].kind == "repo" {
        match entity {
            None | Some([]) => return refuse("unknown-entity", "a repo chain needs its home's entity chain"),
            Some(e) => Some(entity_chain(e, now_ms)?),
        }
    } else {
        None
    };
    walk(&ls, ec.as_ref())?;
    Ok(ls.last().unwrap().clone())
}

fn walk(ls: &[Card], ec: Option<&EntityChain>) -> R<()> {
    let first = &ls[0];
    if first.seq != 1 || first.m.get("prev") != Some(&Value::Null) {
        return refuse("bad-seq", format!("the first card must be seq 1 with prev null (got seq {})", first.seq));
    }
    if ec.is_none() && first.entity != first.root {
        return refuse("bad-entity", "the first card's entity must be its root (the inception root)");
    }
    if let Some(ec) = ec {
        if ec.entity() != first.entity {
            return refuse("bad-entity", "the entity chain is another entity's");
        }
        bound(first, ec)?;
    }
    for w in ls.windows(2) {
        let (p, c) = (&w[0], &w[1]);
        if c.seq <= p.seq {
            return refuse("rollback", format!("seq {} after seq {}", c.seq, p.seq));
        }
        if c.seq != p.seq + 1 || c.m.get("prev").and_then(Value::as_str) != Some(p.cid.as_str()) {
            return refuse("bad-chain", format!("seq {} does not hash-link to seq {}", c.seq, p.seq));
        }
        if c.entity != p.entity || c.name != p.name {
            return refuse("bad-entity", "the chain changes entity");
        }
        if c.kind != p.kind {
            return refuse("bad-kind", "the chain changes kind");
        }
        match ec {
            Some(ec) => bound(c, ec)?,
            None if c.root != p.root => rotation(p, c)?,
            None => {}
        }
    }
    Ok(())
}

/// A repo card is signed under its entity's root as of the card's issue time (13.3).
fn bound(c: &Card, ec: &EntityChain) -> R<()> {
    match ec.root_at(c.issued_ms) {
        Some(r) if r == c.root => Ok(()),
        _ => refuse("stale-root", format!("repo card seq {} is not under the entity's root of its time", c.seq)),
    }
}

fn rotation(p: &Card, c: &Card) -> R<()> {
    let r = match c.m.get("rotation").and_then(Value::as_object) {
        Some(r) if r.get("from").and_then(Value::as_str) == Some(&p.root) && r.get("to").and_then(Value::as_str) == Some(&c.root) => r,
        _ => return refuse("root-changed", format!("root changed {} -> {} without a matching rotation: possible hijack", p.root, c.root)),
    };
    let stmt = rotation_statement(&c.entity, &p.root, &c.root, c.seq);
    match r.get("kind").and_then(Value::as_str) {
        Some("prerotation") => {
            if sha256_tag(c.root.as_bytes()) != s_of(&p.m, "next_root_hash") {
                return refuse("rotation-not-committed", "the new root is not the one pre-committed by next_root_hash (D24)");
            }
            if !rotation_sig_ok(s_of(r, "sig"), &c.root, &stmt) {
                return refuse("bad-rotation", "rotation statement is not signed by the new root");
            }
            Ok(())
        }
        Some("threshold") if c.kind == "project" => {
            let pb = p.body();
            let maint = pb.get("maintainers").and_then(Value::as_object).cloned().unwrap_or_default();
            let th = i_of(&maint, "threshold").unwrap_or(i64::MAX);
            let members: BTreeSet<&str> = maint.get("members").and_then(Value::as_array).map(|a| a.iter().filter_map(Value::as_str).collect()).unwrap_or_default();
            let mut ok = BTreeSet::new();
            for a in r.get("approvals").and_then(Value::as_array).map(|a| a.as_slice()).unwrap_or(&[]) {
                let by = a.get("by").and_then(Value::as_str).unwrap_or("");
                if members.contains(by) && rotation_sig_ok(a.get("sig").and_then(Value::as_str).unwrap_or(""), by, &stmt) {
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
    let bytes = i_of(m, "bytes").ok_or_else(|| bad("bundle bytes missing"))?;
    if base {
        Ok(BundleRef { cid, from: None, to: i_of(m, "seq").ok_or_else(|| bad("base seq missing"))?, bytes })
    } else {
        let from = i_of(m, "from").ok_or_else(|| bad("incr from missing"))?;
        let to = i_of(m, "to").ok_or_else(|| bad("incr to missing"))?;
        Ok(BundleRef { cid, from: Some(from), to, bytes })
    }
}

/// Attestation steps 1-6 (size, canonical, closed top level, type, cert chain, signature), the
/// node cert checked at `cert_at` (now for the head, its own issuedMs for history).
pub fn attestation_doc(sd: &Signed, cert_at: i64) -> R<Attestation> {
    let m = signed_doc(sd, "gaia-attestation", "attestation", ATT_FIELDS, cert_at)?;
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
        entity: s_of(&m, "entity").to_string(),
        root: s_of(&m, "root").to_string(),
        repo_id: s_of(&m, "repo_id").to_string(),
        seq: i_of(&m, "seq").unwrap_or(0),
        prev: m.get("prev").and_then(Value::as_str).map(String::from),
        refs,
        base,
        incr,
        issued_ms: i_of(&m, "issuedMs").unwrap_or(0),
        exp_ms: i_of(&m, "expMs").unwrap_or(0),
        m,
    })
}

/// Refs heads/tags only, graveyard present, times; `stale` only for the head.
fn attestation_rules(a: &Attestation, now_ms: i64, head: bool) -> R<()> {
    for (k, oid) in &a.refs {
        if !git::is_public_ref(k) {
            return refuse("non-public-ref", format!("attestation names {k} (D47: heads and tags only)"));
        }
        if !is_oid(oid) {
            return refuse("malformed", format!("ref {k} has a bad oid"));
        }
    }
    match a.m.get("graveyard").and_then(Value::as_object) {
        Some(g) if g.get("digest").and_then(Value::as_str).map(is_cid).unwrap_or(false) && i_of(g, "count").map(|c| c >= 0).unwrap_or(false) => {}
        _ => return refuse("no-graveyard-digest", "attestation lacks graveyard {digest, count} (D47)"),
    }
    if a.exp_ms <= a.issued_ms || a.exp_ms - a.issued_ms > ATTEST_MAX_LIFE_MS {
        return refuse("bad-times", "attestation life must be positive and at most 24 h (D26)");
    }
    if a.issued_ms > now_ms + FUTURE_SKEW_MS {
        return refuse("bad-times", "attestation issued in the future");
    }
    if head && a.exp_ms <= now_ms {
        return refuse("stale", format!("attestation seq {} expired {} min ago (D26)", a.seq, (now_ms - a.exp_ms) / 60_000));
    }
    Ok(())
}

/// Bundles (step 10) and the final ref state (step 11). Unbundles into `repo`.
pub fn bundles(a: &Attestation, repo: &Path, fetch: &mut dyn FnMut(&str) -> Result<Vec<u8>, String>) -> R<BTreeMap<String, String>> {
    let mut overlay: BTreeMap<String, String> = BTreeMap::new();
    for (idx, b) in a.bundles().iter().enumerate() {
        let bytes = fetch(&b.cid).map_err(|e| Refusal { code: "bad-bundle", msg: format!("bundle {} unavailable: {e}", b.cid) })?;
        let got = sha256_tag(&bytes);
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
        return refuse("refs-mismatch", format!("unbundled refs {overlay:?} are not exactly the attested refs {:?}", a.refs));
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
    pub entity: EntityChain,
    pub refs: BTreeMap<String, String>,
    /// The vectors' `chain` fact: "none" (seq 1), "one-link" (prev only), "full" (whole history),
    /// or "unchecked" (seq > 1 and no earlier attestation available).
    pub prev_link: String,
}

pub struct PubInput<'a> {
    /// The repo card chain, oldest first (just the head is accepted too).
    pub repo_cards: &'a [Signed],
    pub attestation: &'a Signed,
    pub entity_chain: &'a [Signed],
    /// Earlier attestations, oldest first: the whole history (seq 1..n-1) or just seq n-1.
    pub history: &'a [Signed],
    /// Refuse (`bad-chain`) a seq > 1 attestation that comes without its predecessor.
    pub prev_required: bool,
    /// `history` is the whole chain from seq 1 (from the history route), not just seq n-1.
    pub full_history: bool,
    pub seen: Option<i64>,
    pub now_ms: i64,
}

/// A whole publication, steps 1-12 of 13.4. `repo` must be a fresh, initialised git repo.
pub fn publication(p: &PubInput, repo: &Path, fetch: &mut dyn FnMut(&str) -> Result<Vec<u8>, String>) -> R<Publication> {
    let now = p.now_ms;
    // 1 the repo card (card rules; its chain is walked in step 4 once the entity is known)
    let card_links: Vec<Card> = links(p.repo_cards, now)?;
    let c = card_links.last().unwrap().clone();
    // 2 the attestation (steps 1-6 of the card rules)
    let a = attestation_doc(p.attestation, now)?;
    // 3 the card and the attestation agree
    let body = c.body();
    if c.kind != "repo" || c.entity != a.entity || c.root != a.root || s_of(&body, "repo_id") != a.repo_id || c.name != a.repo_id {
        return refuse("bad-entity", "repo card and attestation disagree on entity, root or repo_id");
    }
    // 4 entity binding (13.3)
    if p.entity_chain.is_empty() {
        return refuse("unknown-entity", "no entity chain for the home");
    }
    let ec = entity_chain(p.entity_chain, now)?;
    if ec.entity() != c.entity {
        return refuse("bad-entity", "the entity chain is another entity's");
    }
    if card_links.len() > 1 || card_links[0].seq == 1 {
        walk(&card_links, Some(&ec))?;
    }
    if c.root != ec.current_root() || a.root != ec.current_root() {
        return refuse("stale-root", "repo card or attestation not signed under the entity's CURRENT root");
    }
    // 5 public + publish
    if s_of(&body, "visibility") != "public" || body.get("publish") != Some(&Value::Bool(true)) {
        return refuse("not-public", "repo card is not visibility public + publish true (D30/G12)");
    }
    // 6-8 refs, graveyard, times, freshness
    attestation_rules(&a, now, true)?;
    // 9 seen, chain link / history, deletions
    if let Some(s) = p.seen {
        if s > a.seq {
            return refuse("rollback", format!("seq {} is below seq {s} already seen", a.seq));
        }
    }
    let mut hist: Vec<Attestation> = Vec::new();
    for sd in p.history {
        let pre = attestation_doc_issued(sd)?;
        hist.push(pre);
    }
    let prev_link;
    match (&a.prev, hist.last()) {
        (None, _) if a.seq == 1 => prev_link = "none".to_string(),
        (None, _) => return refuse("bad-chain", "prev is null but seq is not 1"),
        (Some(_), None) if !p.prev_required => prev_link = "unchecked".to_string(),
        (Some(_), None) => return refuse("bad-chain", "prev given but the previous attestation is not available"),
        (Some(pc), Some(last)) => {
            if *pc != last.cid || last.repo_id != a.repo_id || last.seq != a.seq - 1 {
                return refuse("bad-chain", "prev is not the CID of the previous attestation of this repo");
            }
            // the earlier history, link by link, as of each link's own time
            let full = p.full_history && hist.first().map(|h| h.seq == 1).unwrap_or(false);
            for w in hist.windows(2) {
                if w[1].seq != w[0].seq + 1 || w[1].prev.as_deref() != Some(w[0].cid.as_str()) || w[1].repo_id != a.repo_id {
                    return refuse("bad-chain", format!("history seq {} does not chain to seq {}", w[1].seq, w[0].seq));
                }
            }
            if let Some(h0) = hist.first() {
                if h0.seq == 1 && h0.prev.is_some() {
                    return refuse("bad-chain", "history seq 1 has a prev");
                }
            }
            for h in &hist {
                if h.repo_id != a.repo_id || h.entity != a.entity {
                    return refuse("bad-chain", "history is another repo's");
                }
                attestation_rules(h, h.issued_ms, false)?;
                if ec.root_at(h.issued_ms) != Some(h.root.as_str()) {
                    return refuse("stale-root", format!("history seq {} is not under the entity's root of its time", h.seq));
                }
            }
            let deleted: Vec<&String> = last.refs.keys().filter(|k| !a.refs.contains_key(*k)).collect();
            if !deleted.is_empty() && (a.base.as_ref().map(|b| b.to) != Some(a.seq) || !a.incr.is_empty()) {
                return refuse("deletion-needs-new-base", format!("refs {deleted:?} were deleted without a new base"));
            }
            prev_link = if full { "full".to_string() } else { "one-link".to_string() };
        }
    }
    // 10, 11 bundles and the exact ref state
    let refs = bundles(&a, repo, fetch)?;
    // 12 lineage of refs/heads/<default_branch>
    let branch = format!("refs/heads/{}", s_of(&body, "default_branch"));
    let lineage_ok = match refs.get(&branch) {
        Some(oid) => git::root_commit(repo, oid).map(|r| r == s_of(&body, "lineage")).unwrap_or(false),
        None => false,
    };
    if !lineage_ok {
        return refuse("bad-lineage", format!("the first-parent root of {branch} is not the card's lineage"));
    }
    Ok(Publication { card: c, attestation: a, entity: ec, refs, prev_link })
}

/// A historic attestation: signature chain checked as of its own issuedMs.
fn attestation_doc_issued(sd: &Signed) -> R<Attestation> {
    let issued = canon::parse_canonical(&sd.doc).ok().and_then(|v| v["issuedMs"].as_i64()).unwrap_or(0);
    attestation_doc(sd, issued)
}

// ------------------------------------------------------------------ sources (13.5)

#[derive(Debug, PartialEq)]
pub struct SourcesVerdict {
    pub seq: i64,
    pub head: usize,
    pub lagging: Vec<usize>,
    pub warnings: Vec<&'static str>,
}

/// Reconcile the head attestations served by several sources. Each must verify (as of its own
/// issuedMs; freshness is the publication check's job), name the same repo and entity; the highest
/// seq wins, lower ones are lagging; two different attestations at one seq, or one at seq+1 that
/// does not chain to another source's seq, are `equivocation`.
pub fn sources(atts: &[Signed]) -> R<SourcesVerdict> {
    if atts.is_empty() {
        return refuse("bad-seq", "no source answered");
    }
    let parsed: Vec<Attestation> = atts.iter().map(attestation_doc_issued).collect::<R<_>>()?;
    for a in &parsed[1..] {
        if a.repo_id != parsed[0].repo_id || a.entity != parsed[0].entity {
            return refuse("bad-entity", "sources disagree on the repo or its home");
        }
    }
    for (i, x) in parsed.iter().enumerate() {
        for y in &parsed[i + 1..] {
            if x.seq == y.seq && x.cid != y.cid {
                return refuse("equivocation", format!("two different attestations at seq {}", x.seq));
            }
            for (lo, hi) in [(x, y), (y, x)] {
                if hi.seq == lo.seq + 1 && hi.prev.as_deref() != Some(lo.cid.as_str()) {
                    return refuse("equivocation", format!("seq {} does not chain to another source's seq {}", hi.seq, lo.seq));
                }
            }
        }
    }
    let max = parsed.iter().map(|a| a.seq).max().unwrap();
    let head = parsed.iter().position(|a| a.seq == max).unwrap();
    let lagging = parsed.iter().enumerate().filter(|(_, a)| a.seq < max).map(|(i, _)| i).collect();
    let warnings = if parsed.len() < 2 { vec!["single-source"] } else { vec![] };
    Ok(SourcesVerdict { seq: max, head, lagging, warnings })
}
