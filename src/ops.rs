//! The commands' logic: publish and fetch cards and repos against an anchor. Everything that
//! comes back from an anchor is re-verified (fail closed, D44); a failed check is a `Refusal`
//! that the CLI prints as `INTEGRITY ERROR <code>` and exits 4.

use crate::anchor::{enc, Anchor, AnchorError};
use crate::card::{self, CardInput};
use crate::doc::{sha256_tag, Signed};
use crate::git;
use crate::keys::{self, Identity};
use crate::state::State;
use crate::verify::{self, refuse, Attestation, Card, Refusal};
use anyhow::{anyhow, bail, Context, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::path::Path;

pub const DAY_MS: i64 = 86_400_000;

pub struct Opts {
    pub insecure: bool,
    pub now_ms: i64,
}

/// Turn a refusal into an error, or, with `--insecure`, into a loud warning.
fn gate(r: Result<(), Refusal>, o: &Opts) -> Result<()> {
    match r {
        Ok(()) => Ok(()),
        Err(e) if o.insecure => {
            eprintln!("INSECURE: ignoring integrity failure {e}");
            Ok(())
        }
        Err(e) => Err(e.into()),
    }
}

fn is_404(e: &anyhow::Error) -> bool {
    e.downcast_ref::<AnchorError>().map(|x| x.status == 404).unwrap_or(false)
}

fn seq_of(sd: &Signed) -> i64 {
    crate::canon::parse_canonical(&sd.doc).ok().and_then(|v| v["seq"].as_i64()).unwrap_or(0)
}

fn signed_list(v: &Value) -> Result<Vec<Signed>> {
    let arr = v.as_array().ok_or_else(|| anyhow!("anchor answer is not a list of signed documents"))?;
    let mut out: Vec<Signed> = arr.iter().map(Signed::from_json).collect::<Result<_>>()?;
    out.sort_by_key(seq_of);
    Ok(out)
}

// ---------------------------------------------------------------- cards

fn card_path(entity: &str, kind: &str, name: &str) -> String {
    let mut p = format!("/v1/gaia/cards/{}/{}?history=1", enc(entity), enc(kind));
    if !name.is_empty() {
        p.push_str(&format!("&name={}", enc(name)));
    }
    p
}

/// Fetch a card's whole history and verify it as a chain from the inception root.
pub fn fetch_card_chain(a: &Anchor, entity: &str, kind: &str, name: &str, now_ms: i64) -> Result<Option<Card>> {
    let ans = match a.get(&card_path(entity, kind, name)) {
        Ok(v) => v,
        Err(e) if is_404(&e) => return Ok(None),
        Err(e) => return Err(e),
    };
    let chain = signed_list(&ans["versions"]).context("card history")?;
    let c = verify::chain(&chain, now_ms)?;
    if c.entity != entity || c.kind != kind || c.name != name {
        return Err(Refusal { code: "bad-entity", msg: format!("asked for {kind} card of {entity}, got {}", c.id()) }.into());
    }
    Ok(Some(c))
}

/// Local-state checks on a verified card: rollback against the highest seq seen, TOFU pin.
pub fn accept_card(c: &Card, st: &mut State, o: &Opts) -> Result<()> {
    let key = format!("card:{}", c.id());
    gate(
        if c.seq < st.seen(&key) {
            refuse("rollback", format!("card {} seq {} is below seq {} already seen", c.id(), c.seq, st.seen(&key)))
        } else {
            Ok(())
        },
        o,
    )?;
    st.set_seen(&key, c.seq);
    // The chain was verified from the inception root (entity id), so the current root is either
    // the inception root or reached by verified rotations: the pin follows it.
    st.set_pin(&c.entity, &c.root);
    Ok(())
}

/// The node cert, cached beside the identity and renewed by the root near expiry.
pub fn node_cert(id: &Identity, now_ms: i64) -> Result<Signed> {
    let p = id.dir.join("node-cert.json");
    if let Ok(t) = std::fs::read_to_string(&p) {
        let sd = Signed::from_json(&serde_json::from_str(&t)?)?;
        if verify::check_cert(Some(&sd.to_json()), &id.root, &id.node, "entity.node", now_ms + 30 * DAY_MS).is_ok() {
            return Ok(sd);
        }
    }
    let root = id.root_key()?;
    let sd = card::make_cert(&root, &id.node, "entity.node", now_ms + 180 * DAY_MS)?;
    std::fs::write(&p, serde_json::to_string_pretty(&sd.to_json())?)?;
    Ok(sd)
}

pub struct CardSpec {
    pub kind: String,
    pub name: String,
    pub handle: String,
    pub body: Value,
    pub life_days: i64,
}

/// Build and sign the next version of one of our cards, given the verified current head.
pub fn next_card(id: &Identity, cur: Option<&Card>, spec: &CardSpec, now_ms: i64) -> Result<Signed> {
    let (seq, prev) = match cur {
        Some(c) if c.root != id.root => bail!("the published chain is under root {}, ours is {}", c.root, id.root),
        Some(c) => (c.seq + 1, Some(c.cid.clone())),
        None => (1, None),
    };
    let cert = node_cert(id, now_ms)?;
    let v = card::build_card(&CardInput {
        kind: &spec.kind,
        name: &spec.name,
        entity: &id.entity,
        root: &id.root,
        handle: &spec.handle,
        next_root_hash: &keys::next_root_hash(&id.next_root),
        node_did: &id.node,
        cert: &cert,
        body: spec.body.clone(),
        seq,
        prev,
        issued_ms: now_ms,
        exp_ms: now_ms + spec.life_days.clamp(1, 90) * DAY_MS,
        rotation: None,
    });
    let sd = Signed::sign(&id.node_key()?, "card", &v)?;
    verify::card(&sd, now_ms).map_err(|e| anyhow!("self-check of the card we built failed: {e}"))?;
    Ok(sd)
}

pub fn publish_card(a: &Anchor, id: &Identity, spec: &CardSpec, now_ms: i64) -> Result<Value> {
    let cur = fetch_card_chain(a, &id.entity, &spec.kind, &spec.name, now_ms)?;
    let sd = next_card(id, cur.as_ref(), spec, now_ms)?;
    a.post("/v1/gaia/cards", &json!({"card": sd.to_json()}))
}

/// Search the anchor. Each hit is verified on its own and dropped (loudly) if it fails.
pub fn search(a: &Anchor, q: &str, now_ms: i64) -> Result<Vec<(Card, String)>> {
    let ans = a.get(&format!("/v1/gaia/search?q={}", enc(q)))?;
    let mut out = Vec::new();
    for r in ans["results"].as_array().cloned().unwrap_or_default() {
        let sd = match r.get("card").map(Signed::from_json) {
            Some(Ok(sd)) => sd,
            _ => {
                eprintln!("dropping a search hit without a signed card");
                continue;
            }
        };
        match verify::card(&sd, now_ms) {
            Ok(c) => out.push((c, r["level"].as_str().unwrap_or("unverified").to_string())),
            Err(e) => eprintln!("dropping a search hit that does not verify: {e}"),
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------- repos

/// The repo's own publication policy (G12): published only if the repo says so itself.
pub fn repo_is_public(dir: &Path) -> bool {
    let get = |k: &str| git::git(dir, &["config", "--get", k]).map(|s| s.trim().to_string()).unwrap_or_default();
    get("gaia.visibility") == "public" && get("gaia.publish") == "true"
}

/// What an anchor says about a repo, verified: the repo card chain and attestation history.
pub struct RepoMeta {
    pub card: Card,
    pub chain: Vec<Attestation>,
    pub card_docs: Vec<Signed>,
    pub att_docs: Vec<Signed>,
}

pub fn fetch_repo_meta(a: &Anchor, repo_id: &str, now_ms: i64) -> Result<Option<RepoMeta>> {
    let ans = match a.get(&format!("/v1/gaia/repos/{}", enc(repo_id))) {
        Ok(v) => v,
        Err(e) if is_404(&e) => return Ok(None),
        Err(e) => return Err(e),
    };
    let head_card = Signed::from_json(&ans["repoCard"]).context("anchor answer: repoCard")?;
    let head_att = Signed::from_json(&ans["attestation"]).context("anchor answer: attestation")?;
    // The served card must itself verify and be THIS repo's card before we follow its entity.
    let hc = verify::card(&head_card, now_ms)?;
    if hc.kind != "repo" || hc.name != repo_id {
        return Err(Refusal { code: "bad-entity", msg: format!("asked for repo {repo_id}, the anchor served {}", hc.id()) }.into());
    }
    // The repo card's whole history comes from the card route, filed under (entity, repo, repo_id).
    let entity = hc.entity.clone();
    let card_docs = signed_list(&a.get(&card_path(&entity, "repo", repo_id))?["versions"]).context("repo card history")?;
    let card = verify::chain(&card_docs, now_ms)?;
    if card.kind != "repo" || card.name != repo_id || card.entity != entity {
        return Err(Refusal { code: "bad-entity", msg: format!("asked for repo {repo_id}, got {}", card.id()) }.into());
    }
    if card.cid != head_card.cid() {
        return Err(Refusal { code: "bad-chain", msg: "the repo answer's card is not the newest card of its history".into() }.into());
    }
    // The newest attestation and, when seq > 1, the previous one (`?seq=N`); if the anchor
    // cannot serve it, a seq > 1 publication fails closed with bad-chain.
    let head = verify::attestation_doc(&head_att, now_ms)?;
    let mut att_docs = vec![head_att.clone()];
    if head.seq > 1 {
        if let Ok(p) = a.get(&format!("/v1/gaia/repos/{}?seq={}", enc(repo_id), head.seq - 1)) {
            if let Ok(sd) = Signed::from_json(&p["attestation"]) {
                if seq_of(&sd) == head.seq - 1 {
                    att_docs.insert(0, sd);
                }
            }
        }
    }
    let chain = att_docs.iter().map(|sd| verify::attestation_doc(sd, now_ms)).collect::<Result<Vec<_>, _>>()?;
    Ok(Some(RepoMeta { card, chain, card_docs, att_docs }))
}

pub struct Verified {
    pub meta: RepoMeta,
    pub refs: BTreeMap<String, String>,
    pub home: Option<Card>,
    pub prev_link: String,
}

/// Fetch + verify a public repo into `dest` (created, must not exist): card chain, the home
/// entity's card, attestation chain, rollback vs local state, freshness, every bundle, the exact
/// ref state, and the lineage (`repo_id` = sha256(root commit + home)).
pub fn fetch_repo(a: &Anchor, repo_id: &str, dest: &Path, st: &mut State, o: &Opts) -> Result<Verified> {
    let meta = fetch_repo_meta(a, repo_id, o.now_ms)?
        .ok_or_else(|| anyhow!("the anchor has no repo {repo_id}"))?;
    accept_card(&meta.card, st, o)?;
    // The home entity's own card, if it has one, must agree on the current root.
    let mut home = None;
    for kind in ["user", "org", "project"] {
        if let Some(ec) = fetch_card_chain(a, &meta.card.entity, kind, "", o.now_ms)? {
            gate(
                if ec.root != meta.card.root {
                    refuse("bad-cert", format!("repo card root {} is not the home's current root {}", meta.card.root, ec.root))
                } else {
                    Ok(())
                },
                o,
            )?;
            accept_card(&ec, st, o)?;
            home = Some(ec);
            break;
        }
    }
    let n = meta.att_docs.len();
    let head = meta.att_docs.last().unwrap().clone();
    let head_seq = seq_of(&head);
    // The previous attestation: from the anchor if it served one, else the one this reader
    // verified last time. Same seq but different bytes is equivocation.
    let mut prev = if n >= 2 { Some(meta.att_docs[n - 2].clone()) } else { None };
    if let Some(last) = st.last_attestation(repo_id) {
        let ls = seq_of(&last);
        if ls == head_seq && last.cid() != head.cid() && !o.insecure {
            return Err(Refusal { code: "bad-chain", msg: format!("the anchor serves a different seq {head_seq} attestation than this reader verified before (equivocation)") }.into());
        }
        if prev.is_none() && ls == head_seq - 1 {
            prev = Some(last);
        }
    }
    let prev_link = match (&prev, head_seq) {
        (_, 1) => "seq 1 (no prev)".to_string(),
        (Some(_), _) => "checked".to_string(),
        (None, _) => "UNCHECKED: the anchor serves no attestation history and this reader has not seen seq-1".to_string(),
    };
    let key = format!("repo:{repo_id}");
    let seen = Some(st.seen(&key)).filter(|s| *s > 0);
    std::fs::create_dir(dest).with_context(|| format!("creating {}", dest.display()))?;
    git::git(dest, &["init", "-q"])?;
    let mut fetch = |cid: &str| -> Result<Vec<u8>, String> {
        a.get_bytes(&format!("/v1/gaia/bundles/{}", enc(cid))).map_err(|e| format!("{e:#}"))
    };
    let now = if o.insecure { meta.chain.last().map(|x| x.issued_ms).unwrap_or(o.now_ms) } else { o.now_ms };
    let p = verify::publication(&meta.card.signed, &head, prev.as_ref(), false, if o.insecure { None } else { seen }, now, dest, &mut fetch)?;
    if o.insecure && meta.chain.last().map(|x| x.exp_ms <= o.now_ms).unwrap_or(false) {
        eprintln!("INSECURE: the newest attestation is stale; verified as of its issue time");
    }
    // The lineage: repo_id must be sha256(root commit + "\n" + home entity).
    let branch = p.refs.keys().find(|k| *k == "refs/heads/main").or_else(|| p.refs.keys().find(|k| k.starts_with("refs/heads/")))
        .cloned().ok_or_else(|| anyhow!("no branch attested"))?;
    let root = git::root_commit(dest, &p.refs[&branch])?;
    if git::repo_id(&root, &meta.card.entity) != repo_id {
        return Err(Refusal { code: "bad-lineage", msg: format!("repo_id is not sha256(root commit {root} + home): wrong lineage or wrong home") }.into());
    }
    // Write exactly the attested refs; drop the import namespace; check out the branch.
    for (name, oid) in &p.refs {
        git::git(dest, &["update-ref", name, oid])?;
    }
    for r in git::git(dest, &["for-each-ref", "--format=%(refname)", "refs/gaia-import"])?.lines() {
        git::git(dest, &["update-ref", "-d", r])?;
    }
    git::git(dest, &["symbolic-ref", "HEAD", &branch])?;
    git::git(dest, &["reset", "-q", "--hard"])?;
    git::git(dest, &["config", "gaia.repo-id", repo_id])?;
    git::git(dest, &["config", "gaia.anchor", &a.base])?;
    st.set_seen(&key, p.attestation.seq);
    st.set_last_attestation(repo_id, &head);
    Ok(Verified { meta, refs: p.refs, home, prev_link })
}

pub struct PublishReport {
    pub repo_id: String,
    pub seq: i64,
    pub attestation_cid: String,
    pub new_bundles: Vec<(String, usize)>,
    pub answer: Value,
}

/// Publish (or re-attest) a public repo: card (when new or near expiry), attestation, bundles.
pub fn publish_repo(a: &Anchor, id: &Identity, dir: &Path, name: &str, rebase: bool, now_ms: i64) -> Result<PublishReport> {
    if !repo_is_public(dir) {
        return Err(Refusal {
            code: "not-public",
            msg: format!(
                "refusing to publish {}: the repo is not marked public (git config gaia.visibility public; git config gaia.publish true). \
                 Publishing is irreversible (G12).",
                dir.display()
            ),
        }
        .into());
    }
    let refs = git::public_refs(dir)?;
    if refs.is_empty() {
        bail!("nothing to publish: no branches or tags");
    }
    let head_branch = git::git(dir, &["symbolic-ref", "-q", "HEAD"]).map(|s| s.trim().to_string()).ok()
        .filter(|b| refs.contains_key(b))
        .or_else(|| refs.keys().find(|k| k.starts_with("refs/heads/")).cloned())
        .ok_or_else(|| anyhow!("no branch to take the lineage from"))?;
    let lineage = git::root_commit(dir, &head_branch)?;
    let repo_id = git::repo_id(&lineage, &id.entity);
    let graveyard = git::graveyard(dir)?;

    let prev = fetch_repo_meta(a, &repo_id, now_ms)?;
    let prev_head = prev.as_ref().and_then(|m| m.chain.last().cloned());
    if let Some(p) = &prev_head {
        if p.root != id.root {
            bail!("the published attestations are under root {}, ours is {}", p.root, id.root);
        }
    }
    let seq = prev_head.as_ref().map(|p| p.seq + 1).unwrap_or(1);

    let tmpd = tempfile::tempdir()?;
    let mut new_bundles: Vec<(String, Vec<u8>)> = Vec::new();
    let mut base = prev_head.as_ref().filter(|_| !rebase).and_then(|p| p.base.clone());
    let mut incr = if base.is_some() { prev_head.as_ref().unwrap().incr.clone() } else { Vec::new() };
    if base.is_none() {
        let names: Vec<String> = refs.keys().cloned().collect();
        let bytes = git::cut_bundle(dir, &names, &[], &tmpd.path().join("base.bundle"))?;
        let cid = sha256_tag(&bytes);
        base = Some(verify::BundleRef { cid: cid.clone(), from: None, to: seq, bytes: bytes.len() as i64 });
        incr.clear();
        new_bundles.push((cid, bytes));
    } else {
        let p = prev_head.as_ref().unwrap();
        let deleted: Vec<&String> = p.refs.keys().filter(|k| !refs.contains_key(*k)).collect();
        if !deleted.is_empty() {
            bail!("refs deleted since the last attestation ({deleted:?}): an increment cannot express a deletion; re-run with --rebase");
        }
        let changed: Vec<String> = refs.iter().filter(|(k, v)| p.refs.get(*k) != Some(*v)).map(|(k, _)| k.clone()).collect();
        if !changed.is_empty() {
            let exclude: std::collections::BTreeSet<String> = p.refs.values().filter(|o| git::has_object(dir, o)).cloned().collect();
            let exclude: Vec<String> = exclude.into_iter().collect();
            let bytes = git::cut_bundle(dir, &changed, &exclude, &tmpd.path().join("incr.bundle"))?;
            let cid = sha256_tag(&bytes);
            incr.push(verify::BundleRef { cid: cid.clone(), from: Some(p.seq), to: seq, bytes: bytes.len() as i64 });
            new_bundles.push((cid, bytes));
        }
    }
    let base = base.unwrap();
    let bundles = json!({
        "base": {"cid": base.cid, "seq": base.to, "bytes": base.bytes},
        "incr": incr.iter().map(|x| json!({"cid": x.cid, "from": x.from, "to": x.to, "bytes": x.bytes})).collect::<Vec<_>>(),
    });

    let cert = node_cert(id, now_ms)?;
    let node_key = id.node_key()?;
    let need_card = match &prev { Some(m) => m.card.exp_ms - now_ms < 7 * DAY_MS || m.card.root != id.root, None => true };
    let card_sd = if need_card {
        next_card(id, prev.as_ref().map(|m| &m.card), &CardSpec {
            kind: "repo".into(),
            name: repo_id.clone(),
            handle: name.into(),
            body: json!({"repo_id": repo_id, "visibility": "public", "publish": true, "home": id.entity, "name": name, "lineage": lineage}),
            life_days: 90,
        }, now_ms)?
    } else {
        prev.as_ref().unwrap().card.signed.clone()
    };
    let att = card::build_attestation(&id.entity, &id.root, &repo_id, seq, prev_head.as_ref().map(|p| p.cid.clone()),
        &refs, bundles, graveyard, &id.node, &cert, now_ms, now_ms + verify::ATTEST_MAX_LIFE_MS);
    let att_sd = Signed::sign(&node_key, "attestation", &att)?;
    // Self-check: verify our own publication exactly as a reader would, from the bytes we cut.
    {
        let check = tempfile::tempdir()?;
        git::git(check.path(), &["init", "-q"])?;
        let mut have: BTreeMap<String, Vec<u8>> = new_bundles.iter().cloned().collect();
        let mut fetch = |cid: &str| -> Result<Vec<u8>, String> {
            if let Some(b) = have.remove(cid) {
                return Ok(b);
            }
            a.get_bytes(&format!("/v1/gaia/bundles/{}", enc(cid))).map_err(|e| format!("{e:#}"))
        };
        let prev_doc = prev_head.as_ref().map(|p| p.signed.clone());
        verify::publication(&card_sd, &att_sd, prev_doc.as_ref(), true, None, now_ms, check.path(), &mut fetch)
            .map_err(|e| anyhow!("self-check of our own publication failed: {e}"))?;
    }
    let bundles_body: Vec<Value> = new_bundles.iter().map(|(cid, b)| json!({"cid": cid, "bytes": STANDARD.encode(b)})).collect();
    let body = json!({"repoCard": card_sd.to_json(), "attestation": att_sd.to_json(), "bundles": bundles_body});
    let answer = a.post("/v1/gaia/repos", &body)?;
    Ok(PublishReport {
        repo_id,
        seq,
        attestation_cid: att_sd.cid(),
        new_bundles: new_bundles.iter().map(|(c, b)| (c.clone(), b.len())).collect(),
        answer,
    })
}
