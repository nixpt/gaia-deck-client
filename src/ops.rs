//! The commands' logic: publish and fetch cards and repos against anchors (GAIA.md 13.6).
//! Everything an anchor returns is re-verified (fail closed, D44); a failed check is a `Refusal`
//! that the CLI prints as `INTEGRITY ERROR <code>` and exits 4.

use crate::anchor::{enc, Anchor, AnchorError};
use crate::card::{self, CardInput};
use crate::doc::{sha256_tag, Signed};
use crate::git;
use crate::keys::{self, Identity};
use crate::state::State;
use crate::verify::{self, refuse, Attestation, Card, EntityChain, Refusal};
use anyhow::{anyhow, bail, Context, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::path::Path;

pub const DAY_MS: i64 = 86_400_000;
/// The non-repo kinds an entity chain can have (13.3: exactly one per entity).
pub const ENTITY_KINDS: &[&str] = &["user", "org", "project", "agent", "deck"];

pub struct Opts {
    pub insecure: bool,
    pub now_ms: i64,
    /// Extra sources (anchors or mirrors serving 13.6) besides the main anchor.
    pub mirrors: Vec<String>,
}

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

/// All versions of the card `(entity, kind, name)`, oldest first; `None` if the anchor has none.
pub fn card_versions(a: &Anchor, entity: &str, kind: &str, name: &str) -> Result<Option<Vec<Signed>>> {
    let mut p = format!("/v1/gaia/cards/{}/{}?history=1", enc(entity), enc(kind));
    if !name.is_empty() {
        p.push_str(&format!("&name={}", enc(name)));
    }
    match a.get(&p) {
        Ok(v) => Ok(Some(signed_list(&v["versions"]).context("card history")?)),
        Err(e) if is_404(&e) => Ok(None),
        Err(e) => Err(e),
    }
}

/// The entity's one non-repo chain (its kind is whatever it is), unverified.
pub fn entity_docs(a: &Anchor, entity: &str) -> Result<Option<Vec<Signed>>> {
    for kind in ENTITY_KINDS {
        if let Some(v) = card_versions(a, entity, kind, "")? {
            return Ok(Some(v));
        }
    }
    Ok(None)
}

/// Fetch and verify an entity's chain from its inception root.
pub fn fetch_entity(a: &Anchor, entity: &str, now_ms: i64) -> Result<Option<(EntityChain, Vec<Signed>)>> {
    match entity_docs(a, entity)? {
        None => Ok(None),
        Some(docs) => {
            let ec = verify::entity_chain(&docs, now_ms)?;
            if ec.entity() != entity {
                return Err(Refusal { code: "bad-entity", msg: format!("asked for {entity}, got {}", ec.entity()) }.into());
            }
            Ok(Some((ec, docs)))
        }
    }
}

/// Fetch and verify any card chain (repo cards are bound to their entity chain, 13.3).
pub fn fetch_card_chain(a: &Anchor, entity: &str, kind: &str, name: &str, now_ms: i64) -> Result<Option<Card>> {
    let Some(docs) = card_versions(a, entity, kind, name)? else { return Ok(None) };
    let ent = if kind == "repo" { entity_docs(a, entity)? } else { None };
    let c = verify::chain(&docs, ent.as_deref(), now_ms)?;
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
        Some(c) if c.root != id.root && spec.kind != "repo" => bail!("the published chain is under root {}, ours is {} (rotate first)", c.root, id.root),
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

/// Publish the next version of our entity card. Its kind is fixed by the first card (13.3).
pub fn publish_card(a: &Anchor, id: &Identity, spec: &CardSpec, now_ms: i64) -> Result<Value> {
    if spec.kind == "repo" {
        bail!("repo cards are published by `repo publish`");
    }
    if let Some((ec, _)) = fetch_entity(a, &id.entity, now_ms)? {
        if ec.head().kind != spec.kind {
            return Err(Refusal { code: "bad-kind", msg: format!("this entity's chain is kind {}, not {}", ec.head().kind, spec.kind) }.into());
        }
    }
    let cur = fetch_card_chain(a, &id.entity, &spec.kind, "", now_ms)?;
    let sd = next_card(id, cur.as_ref(), spec, now_ms)?;
    a.post("/v1/gaia/cards", &json!({"card": sd.to_json()}))
}

/// Search the anchor (13.6: results are summaries). Each hit is re-fetched by id and verified as
/// a chain; a hit that does not verify is dropped, loudly.
pub fn search(a: &Anchor, q: &str, now_ms: i64) -> Result<Vec<(Card, String)>> {
    let ans = a.get(&format!("/v1/gaia/search?q={}", enc(q)))?;
    let mut out = Vec::new();
    for r in ans["results"].as_array().cloned().unwrap_or_default() {
        let (entity, kind, name) = (r["entity"].as_str().unwrap_or(""), r["kind"].as_str().unwrap_or(""), r["name"].as_str().unwrap_or(""));
        match fetch_card_chain(a, entity, kind, name, now_ms) {
            Ok(Some(c)) if r["cid"].as_str().map(|x| x == c.cid).unwrap_or(true) => {
                out.push((c, r["level"].as_str().unwrap_or("unverified").to_string()))
            }
            Ok(_) => eprintln!("dropping search hit {entity}/{kind}: the card it names is not what was listed"),
            Err(e) => eprintln!("dropping search hit {entity}/{kind} that does not verify: {e:#}"),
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

/// What one source says about a repo (unverified until `verify::publication`).
pub struct RepoView {
    pub source: String,
    pub head_card: Card,
    pub card_docs: Vec<Signed>,
    pub att: Signed,
    /// Earlier attestations (seq < head), oldest first; empty if the source serves no history.
    pub history: Vec<Signed>,
    pub entity_docs: Vec<Signed>,
}

pub fn fetch_repo_view(a: &Anchor, repo_id: &str, now_ms: i64) -> Result<Option<RepoView>> {
    let ans = match a.get(&format!("/v1/gaia/repos/{}", enc(repo_id))) {
        Ok(v) => v,
        Err(e) if is_404(&e) => return Ok(None),
        Err(e) => return Err(e),
    };
    let head_card_sd = Signed::from_json(&ans["repoCard"]).context("anchor answer: repoCard")?;
    let att = Signed::from_json(&ans["attestation"]).context("anchor answer: attestation")?;
    // The served card must be THIS repo's card before we follow its entity anywhere.
    let head_card = verify::card(&head_card_sd, now_ms)?;
    if head_card.kind != "repo" || head_card.name != repo_id {
        return Err(Refusal { code: "bad-entity", msg: format!("asked for repo {repo_id}, the source served {}", head_card.id()) }.into());
    }
    let entity = head_card.entity.clone();
    let entity_docs = entity_docs(a, &entity)?.unwrap_or_default();
    let card_docs = card_versions(a, &entity, "repo", repo_id)?.unwrap_or_else(|| vec![head_card_sd.clone()]);
    if card_docs.last().map(|c| c.cid()) != Some(head_card_sd.cid()) {
        return Err(Refusal { code: "bad-chain", msg: "the repo answer's card is not the newest of its history".into() }.into());
    }
    let head_seq = seq_of(&att);
    let history = match a.get(&format!("/v1/gaia/repos/{}/attestations", enc(repo_id))) {
        Ok(v) => signed_list(&v["attestations"])?.into_iter().filter(|sd| seq_of(sd) < head_seq).collect(),
        Err(e) if is_404(&e) => Vec::new(),
        Err(e) => return Err(e),
    };
    Ok(Some(RepoView { source: a.base.clone(), head_card, card_docs, att, history, entity_docs }))
}

pub struct Verified {
    pub publication: verify::Publication,
    pub source: String,
    pub sources: usize,
    pub lagging: Vec<String>,
    pub warnings: Vec<&'static str>,
}

/// The reader's source list (13.5): the main anchor, configured mirrors, and the repo card's
/// `body.mirrors`; at most 3, distinct.
fn source_list(a: &Anchor, card: &Card, o: &Opts) -> Vec<String> {
    let mut v = vec![a.base.clone()];
    let from_card = card.body().get("mirrors").and_then(Value::as_array).cloned().unwrap_or_default();
    for u in o.mirrors.iter().cloned().chain(from_card.iter().filter_map(|m| m["url"].as_str().map(String::from))) {
        let u = u.trim_end_matches('/').to_string();
        if !v.contains(&u) && v.len() < 3 {
            v.push(u);
        }
    }
    v
}

/// Fetch + verify a public repo into `dest` (created, must not exist).
pub fn fetch_repo(a: &Anchor, repo_id: &str, dest: &Path, st: &mut State, o: &Opts) -> Result<Verified> {
    let first = fetch_repo_view(a, repo_id, o.now_ms)?.ok_or_else(|| anyhow!("the anchor has no repo {repo_id}"))?;
    // Sources (13.5): ask every source for its head, reconcile, take the highest.
    let urls = source_list(a, &first.head_card, o);
    let mut views = vec![first];
    for u in &urls[1..] {
        match fetch_repo_view(&Anchor::new(u), repo_id, o.now_ms) {
            Ok(Some(v)) => views.push(v),
            Ok(None) => eprintln!("source {u}: has no such repo"),
            Err(e) if e.downcast_ref::<Refusal>().is_some() => return Err(e),
            Err(e) => eprintln!("source {u}: unreachable ({e:#})"),
        }
    }
    let heads: Vec<Signed> = views.iter().map(|v| v.att.clone()).collect();
    let verdict = verify::sources(&heads)?;
    let view = views.swap_remove(verdict.head);
    let lagging: Vec<String> = verdict.lagging.iter().map(|i| heads_source(&heads, &urls, *i)).collect();
    for w in &verdict.warnings {
        eprintln!("warning: {w}: only one source answered; relying on the freshness window alone (D26)");
    }
    for l in &lagging {
        eprintln!("warning: source {l} is lagging behind the newest attestation");
    }
    // Local state: equivocation against what this reader verified before, and rollback.
    let head_seq = seq_of(&view.att);
    let mut history = view.history.clone();
    let from_route = !history.is_empty();
    if let Some(last) = st.last_attestation(repo_id) {
        let ls = seq_of(&last);
        if ls == head_seq && last.cid() != view.att.cid() {
            gate(refuse("equivocation", format!("this reader verified a different seq {head_seq} attestation before")), o)?;
        }
        if let Some(h) = history.iter().find(|h| seq_of(h) == ls) {
            if h.cid() != last.cid() {
                gate(refuse("equivocation", format!("the served history disagrees at seq {ls} with what this reader verified")), o)?;
            }
        }
        if history.is_empty() && ls == head_seq - 1 {
            history.push(last);
        }
    }
    let key = format!("repo:{repo_id}");
    let seen = Some(st.seen(&key)).filter(|s| *s > 0 && !o.insecure);
    std::fs::create_dir(dest).with_context(|| format!("creating {}", dest.display()))?;
    git::git(dest, &["init", "-q"])?;
    let src = Anchor::new(&view.source);
    let mut fetch = |cid: &str| -> Result<Vec<u8>, String> {
        src.get_bytes(&format!("/v1/gaia/bundles/{}", enc(cid))).map_err(|e| format!("{e:#}"))
    };
    let now = if o.insecure {
        let issued = crate::canon::parse_canonical(&view.att.doc).ok().and_then(|v| v["issuedMs"].as_i64()).unwrap_or(o.now_ms);
        eprintln!("INSECURE: verifying as of the attestation's issue time (stale state is accepted)");
        issued
    } else {
        o.now_ms
    };
    let p = verify::publication(
        &verify::PubInput {
            repo_cards: &view.card_docs,
            attestation: &view.att,
            entity_chain: &view.entity_docs,
            history: &history,
            prev_required: false,
            full_history: from_route,
            seen,
            now_ms: now,
        },
        dest,
        &mut fetch,
    )?;
    if p.prev_link == "unchecked" {
        eprintln!("warning: the previous attestation link could not be checked (the source serves no history)");
    }
    // Write exactly the attested refs; drop the import namespace; check out the default branch.
    for (name, oid) in &p.refs {
        git::git(dest, &["update-ref", name, oid])?;
    }
    for r in git::git(dest, &["for-each-ref", "--format=%(refname)", "refs/gaia-import"])?.lines() {
        git::git(dest, &["update-ref", "-d", r])?;
    }
    let branch = format!("refs/heads/{}", p.card.body()["default_branch"].as_str().unwrap_or("main"));
    git::git(dest, &["symbolic-ref", "HEAD", &branch])?;
    git::git(dest, &["reset", "-q", "--hard"])?;
    git::git(dest, &["config", "gaia.repo-id", repo_id])?;
    git::git(dest, &["config", "gaia.anchor", &view.source])?;
    accept_card(&p.card, st, o)?;
    accept_card(p.entity.head(), st, o)?;
    st.set_seen(&key, p.attestation.seq);
    st.set_last_attestation(repo_id, &view.att);
    Ok(Verified { publication: p, source: view.source, sources: heads.len(), lagging, warnings: verdict.warnings })
}

fn heads_source(_heads: &[Signed], urls: &[String], i: usize) -> String {
    urls.get(i).cloned().unwrap_or_else(|| format!("#{i}"))
}

pub struct PublishReport {
    pub repo_id: String,
    pub seq: i64,
    pub attestation_cid: String,
    pub new_bundles: Vec<(String, usize)>,
    pub new_base_reason: Option<String>,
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
    let (ec, ent_docs) = fetch_entity(a, &id.entity, now_ms)?
        .ok_or_else(|| anyhow!("no entity card for {} on the anchor: run `gaia-deck card publish` first (13.3)", id.entity))?;
    if ec.current_root() != id.root {
        bail!("the entity's current root is {}, ours is {}", ec.current_root(), id.root);
    }
    let refs = git::public_refs(dir)?;
    if refs.is_empty() {
        bail!("nothing to publish: no branches or tags");
    }
    let head_branch = git::git(dir, &["symbolic-ref", "-q", "HEAD"]).map(|s| s.trim().to_string()).ok()
        .filter(|b| refs.contains_key(b))
        .ok_or_else(|| anyhow!("HEAD must be a published branch: it is the repo's default_branch"))?;
    let default_branch = head_branch.trim_start_matches("refs/heads/").to_string();
    let lineage = git::root_commit(dir, &head_branch)?;
    let repo_id = verify::repo_id(&lineage, &id.entity);
    let graveyard = git::graveyard(dir)?;

    let view = fetch_repo_view(a, &repo_id, now_ms)?;
    let prev_head: Option<Attestation> = match &view {
        Some(v) => {
            let issued = crate::canon::parse_canonical(&v.att.doc).ok().and_then(|x| x["issuedMs"].as_i64()).unwrap_or(0);
            Some(verify::attestation_doc(&v.att, issued)?)
        }
        None => None,
    };
    let seq = prev_head.as_ref().map(|p| p.seq + 1).unwrap_or(1);

    let tmpd = tempfile::tempdir()?;
    let mut new_bundles: Vec<(String, Vec<u8>)> = Vec::new();
    let deleted: Vec<String> = prev_head.as_ref().map(|p| p.refs.keys().filter(|k| !refs.contains_key(*k)).cloned().collect()).unwrap_or_default();
    let new_base_reason = if prev_head.is_none() {
        None
    } else if rebase {
        Some("--rebase".to_string())
    } else if !deleted.is_empty() {
        Some(format!("refs deleted {deleted:?}: a deletion forces a new base (13.2)"))
    } else {
        None
    };
    let (base, incr) = if prev_head.is_none() || new_base_reason.is_some() {
        let names: Vec<String> = refs.keys().cloned().collect();
        let bytes = git::cut_bundle(dir, &names, &[], &tmpd.path().join("base.bundle"))?;
        let cid = sha256_tag(&bytes);
        let b = verify::BundleRef { cid: cid.clone(), from: None, to: seq, bytes: bytes.len() as i64 };
        new_bundles.push((cid, bytes));
        (b, Vec::new())
    } else {
        let p = prev_head.as_ref().unwrap();
        let mut incr = p.incr.clone();
        let changed: Vec<String> = refs.iter().filter(|(k, v)| p.refs.get(*k) != Some(*v)).map(|(k, _)| k.clone()).collect();
        if !changed.is_empty() {
            let exclude: std::collections::BTreeSet<String> = p.refs.values().filter(|o| git::has_object(dir, o)).cloned().collect();
            let exclude: Vec<String> = exclude.into_iter().collect();
            let bytes = git::cut_bundle(dir, &changed, &exclude, &tmpd.path().join("incr.bundle"))?;
            let cid = sha256_tag(&bytes);
            incr.push(verify::BundleRef { cid: cid.clone(), from: Some(p.seq), to: seq, bytes: bytes.len() as i64 });
            new_bundles.push((cid, bytes));
        }
        (p.base.clone().ok_or_else(|| anyhow!("the previous attestation has no base"))?, incr)
    };
    let bundles = json!({
        "base": {"cid": base.cid, "seq": base.to, "bytes": base.bytes},
        "incr": incr.iter().map(|x| json!({"cid": x.cid, "from": x.from, "to": x.to, "bytes": x.bytes})).collect::<Vec<_>>(),
    });

    let cert = node_cert(id, now_ms)?;
    let node_key = id.node_key()?;
    let mut card_docs = view.as_ref().map(|v| v.card_docs.clone()).unwrap_or_default();
    let cur_card = view.as_ref().map(|v| v.head_card.clone());
    let body = json!({"repo_id": repo_id, "visibility": "public", "publish": true, "home": id.entity, "name": name,
        "default_branch": default_branch, "lineage": lineage});
    let need_card = match &cur_card {
        Some(c) => c.exp_ms - now_ms < 7 * DAY_MS || c.root != id.root || c.body().get("default_branch") != body.get("default_branch"),
        None => true,
    };
    let card_sd = if need_card {
        let sd = next_card(id, cur_card.as_ref(), &CardSpec { kind: "repo".into(), name: repo_id.clone(), handle: name.into(), body, life_days: 90 }, now_ms)?;
        card_docs.push(sd.clone());
        sd
    } else {
        cur_card.as_ref().unwrap().signed.clone()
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
        let history: Vec<Signed> = prev_head.iter().map(|p| p.signed.clone()).collect();
        verify::publication(
            &verify::PubInput { repo_cards: &card_docs, attestation: &att_sd, entity_chain: &ent_docs, history: &history, prev_required: true, full_history: false, seen: None, now_ms },
            check.path(),
            &mut fetch,
        )
        .map_err(|e| anyhow!("self-check of our own publication failed: {e}"))?;
    }
    let bundles_body: Vec<Value> = new_bundles.iter().map(|(cid, b)| json!({"cid": cid, "data": STANDARD.encode(b)})).collect();
    let body = json!({"repoCard": card_sd.to_json(), "attestation": att_sd.to_json(), "bundles": bundles_body});
    let answer = a.post("/v1/gaia/repos", &body)?;
    Ok(PublishReport {
        repo_id,
        seq,
        attestation_cid: att_sd.cid(),
        new_bundles: new_bundles.iter().map(|(c, b)| (c.clone(), b.len())).collect(),
        new_base_reason,
        answer,
    })
}
