//! gaia-deck CLI. Exit codes: 0 ok, 1 error, 2 usage, 3 the anchor refused, 4 INTEGRITY ERROR.

use anyhow::{anyhow, bail, Result};
use clap::{Parser, Subcommand};
use gaia_deck::anchor::{Anchor, AnchorError};
use gaia_deck::keys::{self, Identity};
use gaia_deck::ops::{self, CardSpec, Opts};
use gaia_deck::state::State;
use gaia_deck::verify::Refusal;
use gaia_deck::{did, now_ms};
use serde_json::{json, Value};
use std::path::PathBuf;

#[derive(Parser)]
#[command(name = "gaia-deck", version, about = "A small client for gaia: signed cards and public repos, verified fail-closed")]
struct Cli {
    /// The anchor's base URL (or env GAIA_ANCHOR). There is deliberately no default.
    #[arg(long, global = true, env = "GAIA_ANCHOR")]
    anchor: Option<String>,
    /// Where the identity and reader state live (or env GAIA_DECK_HOME; default ~/.config/gaia-deck).
    #[arg(long, global = true)]
    home: Option<PathBuf>,
    /// Accept what does not verify (recovery only). Every bypass is printed loudly.
    #[arg(long, global = true)]
    insecure: bool,
    /// Another source (anchor or mirror serving the gaia API) to cross-check against (13.5).
    /// Repeatable; also env GAIA_MIRRORS (comma-separated).
    #[arg(long, global = true)]
    mirror: Vec<String>,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Create a root key (vault), a pre-committed next root (D24), and a certified node key.
    Keygen {
        /// auto (secure-env if usable, else a 0600 file), secure-env, or file.
        #[arg(long, default_value = "auto")]
        vault: String,
        /// Vault key-name prefix: keys are stored as <prefix>ROOT_<tag> and <prefix>NEXT_ROOT_<tag>.
        #[arg(long, default_value = "GAIA_DECK_")]
        key_prefix: String,
        #[arg(long)]
        force: bool,
    },
    /// Print the local identity (public parts only).
    Whoami,
    #[command(subcommand)]
    Card(CardCmd),
    #[command(subcommand)]
    Repo(RepoCmd),
    /// Fetch and fully verify a public repo by id into a throwaway directory; print the facts.
    Verify { repo_id: String },
}

#[derive(Subcommand)]
enum CardCmd {
    /// Publish the next version of one of our cards.
    Publish {
        #[arg(long, default_value = "user")]
        kind: String,
        #[arg(long, default_value = "")]
        name: String,
        #[arg(long)]
        handle: String,
        /// The card body as JSON (per kind; GAIA.md 4).
        #[arg(long, default_value = "{}")]
        body: String,
        #[arg(long, default_value_t = 30)]
        days: i64,
    },
    /// Fetch and verify a card's full chain.
    Show {
        entity: String,
        #[arg(long, default_value = "user")]
        kind: String,
        #[arg(long, default_value = "")]
        name: String,
    },
    /// Search listed cards (each hit re-verified; unverifiable hits are dropped).
    Search {
        #[arg(default_value = "")]
        query: String,
    },
}

#[derive(Subcommand)]
enum RepoCmd {
    /// Publish a public repo: heads and tags only (D47), sha256 CIDs, a signed attestation.
    Publish {
        dir: PathBuf,
        /// Display name for the repo card (default: the directory name).
        #[arg(long)]
        name: Option<String>,
        /// Cut a fresh base bundle instead of an increment.
        #[arg(long)]
        rebase: bool,
    },
    /// Fetch, verify and check out a public repo into DIR (must not exist).
    Fetch { repo_id: String, dir: PathBuf },
}

fn anchor(c: &Option<String>) -> Result<Anchor> {
    let url = c.clone().ok_or_else(|| anyhow!("no anchor: pass --anchor URL or set GAIA_ANCHOR"))?;
    Ok(Anchor::new(&url))
}

fn level_note(level: &str) -> &'static str {
    match level {
        "pinned" => "pinned by the anchor operator",
        "vouched" => "vouched for by a trusted voucher",
        _ => "UNVERIFIED: the handle is a claim, not an identity",
    }
}

fn run(cli: Cli) -> Result<()> {
    if let Some(h) = &cli.home {
        std::env::set_var("GAIA_DECK_HOME", h);
    }
    let home = keys::home();
    let mut mirrors = cli.mirror.clone();
    if let Ok(m) = std::env::var("GAIA_MIRRORS") {
        mirrors.extend(m.split(',').map(str::trim).filter(|s| !s.is_empty()).map(String::from));
    }
    let o = Opts { insecure: cli.insecure, now_ms: now_ms(), mirrors };
    if cli.insecure {
        eprintln!("WARNING: --insecure: integrity failures are reported but NOT enforced. Recovery only.");
    }
    match cli.cmd {
        Cmd::Keygen { vault, key_prefix, force } => {
            std::fs::create_dir_all(&home)?;
            if Identity::path(&home).exists() && !force {
                bail!("an identity already exists at {} (--force to replace it)", home.display());
            }
            let (root, next, node) = (keys::generate(), keys::generate(), keys::generate());
            let root_did = did::encode(&root.verifying_key());
            let tag: String = root_did.chars().rev().take(8).collect::<String>().chars().rev().collect();
            let root_vault = keys::store(&vault, &format!("{key_prefix}ROOT_{tag}"), &home, &root)?;
            let next_vault = keys::store(&vault, &format!("{key_prefix}NEXT_ROOT_{tag}"), &home, &next)?;
            let node_path = home.join("node.key");
            if force {
                let _ = std::fs::remove_file(&node_path);
                let _ = std::fs::remove_file(home.join("node-cert.json"));
            }
            keys::write_secret_file(&node_path, &node)?;
            let id = Identity {
                dir: home.clone(),
                entity: root_did.clone(),
                root: root_did.clone(),
                next_root: did::encode(&next.verifying_key()),
                node: did::encode(&node.verifying_key()),
                root_vault,
                next_vault,
                node_vault: keys::Vault::File(node_path),
            };
            id.save()?;
            ops::node_cert(&id, o.now_ms)?;
            println!("{}", serde_json::to_string_pretty(&json!({
                "entity": id.entity, "root": id.root, "node": id.node,
                "next_root_hash": keys::next_root_hash(&id.next_root), "home": home,
            }))?);
        }
        Cmd::Whoami => {
            let id = Identity::load(&home)?;
            println!("{}", serde_json::to_string_pretty(&json!({
                "entity": id.entity, "root": id.root, "node": id.node, "next_root_hash": keys::next_root_hash(&id.next_root),
            }))?);
        }
        Cmd::Card(CardCmd::Publish { kind, name, handle, body, days }) => {
            let a = anchor(&cli.anchor)?;
            let id = Identity::load(&home)?;
            let body: Value = serde_json::from_str(&body).map_err(|e| anyhow!("--body is not JSON: {e}"))?;
            let ans = ops::publish_card(&a, &id, &CardSpec { kind, name, handle, body, life_days: days }, o.now_ms)?;
            println!("{}", serde_json::to_string_pretty(&ans)?);
        }
        Cmd::Card(CardCmd::Show { entity, kind, name }) => {
            let a = anchor(&cli.anchor)?;
            let mut st = State::load()?;
            let c = ops::fetch_card_chain(&a, &entity, &kind, &name, o.now_ms)?
                .ok_or_else(|| anyhow!("no {kind} card for {entity}"))?;
            ops::accept_card(&c, &mut st, &o)?;
            st.save()?;
            println!("{}", serde_json::to_string_pretty(&json!({
                "id": c.id(), "verified": "chain from the inception root", "handle": c.handle, "root": c.root,
                "seq": c.seq, "cid": c.cid, "expMs": c.exp_ms, "body": c.body(),
            }))?);
        }
        Cmd::Card(CardCmd::Search { query }) => {
            let a = anchor(&cli.anchor)?;
            for (c, level) in ops::search(&a, &query, o.now_ms)? {
                println!("{}  handle={:?} [{}]  seq={}  {}", c.id(), c.handle, level, c.seq, level_note(&level));
            }
        }
        Cmd::Repo(RepoCmd::Publish { dir, name, rebase }) => {
            let a = anchor(&cli.anchor)?;
            let id = Identity::load(&home)?;
            let dir = dir.canonicalize()?;
            let name = name.unwrap_or_else(|| dir.file_name().map(|s| s.to_string_lossy().to_string()).unwrap_or_default());
            let r = ops::publish_repo(&a, &id, &dir, &name, rebase, o.now_ms)?;
            println!("{}", serde_json::to_string_pretty(&json!({
                "repo_id": r.repo_id, "seq": r.seq, "attestation": r.attestation_cid,
                "new_bundles": r.new_bundles.iter().map(|(c, n)| json!({"cid": c, "bytes": n})).collect::<Vec<_>>(),
                "new_base_reason": r.new_base_reason,
                "anchor": r.answer,
            }))?);
        }
        Cmd::Repo(RepoCmd::Fetch { repo_id, dir }) => {
            let a = anchor(&cli.anchor)?;
            let mut st = State::load()?;
            let v = ops::fetch_repo(&a, &repo_id, &dir, &mut st, &o)?;
            st.save()?;
            report(&v, &repo_id, Some(&dir));
        }
        Cmd::Verify { repo_id } => {
            let a = anchor(&cli.anchor)?;
            let mut st = State::load()?;
            let tmp = tempfile::tempdir()?;
            let v = ops::fetch_repo(&a, &repo_id, &tmp.path().join("r"), &mut st, &o)?;
            st.save()?;
            report(&v, &repo_id, None);
        }
    }
    Ok(())
}

fn report(v: &ops::Verified, repo_id: &str, dir: Option<&PathBuf>) {
    let p = &v.publication;
    let head = &p.attestation;
    let ent = p.entity.head();
    println!("{}", serde_json::to_string_pretty(&json!({
        "ok": true, "repo_id": repo_id, "home": p.card.entity, "root": p.card.root,
        "home_card": {"kind": ent.kind, "handle": ent.handle, "seq": ent.seq},
        "default_branch": p.card.body()["default_branch"], "lineage": p.card.body()["lineage"],
        "seq": head.seq, "attestation": head.cid, "expMs": head.exp_ms, "prev_link": p.prev_link,
        "source": v.source, "sources": v.sources, "lagging": v.lagging, "warnings": v.warnings,
        "refs": p.refs, "bundles": head.bundles().iter().map(|b| &b.cid).collect::<Vec<_>>(),
        "checked": ["entity chain from the inception root", "repo card chain bound to the entity root (stale-root)",
                    "node certs", "attestation signature", "attestation history (every prev link)", "sources (equivocation)",
                    "rollback + equivocation vs local state", "freshness", "deletions need a new base",
                    "bundle CIDs + sizes", "bundle refs heads/tags only", "pack checksums", "git bundle verify + unbundle",
                    "refs == attested", "lineage of default_branch == card lineage, repo_id formula"],
        "dir": dir,
    })).unwrap());
}

fn main() {
    let cli = Cli::parse();
    match run(cli) {
        Ok(()) => {}
        Err(e) => {
            if let Some(r) = e.downcast_ref::<Refusal>() {
                eprintln!("INTEGRITY ERROR {}: {}", r.code, r.msg);
                std::process::exit(4);
            }
            if let Some(r) = e.downcast_ref::<AnchorError>() {
                eprintln!("error: {r}");
                std::process::exit(3);
            }
            eprintln!("error: {e:#}");
            std::process::exit(1);
        }
    }
}
