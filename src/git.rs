//! Everything that touches git: we shell out to the `git` binary. Bundle bytes are parsed here
//! only enough to check the header (refs, prerequisites) and the pack trailer; git re-hashes
//! every object on unbundle.

use crate::doc::sha256_tag;
use anyhow::{anyhow, bail, Context, Result};
use sha1::{Digest as _, Sha1};
use std::collections::BTreeMap;
use std::path::Path;
use std::process::Command;

pub fn git(dir: &Path, args: &[&str]) -> Result<String> {
    let out = Command::new("git")
        .arg("-C").arg(dir)
        .args(["-c", "core.hooksPath=/dev/null", "-c", "protocol.file.allow=always"])
        .args(args)
        .env("GIT_TERMINAL_PROMPT", "0")
        .output()
        .context("running git")?;
    if !out.status.success() {
        bail!("git {}: {}", args.join(" "), String::from_utf8_lossy(&out.stderr).trim());
    }
    Ok(String::from_utf8(out.stdout)?)
}

/// `refs/heads/*` and `refs/tags/*` only (D47): name -> oid.
pub fn public_refs(dir: &Path) -> Result<BTreeMap<String, String>> {
    let out = git(dir, &["for-each-ref", "--format=%(objectname) %(refname)", "refs/heads", "refs/tags"])?;
    let mut m = BTreeMap::new();
    for l in out.lines() {
        let (oid, name) = l.split_once(' ').ok_or_else(|| anyhow!("bad for-each-ref line"))?;
        m.insert(name.to_string(), oid.to_string());
    }
    Ok(m)
}

pub fn is_public_ref(name: &str) -> bool {
    (name.starts_with("refs/heads/") || name.starts_with("refs/tags/"))
        && !name.contains("..")
        && name.len() > "refs/tags/".len()
}

/// The graveyard digest (D47, FEDERATION 3.3): `sha256(sorted "<sha> <ref>\n" lines)` over
/// `refs/deck/graveyard/*`, and the count. An empty graveyard hashes the empty string.
pub fn graveyard(dir: &Path) -> Result<(String, i64)> {
    let out = git(dir, &["for-each-ref", "--format=%(objectname) %(refname)", "refs/deck/graveyard"])?;
    let mut lines: Vec<String> = out.lines().map(|l| format!("{l}\n")).collect();
    lines.sort();
    Ok((sha256_tag(lines.concat().as_bytes()), lines.len() as i64))
}

/// The lineage root commit: the parentless commit reached by first-parent from `head`.
pub fn root_commit(dir: &Path, head: &str) -> Result<String> {
    let out = git(dir, &["rev-list", "--first-parent", "--max-parents=0", head])?;
    out.lines().last().map(String::from).ok_or_else(|| anyhow!("no root commit"))
}

/// `repo_id = sha256(root-commit + "\n" + home entity DID)` (GAIA 13).
pub fn repo_id(root_commit: &str, entity: &str) -> String {
    sha256_tag(format!("{root_commit}\n{entity}").as_bytes())
}

/// A parsed bundle header.
#[derive(Debug, Default)]
pub struct BundleHeader {
    pub version: u8,
    pub prerequisites: Vec<String>,
    pub refs: BTreeMap<String, String>,
    pub pack_offset: usize,
}

pub fn parse_bundle(bytes: &[u8]) -> Result<BundleHeader> {
    let mut h = BundleHeader::default();
    let mut pos = 0usize;
    let mut line_no = 0;
    loop {
        let nl = bytes[pos..].iter().position(|&b| b == b'\n').ok_or_else(|| anyhow!("bundle header is truncated"))?;
        let line = std::str::from_utf8(&bytes[pos..pos + nl]).map_err(|_| anyhow!("bundle header is not UTF-8"))?;
        pos += nl + 1;
        if line_no == 0 {
            h.version = match line {
                "# v2 git bundle" => 2,
                "# v3 git bundle" => 3,
                _ => bail!("not a git bundle"),
            };
        } else if line.is_empty() {
            break;
        } else if let Some(cap) = line.strip_prefix('@') {
            if h.version != 3 || !(cap == "object-format=sha1") {
                bail!("unsupported bundle capability {cap}");
            }
        } else if let Some(p) = line.strip_prefix('-') {
            let oid = p.split(' ').next().unwrap_or("");
            check_oid(oid)?;
            h.prerequisites.push(oid.to_string());
        } else {
            let (oid, name) = line.split_once(' ').ok_or_else(|| anyhow!("bad bundle ref line"))?;
            check_oid(oid)?;
            if h.refs.insert(name.to_string(), oid.to_string()).is_some() {
                bail!("bundle names {name} twice");
            }
        }
        line_no += 1;
    }
    h.pack_offset = pos;
    Ok(h)
}

fn check_oid(oid: &str) -> Result<()> {
    if oid.len() != 40 || !oid.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()) {
        bail!("bad object id in bundle: {oid}");
    }
    Ok(())
}

/// The pack after the header: `PACK` magic and a SHA-1 trailer over everything before it.
pub fn check_pack(bytes: &[u8], h: &BundleHeader) -> Result<()> {
    let pack = &bytes[h.pack_offset..];
    if pack.len() < 32 || &pack[..4] != b"PACK" {
        bail!("bundle pack is missing or has no PACK magic");
    }
    let (body, trailer) = pack.split_at(pack.len() - 20);
    if Sha1::digest(body).as_slice() != trailer {
        bail!("pack checksum mismatch: corrupt pack");
    }
    Ok(())
}

/// Cut a bundle of `refs` (heads/tags only), excluding everything reachable from `exclude`.
/// Built with explicit public refs, so `refs/deck/*` and the graveyard are never in it.
pub fn cut_bundle(dir: &Path, refs: &[String], exclude: &[String], out: &Path) -> Result<Vec<u8>> {
    for r in refs {
        if !is_public_ref(r) {
            bail!("refusing to bundle non-public ref {r} (D47)");
        }
    }
    let mut args: Vec<String> = vec!["bundle".into(), "create".into(), "--version=2".into(), out.display().to_string()];
    args.extend(refs.iter().cloned());
    args.extend(exclude.iter().map(|o| format!("^{o}")));
    let a: Vec<&str> = args.iter().map(String::as_str).collect();
    git(dir, &a)?;
    Ok(std::fs::read(out)?)
}

pub fn has_object(dir: &Path, oid: &str) -> bool {
    git(dir, &["cat-file", "-e", &format!("{oid}^{{object}}")]).is_ok()
}
