//! Local identity: an offline root key (vault), a pre-committed next root key (D24), and an
//! online node key certified by the root. Private keys never leave this module except to sign.

use crate::{did, doc::sha256_tag};
use anyhow::{anyhow, bail, Context, Result};
use ed25519_dalek::SigningKey;
use serde_json::{json, Value};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

pub fn home() -> PathBuf {
    if let Ok(h) = std::env::var("GAIA_DECK_HOME") {
        return PathBuf::from(h);
    }
    let base = std::env::var("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from(std::env::var("HOME").unwrap_or_else(|_| ".".into())).join(".config"));
    base.join("gaia-deck")
}

pub fn generate() -> SigningKey {
    let mut seed = [0u8; 32];
    getrandom::getrandom(&mut seed).expect("OS randomness");
    SigningKey::from_bytes(&seed)
}

/// `next_root_hash` (D24): `sha256:` of the next root's did:key string.
pub fn next_root_hash(next_root_did: &str) -> String {
    sha256_tag(next_root_did.as_bytes())
}

#[derive(Clone, Debug, PartialEq)]
pub enum Vault {
    SecureEnv(String),
    File(PathBuf),
}

impl Vault {
    fn to_json(&self) -> Value {
        match self {
            Vault::SecureEnv(k) => json!({"secure-env": k}),
            Vault::File(p) => json!({"file": p}),
        }
    }
    fn from_json(v: &Value) -> Result<Vault> {
        if let Some(k) = v.get("secure-env").and_then(Value::as_str) {
            return Ok(Vault::SecureEnv(k.into()));
        }
        if let Some(p) = v.get("file").and_then(Value::as_str) {
            return Ok(Vault::File(p.into()));
        }
        bail!("bad vault entry in identity.json")
    }
    pub fn load(&self) -> Result<SigningKey> {
        let hexseed = match self {
            Vault::SecureEnv(k) => {
                let out = Command::new("secure-env").args(["get", "-n", k]).stdin(Stdio::null()).output()?;
                if !out.status.success() {
                    bail!("secure-env get {k} failed: {}", String::from_utf8_lossy(&out.stderr).trim());
                }
                String::from_utf8(out.stdout)?
            }
            Vault::File(p) => fs::read_to_string(p).with_context(|| format!("reading {}", p.display()))?,
        };
        seed_from_hex(hexseed.trim())
    }
}

fn seed_from_hex(h: &str) -> Result<SigningKey> {
    let b = hex::decode(h).map_err(|_| anyhow!("key file is not hex"))?;
    let seed: [u8; 32] = b.try_into().map_err(|_| anyhow!("key seed is not 32 bytes"))?;
    Ok(SigningKey::from_bytes(&seed))
}

pub fn write_secret_file(p: &Path, key: &SigningKey) -> Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(p)
        .with_context(|| format!("creating {}", p.display()))?;
    f.write_all(hex::encode(key.to_bytes()).as_bytes())?;
    Ok(())
}

/// Put a key into secure-env WITHOUT the secret ever being on a command line (argv is
/// world-readable in /proc): `secure-env import -y /dev/stdin` reads `NAME=hex` from a pipe.
/// Refuses to overwrite an existing name, then reads the key back and checks its PUBLIC key.
fn store_secure_env(name: &str, key: &SigningKey) -> Result<Vault> {
    let exists = Command::new("secure-env").args(["get", "-n", name]).stdin(Stdio::null())
        .stdout(Stdio::null()).stderr(Stdio::null()).status().map(|s| s.success()).unwrap_or(false);
    if exists {
        bail!("secure-env already holds {name}; refusing to overwrite a key");
    }
    let mut child = Command::new("secure-env").args(["import", "-y", "/dev/stdin"])
        .stdin(Stdio::piped()).stdout(Stdio::null()).stderr(Stdio::piped()).spawn()
        .context("running secure-env")?;
    child.stdin.take().unwrap().write_all(format!("{name}={}\n", hex::encode(key.to_bytes())).as_bytes())?;
    let out = child.wait_with_output()?;
    if !out.status.success() {
        bail!("secure-env import of {name} failed: {}", String::from_utf8_lossy(&out.stderr).trim());
    }
    let v = Vault::SecureEnv(name.to_string());
    let back = v.load().with_context(|| format!("reading {name} back from secure-env"))?;
    if back.verifying_key() != key.verifying_key() {
        bail!("secure-env returned a different key for {name}");
    }
    Ok(v)
}

/// Store a key in the vault. `mode`: "secure-env", "file" or "auto" (secure-env if it works
/// non-interactively, else a 0600 file with a loud warning).
pub fn store(mode: &str, name: &str, dir: &Path, key: &SigningKey) -> Result<Vault> {
    if mode == "secure-env" || mode == "auto" {
        match store_secure_env(name, key) {
            Ok(v) => return Ok(v),
            Err(e) if mode == "secure-env" => return Err(e),
            Err(_) => {}
        }
    }
    let p = dir.join(format!("{}.key", name.to_lowercase()));
    write_secret_file(&p, key)?;
    eprintln!(
        "WARNING: {name} stored in a plain 0600 file ({}), not a vault. Move it into secure-env \
         (secure-env set {name} \"$(cat FILE)\") and delete the file.",
        p.display()
    );
    Ok(Vault::File(p))
}

/// The on-disk identity: public DIDs plus where each private key lives.
#[derive(Clone, Debug)]
pub struct Identity {
    pub dir: PathBuf,
    pub entity: String,
    pub root: String,
    pub next_root: String,
    pub node: String,
    pub root_vault: Vault,
    pub next_vault: Vault,
    pub node_vault: Vault,
}

impl Identity {
    pub fn path(dir: &Path) -> PathBuf {
        dir.join("identity.json")
    }
    pub fn load(dir: &Path) -> Result<Identity> {
        let p = Self::path(dir);
        let v: Value = serde_json::from_str(&fs::read_to_string(&p).with_context(|| {
            format!("no identity at {} (run gaia-deck keygen)", p.display())
        })?)?;
        let g = |k: &str| v[k].as_str().map(String::from).ok_or_else(|| anyhow!("identity.json lacks {k}"));
        Ok(Identity {
            dir: dir.to_path_buf(),
            entity: g("entity")?,
            root: g("root")?,
            next_root: g("next_root")?,
            node: g("node")?,
            root_vault: Vault::from_json(&v["root_vault"])?,
            next_vault: Vault::from_json(&v["next_vault"])?,
            node_vault: Vault::from_json(&v["node_vault"])?,
        })
    }
    pub fn save(&self) -> Result<()> {
        let v = json!({
            "entity": self.entity, "root": self.root, "next_root": self.next_root, "node": self.node,
            "root_vault": self.root_vault.to_json(), "next_vault": self.next_vault.to_json(),
            "node_vault": self.node_vault.to_json(),
        });
        fs::write(Self::path(&self.dir), serde_json::to_string_pretty(&v)? + "\n")?;
        Ok(())
    }
    pub fn node_key(&self) -> Result<SigningKey> {
        let k = self.node_vault.load()?;
        if did::encode(&k.verifying_key()) != self.node {
            bail!("node key in the vault does not match identity.json");
        }
        Ok(k)
    }
    pub fn root_key(&self) -> Result<SigningKey> {
        let k = self.root_vault.load()?;
        if did::encode(&k.verifying_key()) != self.root {
            bail!("root key in the vault does not match identity.json");
        }
        Ok(k)
    }
    pub fn next_root_key(&self) -> Result<SigningKey> {
        let k = self.next_vault.load()?;
        if did::encode(&k.verifying_key()) != self.next_root {
            bail!("next-root key in the vault does not match identity.json");
        }
        Ok(k)
    }
}

/// Read an unencrypted OpenSSH ed25519 private key (`ssh-keygen -t ed25519 -N ''`).
pub fn from_openssh(pem: &str) -> Result<SigningKey> {
    use base64::{engine::general_purpose::STANDARD, Engine};
    let body: String = pem.lines().filter(|l| !l.starts_with("-----")).collect::<Vec<_>>().concat();
    let b = STANDARD.decode(body.trim()).map_err(|_| anyhow!("bad base64 in OpenSSH key"))?;
    let magic = b"openssh-key-v1\0";
    if !b.starts_with(magic) {
        bail!("not an OpenSSH private key");
    }
    let mut p = &b[magic.len()..];
    fn take<'a>(p: &mut &'a [u8], n: usize) -> Result<&'a [u8]> {
        if p.len() < n {
            bail!("truncated OpenSSH key");
        }
        let (a, r) = p.split_at(n);
        *p = r;
        Ok(a)
    }
    fn string<'a>(p: &mut &'a [u8]) -> Result<&'a [u8]> {
        let n = u32::from_be_bytes(take(p, 4)?.try_into().unwrap()) as usize;
        take(p, n)
    }
    if string(&mut p)? != b"none" || string(&mut p)? != b"none" {
        bail!("encrypted OpenSSH keys are not supported");
    }
    string(&mut p)?; // kdf options
    take(&mut p, 4)?; // number of keys
    string(&mut p)?; // public key blob
    let mut s = string(&mut p)?;
    if take(&mut s, 4)? != take(&mut s, 4)? {
        bail!("OpenSSH key check bytes differ");
    }
    if string(&mut s)? != b"ssh-ed25519" {
        bail!("not an ed25519 key");
    }
    let pubk = string(&mut s)?;
    let sk = string(&mut s)?;
    if sk.len() != 64 || &sk[32..] != pubk {
        bail!("malformed ed25519 private key");
    }
    Ok(SigningKey::from_bytes(sk[..32].try_into().unwrap()))
}
