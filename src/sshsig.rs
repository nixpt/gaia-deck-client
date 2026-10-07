//! SSHSIG (OpenSSH PROTOCOL.sshsig) over ed25519, the signature format of the gaia family.
//! The SSHSIG namespace is the domain tag (`deck12-edge/gaia-<type>@v1`). Verification uses
//! `verify_strict` (rejects small-order keys and non-canonical signatures).

use anyhow::{anyhow, bail, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use sha2::{Digest, Sha256, Sha512};

const MAGIC: &[u8] = b"SSHSIG";
const BEGIN: &str = "-----BEGIN SSH SIGNATURE-----";
const END: &str = "-----END SSH SIGNATURE-----";

fn put_string(out: &mut Vec<u8>, s: &[u8]) {
    out.extend_from_slice(&(s.len() as u32).to_be_bytes());
    out.extend_from_slice(s);
}

fn ed25519_pubkey_blob(pk: &VerifyingKey) -> Vec<u8> {
    let mut b = Vec::new();
    put_string(&mut b, b"ssh-ed25519");
    put_string(&mut b, pk.as_bytes());
    b
}

fn signed_data(namespace: &str, hash_alg: &str, message: &[u8]) -> Vec<u8> {
    let h: Vec<u8> = match hash_alg {
        "sha512" => Sha512::digest(message).to_vec(),
        _ => Sha256::digest(message).to_vec(),
    };
    let mut d = Vec::from(MAGIC);
    put_string(&mut d, namespace.as_bytes());
    put_string(&mut d, b"");
    put_string(&mut d, hash_alg.as_bytes());
    put_string(&mut d, &h);
    d
}

/// Sign `message` under `namespace`; returns the armored text `ssh-keygen -Y sign` produces.
pub fn sign(key: &SigningKey, namespace: &str, message: &[u8]) -> String {
    let hash_alg = "sha512";
    let sig = key.sign(&signed_data(namespace, hash_alg, message));
    let mut sigblob = Vec::new();
    put_string(&mut sigblob, b"ssh-ed25519");
    put_string(&mut sigblob, &sig.to_bytes());
    let mut blob = Vec::from(MAGIC);
    blob.extend_from_slice(&1u32.to_be_bytes());
    put_string(&mut blob, &ed25519_pubkey_blob(&key.verifying_key()));
    put_string(&mut blob, namespace.as_bytes());
    put_string(&mut blob, b"");
    put_string(&mut blob, hash_alg.as_bytes());
    put_string(&mut blob, &sigblob);
    let b64 = STANDARD.encode(&blob);
    let mut out = String::from(BEGIN);
    out.push('\n');
    for chunk in b64.as_bytes().chunks(70) {
        out.push_str(std::str::from_utf8(chunk).unwrap());
        out.push('\n');
    }
    out.push_str(END);
    out.push('\n');
    out
}

struct Reader<'a>(&'a [u8]);
impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        if self.0.len() < n {
            bail!("truncated SSHSIG");
        }
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        Ok(a)
    }
    fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_be_bytes(self.take(4)?.try_into().unwrap()))
    }
    fn string(&mut self) -> Result<&'a [u8]> {
        let n = self.u32()? as usize;
        self.take(n)
    }
}

/// Verify an armored SSHSIG over `message`: the namespace must be exactly `namespace` and the
/// embedded key must be exactly `expected`. Strict ed25519.
pub fn verify(armored: &str, namespace: &str, message: &[u8], expected: &VerifyingKey) -> Result<()> {
    let t = armored.trim();
    let body = t
        .strip_prefix(BEGIN)
        .and_then(|r| r.strip_suffix(END))
        .ok_or_else(|| anyhow!("signature is not an armored SSHSIG"))?;
    let b64: String = body.chars().filter(|c| !c.is_whitespace()).collect();
    let blob = STANDARD.decode(b64).map_err(|_| anyhow!("signature base64 is invalid"))?;
    let mut r = Reader(&blob);
    if r.take(6)? != MAGIC {
        bail!("bad SSHSIG magic");
    }
    if r.u32()? != 1 {
        bail!("unsupported SSHSIG version");
    }
    let pkblob = r.string()?;
    let ns = r.string()?;
    let _reserved = r.string()?;
    let hash_alg = r.string()?;
    let sigblob = r.string()?;
    if !r.0.is_empty() {
        bail!("trailing bytes in SSHSIG");
    }
    if ns != namespace.as_bytes() {
        bail!(
            "signature namespace is {:?}, expected {:?}",
            String::from_utf8_lossy(ns),
            namespace
        );
    }
    if pkblob != ed25519_pubkey_blob(expected).as_slice() {
        bail!("signature was made by a different key");
    }
    let hash_alg = match hash_alg {
        b"sha512" => "sha512",
        b"sha256" => "sha256",
        _ => bail!("unsupported SSHSIG hash algorithm"),
    };
    let mut sr = Reader(sigblob);
    if sr.string()? != b"ssh-ed25519" {
        bail!("not an ed25519 signature");
    }
    let raw = sr.string()?;
    if raw.len() != 64 || !sr.0.is_empty() {
        bail!("bad ed25519 signature length");
    }
    let sig = Signature::from_bytes(raw.try_into().unwrap());
    expected
        .verify_strict(&signed_data(namespace, hash_alg, message), &sig)
        .map_err(|_| anyhow!("signature does not verify"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_and_domain_separation() {
        let k = SigningKey::from_bytes(&[7u8; 32]);
        let s = sign(&k, "deck12-edge/gaia-card@v1", b"hello");
        verify(&s, "deck12-edge/gaia-card@v1", b"hello", &k.verifying_key()).unwrap();
        assert!(verify(&s, "deck12-edge/gaia-cert@v1", b"hello", &k.verifying_key()).is_err());
        assert!(verify(&s, "deck12-edge/gaia-card@v1", b"hellO", &k.verifying_key()).is_err());
        let other = SigningKey::from_bytes(&[8u8; 32]);
        assert!(verify(&s, "deck12-edge/gaia-card@v1", b"hello", &other.verifying_key()).is_err());
    }
}
