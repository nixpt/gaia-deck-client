//! The signed-document envelope: `{doc, sig}` where `doc` is the canonical JSON text that was
//! signed (stored verbatim, never re-serialized by a verifier) and `sig` an armored SSHSIG under
//! `deck12-edge/gaia-<type>@v1`.

use crate::{canon, did, sshsig};
use anyhow::{anyhow, bail, Context, Result};
use ed25519_dalek::SigningKey;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

pub fn namespace(kind: &str) -> String {
    format!("deck12-edge/gaia-{kind}@v1")
}

#[derive(Clone, Debug, PartialEq)]
pub struct Signed {
    pub doc: String,
    pub sig: String,
}

impl Signed {
    pub fn sign(key: &SigningKey, kind: &str, v: &Value) -> Result<Signed> {
        let doc = canon::to_canonical(v)?;
        let sig = sshsig::sign(key, &namespace(kind), doc.as_bytes());
        Ok(Signed { doc, sig })
    }

    pub fn to_json(&self) -> Value {
        json!({"doc": self.doc, "sig": self.sig})
    }

    pub fn from_json(v: &Value) -> Result<Signed> {
        let doc = v.get("doc").and_then(Value::as_str).ok_or_else(|| anyhow!("signed document lacks doc"))?;
        let sig = v.get("sig").and_then(Value::as_str).ok_or_else(|| anyhow!("signed document lacks sig"))?;
        Ok(Signed { doc: doc.to_string(), sig: sig.to_string() })
    }

    /// Canonical-form check, then the signature by the key behind `signer_did` under `kind`'s
    /// namespace. Returns the parsed document.
    pub fn verify(&self, kind: &str, signer_did: &str) -> Result<Map<String, Value>> {
        let v = canon::parse_canonical(&self.doc).with_context(|| format!("gaia-{kind}"))?;
        let pk = did::decode(signer_did)?;
        sshsig::verify(&self.sig, &namespace(kind), self.doc.as_bytes(), &pk)
            .with_context(|| format!("gaia-{kind} signature by {signer_did}"))?;
        match v {
            Value::Object(m) => Ok(m),
            _ => bail!("gaia-{kind} is not a JSON object"),
        }
    }

    /// `sha256:<hex>` of the canonical text: the document's CID and its `prev` link.
    pub fn cid(&self) -> String {
        sha256_tag(self.doc.as_bytes())
    }
}

pub fn sha256_tag(bytes: &[u8]) -> String {
    format!("sha256:{}", hex::encode(Sha256::digest(bytes)))
}

/// Field accessors that turn a missing/mistyped field into an integrity error.
pub fn s<'a>(m: &'a Map<String, Value>, k: &str) -> Result<&'a str> {
    m.get(k).and_then(Value::as_str).ok_or_else(|| anyhow!("field {k} missing or not a string"))
}
pub fn i(m: &Map<String, Value>, k: &str) -> Result<i64> {
    m.get(k).and_then(Value::as_i64).ok_or_else(|| anyhow!("field {k} missing or not an integer"))
}
pub fn o<'a>(m: &'a Map<String, Value>, k: &str) -> Result<&'a Map<String, Value>> {
    m.get(k).and_then(Value::as_object).ok_or_else(|| anyhow!("field {k} missing or not an object"))
}
