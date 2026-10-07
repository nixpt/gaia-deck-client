//! A gaia anchor over HTTPS. The anchor is trusted for availability only: every byte that comes
//! back is re-verified by the caller. This module only moves bytes and decodes the envelope.

use anyhow::{anyhow, bail, Result};
use serde_json::Value;
use std::io::Read;

pub struct Anchor {
    pub base: String,
    agent: ureq::Agent,
}

/// An anchor error answer (`{error:{code,message}}`) or a transport failure.
#[derive(Debug)]
pub struct AnchorError {
    pub status: u16,
    pub code: String,
    pub message: String,
}
impl std::fmt::Display for AnchorError {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(f, "anchor refused ({} {}): {}", self.status, self.code, self.message)
    }
}
impl std::error::Error for AnchorError {}

pub fn enc(seg: &str) -> String {
    let mut out = String::new();
    for b in seg.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

impl Anchor {
    pub fn new(base: &str) -> Anchor {
        let agent = ureq::AgentBuilder::new().timeout(std::time::Duration::from_secs(60)).build();
        Anchor { base: base.trim_end_matches('/').to_string(), agent }
    }

    fn answer(&self, r: std::result::Result<ureq::Response, ureq::Error>) -> Result<Value> {
        match r {
            Ok(resp) => {
                let v: Value = resp.into_json()?;
                Ok(v.get("answer").cloned().unwrap_or(v))
            }
            Err(ureq::Error::Status(code, resp)) => {
                let v: Value = resp.into_json().unwrap_or(Value::Null);
                let e = &v["error"];
                Err(AnchorError {
                    status: code,
                    code: e["code"].as_str().unwrap_or("http-error").to_string(),
                    message: e["message"].as_str().unwrap_or("").to_string(),
                }
                .into())
            }
            Err(e) => bail!("anchor unreachable: {e}"),
        }
    }

    pub fn get(&self, path: &str) -> Result<Value> {
        self.answer(self.agent.get(&format!("{}{}", self.base, path)).call())
    }

    pub fn post(&self, path: &str, body: &Value) -> Result<Value> {
        self.answer(self.agent.post(&format!("{}{}", self.base, path)).send_json(body.clone()))
    }

    /// Raw bundle bytes by CID, capped (the anchor stores at most 4 MiB per bundle; we allow 64).
    pub fn get_bytes(&self, path: &str) -> Result<Vec<u8>> {
        match self.agent.get(&format!("{}{}", self.base, path)).call() {
            Ok(resp) => {
                let mut buf = Vec::new();
                resp.into_reader().take(64 << 20).read_to_end(&mut buf)?;
                Ok(buf)
            }
            Err(ureq::Error::Status(code, resp)) => {
                let v: Value = resp.into_json().unwrap_or(Value::Null);
                Err(anyhow!(AnchorError {
                    status: code,
                    code: v["error"]["code"].as_str().unwrap_or("http-error").into(),
                    message: v["error"]["message"].as_str().unwrap_or("").into(),
                }))
            }
            Err(e) => bail!("anchor unreachable: {e}"),
        }
    }
}

#[cfg(test)]
mod tests {
    /// Regression: the build once had no TLS backend, so every https:// anchor failed with
    /// "Unknown Scheme" while all local (http) tests passed. An https request to a closed port
    /// must fail as a connection error, never as an unsupported scheme.
    #[test]
    fn https_is_supported() {
        let e = super::Anchor::new("https://127.0.0.1:9").get("/x").unwrap_err();
        let msg = format!("{e:#}");
        assert!(!msg.contains("Unknown Scheme") && !msg.contains("TLS backend"), "{msg}");
    }
}
