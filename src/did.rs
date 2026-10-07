//! did:key for ed25519 (multicodec 0xed01, multibase base58btc 'z').

use anyhow::{anyhow, bail, Result};
use ed25519_dalek::VerifyingKey;

pub fn encode(pk: &VerifyingKey) -> String {
    let mut b = vec![0xed, 0x01];
    b.extend_from_slice(pk.as_bytes());
    format!("did:key:z{}", bs58::encode(b).into_string())
}

pub fn decode(did: &str) -> Result<VerifyingKey> {
    let rest = did
        .strip_prefix("did:key:z")
        .ok_or_else(|| anyhow!("not a base58btc did:key: {did}"))?;
    let b = bs58::decode(rest).into_vec().map_err(|_| anyhow!("bad base58 in {did}"))?;
    if b.len() != 34 || b[0] != 0xed || b[1] != 0x01 {
        bail!("not an ed25519 did:key: {did}");
    }
    let pk = VerifyingKey::from_bytes(b[2..].try_into().unwrap())
        .map_err(|_| anyhow!("invalid ed25519 point in {did}"))?;
    if pk.is_weak() {
        bail!("weak (small-order) key in {did}");
    }
    // Re-encoding must reproduce the string exactly (one spelling per key).
    if encode(&pk) != did {
        bail!("non-canonical did:key {did}");
    }
    Ok(pk)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;

    #[test]
    fn roundtrip() {
        let k = SigningKey::from_bytes(&[3u8; 32]).verifying_key();
        let d = encode(&k);
        assert!(d.starts_with("did:key:z6Mk"));
        assert_eq!(decode(&d).unwrap(), k);
        assert!(decode("did:key:zQ3s").is_err());
    }
}
