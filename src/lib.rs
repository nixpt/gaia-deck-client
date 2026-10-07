//! gaia-deck: an independent client for gaia (deck12's global layer of signed cards and public
//! repos), written from `docs/GAIA.md` and the shared vectors README only. Verification is
//! fail-closed by default (D44).

pub mod anchor;
pub mod canon;
pub mod card;
pub mod did;
pub mod doc;
pub mod git;
pub mod keys;
pub mod ops;
pub mod sshsig;
pub mod state;
pub mod verify;

pub fn now_ms() -> i64 {
    if let Some(t) = std::env::var("GAIA_DECK_NOW_MS").ok().and_then(|s| s.parse().ok()) {
        return t;
    }
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as i64
}
