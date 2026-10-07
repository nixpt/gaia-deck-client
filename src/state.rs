//! Reader state: TOFU pins (entity -> root) and the highest seq seen per card / repo (rollback).
//! A JSON file under the gaia-deck home; written atomically.

use anyhow::Result;
use serde_json::{json, Value};
use std::fs;
use std::path::PathBuf;

pub struct State {
    path: PathBuf,
    v: Value,
}

impl State {
    pub fn load() -> Result<State> {
        let dir = crate::keys::home();
        fs::create_dir_all(&dir)?;
        let path = dir.join("state.json");
        let v = match fs::read_to_string(&path) {
            Ok(t) => serde_json::from_str(&t)?,
            Err(_) => json!({"pins": {}, "seen": {}}),
        };
        Ok(State { path, v })
    }
    pub fn save(&self) -> Result<()> {
        let tmp = self.path.with_extension("tmp");
        fs::write(&tmp, serde_json::to_string_pretty(&self.v)?)?;
        fs::rename(tmp, &self.path)?;
        Ok(())
    }
    /// The root pinned for an entity (by inception id), if any.
    pub fn pin(&self, entity: &str) -> Option<String> {
        self.v["pins"][entity].as_str().map(String::from)
    }
    pub fn set_pin(&mut self, entity: &str, root: &str) {
        self.v["pins"][entity] = json!(root);
    }
    /// The last attestation this reader verified for a repo (to check the next one's `prev`).
    pub fn last_attestation(&self, repo_id: &str) -> Option<crate::doc::Signed> {
        crate::doc::Signed::from_json(&self.v["atts"][repo_id]).ok()
    }
    pub fn set_last_attestation(&mut self, repo_id: &str, sd: &crate::doc::Signed) {
        if !self.v["atts"].is_object() {
            self.v["atts"] = json!({});
        }
        self.v["atts"][repo_id] = sd.to_json();
    }
    pub fn seen(&self, key: &str) -> i64 {
        self.v["seen"][key].as_i64().unwrap_or(0)
    }
    pub fn set_seen(&mut self, key: &str, seq: i64) {
        if seq > self.seen(key) {
            self.v["seen"][key] = json!(seq);
        }
    }
}
