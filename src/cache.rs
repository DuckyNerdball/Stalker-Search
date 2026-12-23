use crate::models::RawSearchResult;
use std::{collections::HashMap, fs, path::PathBuf};

/// Results never leave this scan. Only an explicit clear removes legacy files.
#[derive(Default)]
pub struct QueryCache(HashMap<String, Vec<RawSearchResult>>);

impl QueryCache {
    pub fn cache_path() -> Option<PathBuf> {
        let base = dirs::home_dir().or_else(dirs::cache_dir)?;
        Some(base.join(".stalker-search").join("query_cache.json"))
    }

    pub fn purge_disk() -> bool {
        if let Some(path) = Self::cache_path() {
            if path.exists() {
                return fs::remove_file(path).is_ok();
            }
        }
        false
    }

    pub fn get(&self, key: &str) -> Option<Vec<RawSearchResult>> {
        self.0.get(key).cloned()
    }
    pub fn insert(&mut self, key: String, results: Vec<RawSearchResult>) {
        self.0.insert(key, results);
    }
}
