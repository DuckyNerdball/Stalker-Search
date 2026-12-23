use crate::models::EngineKind;
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::PathBuf;

/// Root configuration saved in `~/.stalker-search/config.toml`.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct AppConfig {
    #[serde(default)]
    pub default_engine: EngineKind,
    #[serde(default)]
    pub searxng: SearxngConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct SearxngConfig {
    pub base_url: Option<String>,
}

impl AppConfig {
    /// Returns the path to the user's configuration file (`~/.stalker-search/config.toml`).
    pub fn config_path() -> Result<PathBuf> {
        if let Ok(custom) = std::env::var("STALKER_SEARCH_CONFIG") {
            return Ok(PathBuf::from(custom));
        }

        let base = dirs::home_dir()
            .or_else(dirs::config_dir)
            .context("Could not determine user home or config directory")?;

        Ok(base.join(".stalker-search").join("config.toml"))
    }

    /// Loads config from disk (if present) and overlays `STALKER_SEARXNG_URL` if set.
    pub fn load() -> Result<Self> {
        let path = Self::config_path()?;
        let mut cfg = if path.try_exists()? {
            let raw = fs::read_to_string(&path)
                .with_context(|| format!("Failed to read config file at {}", path.display()))?;
            toml::from_str::<AppConfig>(&raw)
                .map_err(|_| anyhow::anyhow!("Invalid TOML in {}", path.display()))?
        } else {
            AppConfig::default()
        };

        if let Ok(val) = std::env::var("STALKER_SEARXNG_URL") {
            if !val.trim().is_empty() {
                cfg.searxng.base_url = Some(val);
            }
        }

        cfg.validate()?;
        Ok(cfg)
    }

    fn validate(&self) -> Result<()> {
        if let Some(url) = &self.searxng.base_url {
            validate_url(url)?;
        }
        Ok(())
    }

    /// Saves the configuration to `~/.stalker-search/config.toml`.
    pub fn save(&self) -> Result<PathBuf> {
        self.validate()?;
        let path = Self::config_path()?;
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).with_context(|| {
                format!("Failed to create config directory {}", parent.display())
            })?;
        }

        let toml_str =
            toml::to_string_pretty(self).context("Failed to serialize configuration to TOML")?;
        crate::security::private_write(&path, &toml_str)
            .with_context(|| format!("Failed to write config file to {}", path.display()))?;
        Ok(path)
    }
}

pub fn validate_url(raw: &str) -> Result<()> {
    use url::{Host, Url};
    let url = Url::parse(raw)?;
    let local = match url.host() {
        Some(Host::Ipv4(ip)) => ip.is_loopback(),
        Some(Host::Ipv6(ip)) => ip.is_loopback(),
        Some(Host::Domain(name)) => name == "localhost",
        None => false,
    };
    anyhow::ensure!(
        url.has_host() && (url.scheme() == "https" || (local && url.scheme() == "http")),
        "SearXNG requires HTTPS except on localhost or loopback addresses"
    );
    anyhow::ensure!(
        url.username().is_empty()
            && url.password().is_none()
            && url.query().is_none()
            && url.fragment().is_none(),
        "Use a SearXNG base URL without credentials, query or fragment"
    );
    Ok(())
}
#[test]
fn validates_transport_and_secrets() {
    for url in [
        "http://127.0.0.1:8080",
        "http://[::1]",
        "http://localhost",
        "https://example.org/path",
    ] {
        assert!(validate_url(url).is_ok());
    }
    for url in [
        "http://example.org",
        "http://localhost.example.org",
        "https://u:p@example.org",
        "https://example.org/?key=abc",
        "file:///tmp",
    ] {
        assert!(validate_url(url).is_err());
    }
}
