//! Daemon configuration.
//!
//! Sources, in priority order:
//! 1. Environment variables (`ALDABRA_NETWORK`, `ALDABRA_KOIOS_BASE`,
//!    `ALDABRA_ACCOUNT`, `ALDABRA_INDEX`, `ALDABRA_DATA`)
//! 2. `$ALDABRA_DATA/config.toml` if it exists
//! 3. Hardcoded defaults — preprod, public Koios, account 0, index 0,
//!    data dir `~/.aldabra` (or `/var/lib/aldabra` if running as root)
//!
//! Env wins so a docker compose override doesn't require a config file
//! mount.

use std::path::PathBuf;

use aldabra_core::Network;
use serde::Deserialize;
use thiserror::Error;

#[derive(Debug, Clone)]
pub struct Config {
    pub network: Network,
    pub koios_base: String,
    /// Optional Koios bearer token (paid-tier JWT). Sourced from the
    /// `ALDABRA_KOIOS_BEARER` env var only — never from the TOML file
    /// or CLI args. Bearers are credentials and must not get persisted
    /// alongside non-secret config. When set, every Koios request gets
    /// `Authorization: Bearer <token>` and bypasses the public-tier
    /// daily quota.
    pub koios_bearer: Option<String>,
    pub account: u32,
    pub index: u32,
    pub data_dir: PathBuf,
    /// Hard cap on outbound `wallet.send` lovelace. Tools must
    /// reject sends above this unless the caller passes `force=true`.
    /// Default is network-aware: mainnet 10 ADA (real value, tighter
    /// blast radius), preprod/preview 100 tADA (test ADA is
    /// faucet-replaceable). Override via TOML or
    /// `ALDABRA_MAX_SEND_LOVELACE`.
    pub max_send_lovelace: u64,
    /// Sandbox root for filesystem reads via `*_path` tool args
    /// (`reference_script_path`, `policy_cbor_path`). Tools must
    /// canonicalize both this root and the user-supplied path, then
    /// refuse any path whose canonical form does not live under this
    /// root. Default `$ALDABRA_DATA/scripts/`. Override via TOML or
    /// `ALDABRA_SAFE_READS_ROOT`. Created with 0o700 at startup if
    /// missing — the daemon user is the only intended writer.
    pub safe_reads_root: PathBuf,
}

/// Network-aware default for `max_send_lovelace`. See the docstring on
/// `Config::max_send_lovelace`.
fn default_max_send_for(network: Network) -> u64 {
    match network {
        Network::Mainnet => 10_000_000,
        Network::Preview | Network::Preprod => 100_000_000,
    }
}

#[derive(Debug, Default, Deserialize)]
struct FileConfig {
    #[serde(default)]
    network: Option<String>,
    #[serde(default)]
    koios_base: Option<String>,
    #[serde(default)]
    account: Option<u32>,
    #[serde(default)]
    index: Option<u32>,
    #[serde(default)]
    max_send_lovelace: Option<u64>,
    #[serde(default)]
    safe_reads_root: Option<String>,
}

fn parse_network(s: &str) -> Result<Network, ConfigError> {
    match s.to_ascii_lowercase().as_str() {
        "mainnet" => Ok(Network::Mainnet),
        "preview" => Ok(Network::Preview),
        "preprod" => Ok(Network::Preprod),
        other => Err(ConfigError::InvalidNetwork(other.to_string())),
    }
}

fn default_koios_for(network: Network) -> &'static str {
    match network {
        Network::Mainnet => "https://api.koios.rest/api/v1",
        Network::Preview => "https://preview.koios.rest/api/v1",
        Network::Preprod => "https://preprod.koios.rest/api/v1",
    }
}

fn default_data_dir() -> PathBuf {
    if let Ok(home) = std::env::var("HOME") {
        PathBuf::from(home).join(".aldabra")
    } else {
        PathBuf::from("/var/lib/aldabra")
    }
}

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("invalid network {0:?}: expected mainnet|preview|preprod")]
    InvalidNetwork(String),

    #[error("config file at {path}: {source}")]
    File {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("config file at {path}: {source}")]
    Parse {
        path: PathBuf,
        #[source]
        source: toml::de::Error,
    },

    #[error("env var {var} not parseable: {value:?}")]
    EnvParse { var: &'static str, value: String },
}

impl Config {
    /// Resolve the effective config from env + file + defaults.
    pub fn load() -> Result<Self, ConfigError> {
        let data_dir: PathBuf = std::env::var("ALDABRA_DATA")
            .map(PathBuf::from)
            .unwrap_or_else(|_| default_data_dir());

        // Optional file at $ALDABRA_DATA/config.toml
        let file_path = data_dir.join("config.toml");
        let file_cfg = if file_path.exists() {
            let raw = std::fs::read_to_string(&file_path).map_err(|e| ConfigError::File {
                path: file_path.clone(),
                source: e,
            })?;
            toml::from_str::<FileConfig>(&raw).map_err(|e| ConfigError::Parse {
                path: file_path.clone(),
                source: e,
            })?
        } else {
            FileConfig::default()
        };

        let network = if let Ok(env) = std::env::var("ALDABRA_NETWORK") {
            parse_network(&env)?
        } else if let Some(s) = file_cfg.network.as_deref() {
            parse_network(s)?
        } else {
            Network::Preprod
        };

        let koios_base = std::env::var("ALDABRA_KOIOS_BASE")
            .ok()
            .or(file_cfg.koios_base)
            .unwrap_or_else(|| default_koios_for(network).to_string());

        // Koios bearer is env-only — never sourced from disk. Empty
        // string is treated as "no bearer" so that an unset systemd
        // EnvironmentFile entry doesn't accidentally send `Bearer ""`.
        let koios_bearer = std::env::var("ALDABRA_KOIOS_BEARER")
            .ok()
            .filter(|s| !s.trim().is_empty());

        let account = match std::env::var("ALDABRA_ACCOUNT") {
            Ok(s) => s.parse::<u32>().map_err(|_| ConfigError::EnvParse {
                var: "ALDABRA_ACCOUNT",
                value: s,
            })?,
            Err(_) => file_cfg.account.unwrap_or(0),
        };

        let index = match std::env::var("ALDABRA_INDEX") {
            Ok(s) => s.parse::<u32>().map_err(|_| ConfigError::EnvParse {
                var: "ALDABRA_INDEX",
                value: s,
            })?,
            Err(_) => file_cfg.index.unwrap_or(0),
        };

        let max_send_lovelace = match std::env::var("ALDABRA_MAX_SEND_LOVELACE") {
            Ok(s) => s.parse::<u64>().map_err(|_| ConfigError::EnvParse {
                var: "ALDABRA_MAX_SEND_LOVELACE",
                value: s,
            })?,
            Err(_) => file_cfg
                .max_send_lovelace
                .unwrap_or_else(|| default_max_send_for(network)),
        };

        let safe_reads_root: PathBuf = std::env::var("ALDABRA_SAFE_READS_ROOT")
            .ok()
            .map(PathBuf::from)
            .or_else(|| file_cfg.safe_reads_root.as_ref().map(PathBuf::from))
            .unwrap_or_else(|| data_dir.join("scripts"));

        Ok(Self {
            network,
            koios_base,
            koios_bearer,
            account,
            index,
            data_dir,
            max_send_lovelace,
            safe_reads_root,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_full_toml() {
        let toml = r#"
            network = "mainnet"
            koios_base = "https://my.koios/api/v1"
            account = 7
            index = 3
        "#;
        let cfg: FileConfig = toml::from_str(toml).unwrap();
        assert_eq!(cfg.network.as_deref(), Some("mainnet"));
        assert_eq!(cfg.koios_base.as_deref(), Some("https://my.koios/api/v1"));
        assert_eq!(cfg.account, Some(7));
        assert_eq!(cfg.index, Some(3));
    }

    #[test]
    fn empty_toml_is_ok() {
        let cfg: FileConfig = toml::from_str("").unwrap();
        assert!(cfg.network.is_none());
        assert!(cfg.koios_base.is_none());
    }

    #[test]
    fn parse_network_accepts_canonical_names() {
        assert!(matches!(
            parse_network("mainnet").unwrap(),
            Network::Mainnet
        ));
        assert!(matches!(
            parse_network("Preview").unwrap(),
            Network::Preview
        ));
        assert!(matches!(
            parse_network("PREPROD").unwrap(),
            Network::Preprod
        ));
    }

    #[test]
    fn parse_network_rejects_garbage() {
        assert!(matches!(
            parse_network("ghostnet"),
            Err(ConfigError::InvalidNetwork(_))
        ));
    }

    #[test]
    fn default_koios_per_network() {
        assert!(default_koios_for(Network::Mainnet).contains("api.koios.rest"));
        assert!(default_koios_for(Network::Preprod).contains("preprod.koios.rest"));
        assert!(default_koios_for(Network::Preview).contains("preview.koios.rest"));
    }

    #[test]
    fn mainnet_default_max_send_is_tighter() {
        // Mainnet handles real value, so the default cap is 10 ADA.
        // Preprod/preview are faucet-replaceable, so 100 (t)ADA is fine.
        assert_eq!(default_max_send_for(Network::Mainnet), 10_000_000);
        assert_eq!(default_max_send_for(Network::Preprod), 100_000_000);
        assert_eq!(default_max_send_for(Network::Preview), 100_000_000);
        assert!(
            default_max_send_for(Network::Mainnet) < default_max_send_for(Network::Preprod),
            "mainnet default must be strictly tighter than preprod"
        );
    }
}
