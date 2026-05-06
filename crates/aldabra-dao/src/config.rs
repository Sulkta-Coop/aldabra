//! Per-DAO config files and active-DAO selector.
//!
//! ## Layout on disk
//!
//! ```text
//! $ALDABRA_DATA/
//!   daos/
//!     sulkta.json          ← named DAO config files
//!     bobs_dao.json
//!     alices_dao.json
//!     .active              ← regular file containing the active DAO name
//! ```
//!
//! `.active` is a regular text file (not a symlink) for portability across
//! filesystems and to avoid confusing tools that follow symlinks.
//!
//! ## Adding a DAO
//!
//! Two paths:
//!
//! 1. Manual — caller supplies every field of [`DaoConfig`] (governor
//!    address, gov-token policy, etc) and we save it.
//! 2. From-chain bootstrap — caller supplies the DAO's `initial_spend`
//!    txhash#index, we fetch the governor UTxO, decode the datum, infer
//!    the rest. See [`crate::reader::bootstrap_from_chain`]. This is
//!    the friendly path; the manual path is for cold-bootstrap or
//!    pre-genesis configuration.
//!
//! ## Why files, not env vars
//!
//! Multi-DAO would be unwieldy as env vars. Files let us hot-swap which
//! DAO is "active" without restarting the daemon, and let users version-
//! control their DAO list if they want to.

use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

use crate::error::{DaoError, DaoResult};

/// Cardano network the DAO lives on.
///
/// We keep our own `Network` mirror rather than re-export
/// `aldabra_core::Network` because `DaoConfig` is serialized as JSON;
/// having a stable wire type owned by this crate prevents config-file
/// breakage if the core crate's Network enum gains variants.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DaoNetwork {
    Mainnet,
    Preprod,
    Preview,
}

impl Default for DaoNetwork {
    fn default() -> Self {
        Self::Mainnet
    }
}

/// One named DAO. Captures every Sulkta-specific value as an
/// instance field so the rest of the crate is config-driven.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DaoConfig {
    /// Human-friendly label. Also the basename of the config file
    /// (`<name>.json`). Constrained to `[a-z0-9_-]+` for filesystem
    /// safety; enforced by [`DaoStore::register`].
    pub name: String,

    /// Free-form description for humans. Optional.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,

    /// Governor script address (bech32). Holds the singleton
    /// GovernorDatum UTxO.
    pub governor_addr: String,

    /// Stakes script address (bech32). Each user's stake is a UTxO at
    /// this address with a StakeDatum. For Agora deployments fronted by
    /// Clarity / MLabs, this address is shared across all DAOs (the
    /// Plutarch validator is parameterized by the gov token, so one
    /// script address handles all of them).
    pub stakes_addr: String,

    /// Treasury script address (bech32). Holds DAO treasury funds. Spendable
    /// only by tx that burns a single GAT minted by a passed proposal.
    pub treasury_addr: String,

    /// Governance token policy id (56 hex chars / 28 bytes).
    pub gov_token_policy: String,

    /// Governance token asset name in hex.
    pub gov_token_name_hex: String,

    /// Initial-spend tx ref of the DAO bootstrap, as `txhash#index`.
    /// Used by Agora as the "DAO identifier" — every Agora call cites
    /// this ref to disambiguate which DAO instance the tx is for.
    pub initial_spend: String,

    /// Maximum cosigners on a proposal — copied from Agora bootstrap.
    pub max_cosigners: u32,

    /// Treasury reference-config currency symbol (56 hex chars).
    /// Identifies a config-bearing UTxO referenced by Agora effects.
    pub treasury_ref_config: String,

    /// Cardano network this DAO lives on.
    #[serde(default)]
    pub network: DaoNetwork,

    // ─── Phase 4 prerequisites — populated by `dao_discover_scripts` ─────────
    //
    // All optional: existing configs registered before Phase 4 still load.
    // The dao_discover_scripts MCP tool fills these in by inspecting on-chain
    // state at the governor / stakes / treasury addresses.

    /// Proposal validator address (bech32). Where new proposal UTxOs land.
    /// Different from stakes_addr / governor_addr — separate parameterized
    /// validator. Discoverable from any tx that created a proposal.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proposal_addr: Option<String>,

    /// StakeST minting policy id (56 hex chars). Mints exactly one
    /// "stake state thread" token per stake; the asset_name on the token
    /// equals the stake validator's script hash.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stake_st_policy: Option<String>,

    /// ProposalST minting policy id (56 hex chars). Mints one token per
    /// proposal with empty asset name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proposal_st_policy: Option<String>,

    /// Governance Authority Token (GAT) minting policy id (56 hex chars).
    /// Phase 4c-bis: required for the MintGATs path that fires when an
    /// effected proposal advances Locked → Finished. Parameterized by the
    /// governor STT asset class — the policy is deterministic given the
    /// DAO's deployment params.
    ///
    /// **Caveat for Sulkta:** as of 2026-05-06 no MintGATs tx has fired,
    /// so the policy id isn't observable from any minted asset on chain.
    /// Either decode the deployed governor validator's CBOR to extract
    /// the parameter, or hand-populate from MLabs's deployment record.
    /// The GAT-minting builder errors cleanly if this is `None`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gat_policy: Option<String>,

    /// Reference UTxOs for each Agora script (so we don't re-discover on
    /// every tx). Stored as `txhash#index` strings. Optional — falls back
    /// to a lookup at use time when absent.
    #[serde(default)]
    pub script_refs: ScriptRefs,
}

/// Cached UTxO references for the parameterized Agora scripts. Populated by
/// [`dao_discover_scripts`], consumed by Phase 4 builders so each tx can
/// cite reference inputs without a fresh chain query.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ScriptRefs {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub governor_validator: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stake_validator: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proposal_validator: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub treasury_validator: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stake_st_policy: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proposal_st_policy: Option<String>,
    /// Reference UTxO for the Governance Authority Token (GAT) minting
    /// policy script. Populate alongside `cfg.gat_policy` for the
    /// Phase 4c-bis MintGATs path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gat_policy_ref: Option<String>,
}

impl DaoConfig {
    /// Validate name + hex-formatted fields. Called on every save.
    pub fn validate(&self) -> DaoResult<()> {
        if self.name.is_empty() {
            return Err(DaoError::Config("name is empty".into()));
        }
        if !self
            .name
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-')
        {
            return Err(DaoError::Config(format!(
                "name {:?} must match [a-z0-9_-]+",
                self.name
            )));
        }
        if self.gov_token_policy.len() != 56 || hex::decode(&self.gov_token_policy).is_err() {
            return Err(DaoError::Config(format!(
                "gov_token_policy {:?} is not 56 hex chars",
                self.gov_token_policy
            )));
        }
        if hex::decode(&self.gov_token_name_hex).is_err() {
            return Err(DaoError::Config(format!(
                "gov_token_name_hex {:?} is not valid hex",
                self.gov_token_name_hex
            )));
        }
        if self.treasury_ref_config.len() != 56
            || hex::decode(&self.treasury_ref_config).is_err()
        {
            return Err(DaoError::Config(format!(
                "treasury_ref_config {:?} is not 56 hex chars",
                self.treasury_ref_config
            )));
        }
        if !self.initial_spend.contains('#') {
            return Err(DaoError::Config(format!(
                "initial_spend {:?} must be in 'txhash#index' form",
                self.initial_spend
            )));
        }
        // Validate optional 56-hex policy ids when set.
        for (name, val) in [
            ("stake_st_policy", &self.stake_st_policy),
            ("proposal_st_policy", &self.proposal_st_policy),
            ("gat_policy", &self.gat_policy),
        ] {
            if let Some(v) = val {
                if v.len() != 56 || hex::decode(v).is_err() {
                    return Err(DaoError::Config(format!(
                        "{name} {v:?} is not 56 hex chars"
                    )));
                }
            }
        }
        // Address validation is delegated to Pallas at first use; we
        // don't bech32-decode here to avoid coupling config validation
        // to the address parser.
        Ok(())
    }
}

/// Marker for the active-DAO file content.
///
/// `.active` holds plain UTF-8 text matching one registered DAO name.
/// Wrapper exists so [`DaoStore`] returns a typed handle rather than
/// a raw string at the API boundary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveDao(pub String);

impl ActiveDao {
    pub fn name(&self) -> &str {
        &self.0
    }
}

/// File-backed DAO config store rooted at `<data_dir>/daos/`.
///
/// Cheap to construct; no I/O happens until a method is called. Re-
/// reading from disk on every call is intentional — we want
/// add/remove/switch operations to take effect without daemon
/// restart, and the volume of DAOs on a single user's machine is
/// always tiny (single digits).
pub struct DaoStore {
    root: PathBuf,
}

impl DaoStore {
    /// Construct a store under `<data_dir>/daos/`. Does not create the
    /// directory — that happens lazily on first write.
    pub fn new(data_dir: &Path) -> Self {
        Self {
            root: data_dir.join("daos"),
        }
    }

    fn config_path(&self, name: &str) -> PathBuf {
        self.root.join(format!("{name}.json"))
    }

    fn active_path(&self) -> PathBuf {
        self.root.join(".active")
    }

    fn ensure_dir(&self) -> DaoResult<()> {
        fs::create_dir_all(&self.root)?;
        Ok(())
    }

    /// Save a config and (if no DAO is active yet) make it active.
    pub fn register(&self, cfg: &DaoConfig) -> DaoResult<()> {
        cfg.validate()?;
        self.ensure_dir()?;
        let path = self.config_path(&cfg.name);
        let bytes = serde_json::to_vec_pretty(cfg)?;
        fs::write(&path, bytes)?;

        // First-registered DAO becomes active automatically — saves
        // a step for the typical single-DAO user.
        if self.get_active().is_err() {
            self.set_active(&cfg.name)?;
        }
        Ok(())
    }

    /// Load by name. Returns [`DaoError::Config`] if missing.
    pub fn load(&self, name: &str) -> DaoResult<DaoConfig> {
        let path = self.config_path(name);
        let bytes = fs::read(&path).map_err(|_| {
            DaoError::Config(format!("DAO {name:?} not registered (no {})", path.display()))
        })?;
        let cfg: DaoConfig = serde_json::from_slice(&bytes)?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// List all registered DAO names, sorted.
    pub fn list(&self) -> DaoResult<Vec<String>> {
        if !self.root.exists() {
            return Ok(Vec::new());
        }
        let mut out = Vec::new();
        for entry in fs::read_dir(&self.root)? {
            let entry = entry?;
            let path = entry.path();
            if path.extension().and_then(|s| s.to_str()) == Some("json") {
                if let Some(stem) = path.file_stem().and_then(|s| s.to_str()) {
                    out.push(stem.to_string());
                }
            }
        }
        out.sort();
        Ok(out)
    }

    /// Delete a config by name. If it was the active DAO, clears active.
    pub fn remove(&self, name: &str) -> DaoResult<()> {
        let path = self.config_path(name);
        if !path.exists() {
            return Err(DaoError::Config(format!("DAO {name:?} not registered")));
        }
        fs::remove_file(&path)?;
        if let Ok(active) = self.get_active() {
            if active.name() == name {
                let _ = fs::remove_file(self.active_path());
            }
        }
        Ok(())
    }

    /// Set the active DAO. Errors if `name` isn't registered.
    pub fn set_active(&self, name: &str) -> DaoResult<()> {
        if !self.config_path(name).exists() {
            return Err(DaoError::Config(format!(
                "cannot activate DAO {name:?}: not registered"
            )));
        }
        self.ensure_dir()?;
        fs::write(self.active_path(), name)?;
        Ok(())
    }

    /// Read the active DAO marker. Errors if no DAO is active.
    pub fn get_active(&self) -> DaoResult<ActiveDao> {
        let path = self.active_path();
        let bytes = fs::read(&path)
            .map_err(|_| DaoError::Config("no active DAO selected".into()))?;
        let name = String::from_utf8(bytes)
            .map_err(|e| DaoError::Config(format!(".active is not valid UTF-8: {e}")))?;
        let name = name.trim().to_string();
        if name.is_empty() {
            return Err(DaoError::Config(".active is empty".into()));
        }
        Ok(ActiveDao(name))
    }

    /// Resolve the named DAO, or fall through to the active one if `name`
    /// is `None`. The standard pattern at every DAO-tool entry point.
    pub fn resolve(&self, name: Option<&str>) -> DaoResult<DaoConfig> {
        match name {
            Some(n) => self.load(n),
            None => {
                let active = self.get_active()?;
                self.load(active.name())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    fn cfg(name: &str) -> DaoConfig {
        DaoConfig {
            name: name.to_string(),
            description: Some("test".into()),
            governor_addr: "addr1w8v73wfrru7smn738k6c5xafqvl2tgsvct7dtztc4jwlf4c35jnmy".into(),
            stakes_addr: "addr1w8msu7psehjlcu5glzjgjtq53m4mk75c9d2p8hfjwyknmfqskkah8".into(),
            treasury_addr: "addr1wx2xrpft9f97ggz4u5yrkev4u340fzfsrqama95kp8l2v6qll696y".into(),
            gov_token_policy: "9c4bd4a90cdb73d9ff681215ecf7dea9fb183d916d30487d17098e05".into(),
            gov_token_name_hex: "546572726170696e".into(),
            initial_spend:
                "5a7e33f6c399a09b74d607397a20b105e6e1462dd67c6569fa7549eafcfe8cc5#0"
                    .into(),
            max_cosigners: 5,
            treasury_ref_config:
                "d9a1cdac8d196ad9303e0faedba992ff31f5bc2186740c362686cfad".into(),
            network: DaoNetwork::Mainnet,
            proposal_addr: None,
            stake_st_policy: None,
            proposal_st_policy: None,
            gat_policy: None,
            script_refs: ScriptRefs::default(),
        }
    }

    #[test]
    fn register_makes_first_dao_active() {
        let dir = tempdir().unwrap();
        let store = DaoStore::new(dir.path());
        store.register(&cfg("sulkta")).unwrap();
        assert_eq!(store.get_active().unwrap().name(), "sulkta");
    }

    #[test]
    fn second_register_does_not_change_active() {
        let dir = tempdir().unwrap();
        let store = DaoStore::new(dir.path());
        store.register(&cfg("sulkta")).unwrap();
        store.register(&cfg("bobs_dao")).unwrap();
        assert_eq!(store.get_active().unwrap().name(), "sulkta");
    }

    #[test]
    fn list_is_sorted() {
        let dir = tempdir().unwrap();
        let store = DaoStore::new(dir.path());
        store.register(&cfg("zzz")).unwrap();
        store.register(&cfg("aaa")).unwrap();
        store.register(&cfg("mmm")).unwrap();
        assert_eq!(store.list().unwrap(), vec!["aaa", "mmm", "zzz"]);
    }

    #[test]
    fn set_active_rejects_unknown() {
        let dir = tempdir().unwrap();
        let store = DaoStore::new(dir.path());
        assert!(store.set_active("nope").is_err());
    }

    #[test]
    fn remove_clears_active_if_was_active() {
        let dir = tempdir().unwrap();
        let store = DaoStore::new(dir.path());
        store.register(&cfg("sulkta")).unwrap();
        store.remove("sulkta").unwrap();
        assert!(store.get_active().is_err());
    }

    #[test]
    fn resolve_falls_through_to_active() {
        let dir = tempdir().unwrap();
        let store = DaoStore::new(dir.path());
        store.register(&cfg("sulkta")).unwrap();
        let cfg = store.resolve(None).unwrap();
        assert_eq!(cfg.name, "sulkta");
    }

    #[test]
    fn resolve_named_overrides_active() {
        let dir = tempdir().unwrap();
        let store = DaoStore::new(dir.path());
        store.register(&cfg("sulkta")).unwrap();
        store.register(&cfg("bobs_dao")).unwrap();
        let cfg = store.resolve(Some("bobs_dao")).unwrap();
        assert_eq!(cfg.name, "bobs_dao");
    }

    #[test]
    fn validate_rejects_bad_name() {
        let mut c = cfg("sulkta");
        c.name = "Sulkta DAO".into(); // uppercase + space
        assert!(c.validate().is_err());
    }

    #[test]
    fn validate_rejects_short_policy() {
        let mut c = cfg("sulkta");
        c.gov_token_policy = "abc".into();
        assert!(c.validate().is_err());
    }
}
