//! aldabra chain backends — Koios first, Ogmios next.
//!
//! Trait-first design: the MCP server depends on [`ChainBackend`], not
//! on a specific implementation. Swapping Koios → Ogmios is a config
//! change.
//!
//! Phase 1: read-only queries (`get_utxos`, `get_balance`) against
//! Koios over HTTPS.
//!
//! Phase 2 (TODO): submission paths — `submit_tx`, `tx_status`.
//!
//! ## Backends
//!
//! - [`koios::KoiosClient`] — Koios REST client (POST `/address_utxos`,
//!   `/address_info`). Sulkta runs its own Koios on Rackham; the
//!   public `https://api.koios.rest/api/v1` works as a fallback.
//! - Ogmios (TODO) — websocket client.

use serde::{Deserialize, Serialize};
use thiserror::Error;

pub mod koios;

pub use koios::KoiosClient;

#[derive(Debug, Error)]
pub enum ChainError {
    #[error("network error: {0}")]
    Network(String),

    #[error("backend returned malformed response: {0}")]
    Decode(String),

    #[error("not yet implemented (phase 1 scaffold)")]
    NotYetImplemented,
}

/// One UTXO at an address. Multi-asset bundle is a flat map of
/// `policy_id || asset_name_hex` → quantity for now. We'll model it
/// more strictly when minting lands in phase 3.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Utxo {
    pub tx_hash: String,
    pub output_index: u32,
    pub lovelace: u64,
    /// Hex-encoded `policy_id || asset_name_hex` → quantity.
    /// Empty for plain ADA UTXOs.
    pub assets: std::collections::BTreeMap<String, u64>,
}

/// Aggregated balance at an address.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Balance {
    pub lovelace: u64,
    pub assets: std::collections::BTreeMap<String, u64>,
}

#[async_trait::async_trait]
pub trait ChainBackend: Send + Sync {
    async fn get_utxos(&self, address: &str) -> Result<Vec<Utxo>, ChainError>;
    async fn get_balance(&self, address: &str) -> Result<Balance, ChainError>;
    // Phase 2:
    // async fn submit_tx(&self, raw_tx_cbor: &[u8]) -> Result<String, ChainError>;
    // async fn tx_status(&self, tx_hash: &str) -> Result<TxStatus, ChainError>;
}
