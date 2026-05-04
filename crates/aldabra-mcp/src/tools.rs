//! MCP tool handlers — Phase 1 read-path tools.
//!
//! Each `#[tool]` becomes a discoverable MCP tool. Tool names use
//! dotted notation per the MCP convention; the underlying Rust fn
//! names use snake_case.
//!
//! Returns:
//! - `String` results pass through `IntoContents` directly.
//! - `Result<String, String>` lets us surface chain errors as MCP
//!   tool-call errors instead of crashing the daemon.

use std::sync::Arc;

use aldabra_chain::{ChainBackend, KoiosClient};
use aldabra_core::Network;
use rmcp::{model::ServerInfo, tool, ServerHandler};

#[derive(Clone)]
pub struct WalletService {
    inner: Arc<WalletInner>,
}

struct WalletInner {
    network: Network,
    address: String,
    chain: KoiosClient,
}

impl WalletService {
    pub fn new(network: Network, address: String, koios_base: String) -> Self {
        Self {
            inner: Arc::new(WalletInner {
                network,
                address,
                chain: KoiosClient::new(koios_base),
            }),
        }
    }
}

#[tool(tool_box)]
impl WalletService {
    #[tool(
        name = "wallet.address",
        description = "Return the wallet's primary base address (CIP-1852, account 0, index 0) as a bech32 string"
    )]
    async fn wallet_address(&self) -> String {
        self.inner.address.clone()
    }

    #[tool(
        name = "wallet.network",
        description = "Return the configured Cardano network: mainnet, preview, or preprod"
    )]
    async fn wallet_network(&self) -> String {
        match self.inner.network {
            Network::Mainnet => "mainnet".into(),
            Network::Preview => "preview".into(),
            Network::Preprod => "preprod".into(),
        }
    }

    #[tool(
        name = "wallet.balance",
        description = "Query ADA + native-asset balance at the wallet address. Returns JSON {lovelace, assets}."
    )]
    async fn wallet_balance(&self) -> Result<String, String> {
        let bal = self
            .inner
            .chain
            .get_balance(&self.inner.address)
            .await
            .map_err(|e| e.to_string())?;
        serde_json::to_string(&bal).map_err(|e| e.to_string())
    }

    #[tool(
        name = "wallet.utxos",
        description = "List UTXOs at the wallet address as a JSON array of {tx_hash, output_index, lovelace, assets}."
    )]
    async fn wallet_utxos(&self) -> Result<String, String> {
        let utxos = self
            .inner
            .chain
            .get_utxos(&self.inner.address)
            .await
            .map_err(|e| e.to_string())?;
        serde_json::to_string(&utxos).map_err(|e| e.to_string())
    }
}

#[tool(tool_box)]
impl ServerHandler for WalletService {
    fn get_info(&self) -> ServerInfo {
        ServerInfo {
            instructions: Some(
                "aldabra — Cardano lite wallet over MCP. Phase 1 (read path): wallet.address, wallet.network, wallet.balance, wallet.utxos. Spending tools land in phase 2.".into(),
            ),
            ..Default::default()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn service_constructs_and_clones() {
        let svc = WalletService::new(
            Network::Preprod,
            "addr_test1qxyz".into(),
            "https://preprod.koios.rest/api/v1".into(),
        );
        let cloned = svc.clone();
        // Arc<WalletInner> means clone is cheap and shares state.
        assert_eq!(svc.inner.address, cloned.inner.address);
    }
}
