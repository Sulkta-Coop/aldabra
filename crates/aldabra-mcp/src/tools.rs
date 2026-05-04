//! MCP tool handlers.
//!
//! Each `#[tool]` becomes a discoverable MCP tool. Tool names use
//! dotted notation per the MCP convention; the underlying Rust fn
//! names use snake_case.
//!
//! ## Phase 1 — read path
//!
//! - `wallet.address` — bech32 base address
//! - `wallet.network` — mainnet | preview | preprod
//! - `wallet.balance` — JSON `{lovelace, assets}`
//! - `wallet.utxos`   — JSON list of UTXOs
//!
//! ## Phase 2 — send path
//!
//! - `wallet.send` — build + sign + submit ADA payment, with hard
//!   cap guard (`max_send_lovelace`)
//! - `wallet.tx_status` — poll a submitted tx hash
//!
//! Returns:
//! - `String` results pass through `IntoContents` directly.
//! - `Result<String, String>` lets us surface chain / build errors
//!   as MCP tool-call errors instead of crashing the daemon.

use std::sync::Arc;

use aldabra_chain::{ChainBackend, KoiosClient};
use aldabra_core::{build_signed_payment, InputUtxo, Network, PaymentKey, ProtocolParams};
use rmcp::{model::ServerInfo, schemars, tool, ServerHandler};
use serde::Deserialize;

#[derive(Clone)]
pub struct WalletService {
    inner: Arc<WalletInner>,
}

struct WalletInner {
    network: Network,
    address: String,
    chain: KoiosClient,
    payment_key: PaymentKey,
    max_send_lovelace: u64,
}

impl WalletService {
    pub fn new(
        network: Network,
        address: String,
        koios_base: String,
        payment_key: PaymentKey,
        max_send_lovelace: u64,
    ) -> Self {
        Self {
            inner: Arc::new(WalletInner {
                network,
                address,
                chain: KoiosClient::new(koios_base),
                payment_key,
                max_send_lovelace,
            }),
        }
    }
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct SendArgs {
    /// Recipient bech32 address.
    pub to_address: String,
    /// Amount to send in lovelace (1 ADA = 1_000_000 lovelace).
    pub lovelace: u64,
    /// Bypass the configured `max_send_lovelace` hard cap. Only
    /// pass `true` for an intentional, user-confirmed large send.
    #[serde(default)]
    pub force: bool,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct TxStatusArgs {
    /// Hex-encoded transaction hash returned by `wallet.send`.
    pub tx_hash: String,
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

    #[tool(
        name = "wallet.send",
        description = "Build, sign, and submit an ADA payment from this wallet. Args: to_address (bech32), lovelace (u64), force (bool, optional). Refuses sends > max_send_lovelace unless force=true. Returns the tx hash on success."
    )]
    async fn wallet_send(
        &self,
        #[tool(aggr)] SendArgs { to_address, lovelace, force }: SendArgs,
    ) -> Result<String, String> {
        if lovelace == 0 {
            return Err("lovelace must be > 0".into());
        }
        if lovelace > self.inner.max_send_lovelace && !force {
            return Err(format!(
                "lovelace {lovelace} exceeds max_send_lovelace {}; pass force=true to override",
                self.inner.max_send_lovelace
            ));
        }

        let utxos = self
            .inner
            .chain
            .get_utxos(&self.inner.address)
            .await
            .map_err(|e| format!("fetch utxos: {e}"))?;
        if utxos.is_empty() {
            return Err(format!(
                "no utxos at wallet address {} — fund the wallet first",
                self.inner.address
            ));
        }

        let inputs: Vec<InputUtxo> = utxos
            .into_iter()
            .map(|u| InputUtxo {
                tx_hash_hex: u.tx_hash,
                output_index: u.output_index,
                lovelace: u.lovelace,
            })
            .collect();

        let cbor = build_signed_payment(
            &self.inner.payment_key,
            self.inner.network,
            &inputs,
            &self.inner.address,
            &to_address,
            lovelace,
            &ProtocolParams::default(),
        )
        .map_err(|e| format!("build/sign: {e}"))?;

        let tx_hash = self
            .inner
            .chain
            .submit_tx(&cbor)
            .await
            .map_err(|e| format!("submit: {e}"))?;
        Ok(tx_hash)
    }

    #[tool(
        name = "wallet.tx_status",
        description = "Poll a submitted transaction's confirmation status. Args: tx_hash (hex). Returns JSON {status: confirmed|not_found, block_height?, epoch?}."
    )]
    async fn wallet_tx_status(
        &self,
        #[tool(aggr)] TxStatusArgs { tx_hash }: TxStatusArgs,
    ) -> Result<String, String> {
        let status = self
            .inner
            .chain
            .tx_status(&tx_hash)
            .await
            .map_err(|e| e.to_string())?;
        serde_json::to_string(&status).map_err(|e| e.to_string())
    }
}

#[tool(tool_box)]
impl ServerHandler for WalletService {
    fn get_info(&self) -> ServerInfo {
        ServerInfo {
            instructions: Some(
                "aldabra — Cardano lite wallet over MCP. Phase 1 (read): wallet.address, wallet.network, wallet.balance, wallet.utxos. Phase 2 (send): wallet.send, wallet.tx_status. Native-asset send + Plutus land in phase 3+.".into(),
            ),
            ..Default::default()
        }
    }
}
