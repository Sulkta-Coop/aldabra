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
use aldabra_core::{
    build_signed_payment_with_assets, build_unsigned_payment_with_assets, hex_decode, AssetSpec,
    InputUtxo, Network, PaymentKey, ProtocolParams,
};
use rmcp::{model::ServerInfo, schemars, tool, ServerHandler};
use serde::Deserialize;

/// MCP-facing asset spec — separate from `aldabra_core::AssetSpec`
/// so the JsonSchema derive doesn't bleed schemars into the
/// security-boundary crate.
#[derive(Debug, Deserialize, schemars::JsonSchema, Clone)]
pub struct McpAssetSpec {
    /// 56-char hex (28 bytes) Cardano policy ID.
    pub policy_id_hex: String,
    /// Hex-encoded asset name, 0-64 hex chars (0-32 bytes).
    pub asset_name_hex: String,
    pub quantity: u64,
}

impl From<McpAssetSpec> for AssetSpec {
    fn from(m: McpAssetSpec) -> Self {
        Self {
            policy_id_hex: m.policy_id_hex,
            asset_name_hex: m.asset_name_hex,
            quantity: m.quantity,
        }
    }
}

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
    /// Optional native assets to include in the payment output.
    /// Each entry needs the policy_id (56 hex chars) + asset_name
    /// (hex of raw bytes, 0-64 chars) + quantity.
    #[serde(default)]
    pub assets: Vec<McpAssetSpec>,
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

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct UnsignedSendArgs {
    /// Recipient bech32 address.
    pub to_address: String,
    /// Amount to send in lovelace.
    pub lovelace: u64,
    /// Optional native assets to include in the payment output.
    #[serde(default)]
    pub assets: Vec<McpAssetSpec>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct SubmitSignedArgs {
    /// Hex-encoded signed transaction CBOR — produced by an external
    /// cold-signer that consumed the unsigned CBOR returned by
    /// `wallet.send.unsigned`.
    pub signed_cbor_hex: String,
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
        description = "Build, sign, and submit a payment (ADA + optional native assets) from this wallet. Args: to_address (bech32), lovelace (u64), assets (optional array of {policy_id_hex, asset_name_hex, quantity}), force (bool, optional). Refuses sends > max_send_lovelace unless force=true. Returns the tx hash on success."
    )]
    async fn wallet_send(
        &self,
        #[tool(aggr)] SendArgs {
            to_address,
            lovelace,
            assets,
            force,
        }: SendArgs,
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
                assets: u.assets,
            })
            .collect();
        let asset_specs: Vec<AssetSpec> = assets.into_iter().map(Into::into).collect();

        let cbor = build_signed_payment_with_assets(
            &self.inner.payment_key,
            self.inner.network,
            &inputs,
            &self.inner.address,
            &to_address,
            lovelace,
            &asset_specs,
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

    #[tool(
        name = "wallet.send.unsigned",
        description = "Build a payment without signing or submitting. Returns JSON {cbor_hex, summary}: the unsigned tx CBOR for a cold-signer + a human-readable summary (predicted tx_hash, send/fee/change amounts). For high-value flows where the daemon must not auto-sign. After review + offline signing, submit the signed bytes via wallet.submit_signed_tx."
    )]
    async fn wallet_send_unsigned(
        &self,
        #[tool(aggr)] UnsignedSendArgs {
            to_address,
            lovelace,
            assets,
        }: UnsignedSendArgs,
    ) -> Result<String, String> {
        if lovelace == 0 {
            return Err("lovelace must be > 0".into());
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
                assets: u.assets,
            })
            .collect();
        let asset_specs: Vec<AssetSpec> = assets.into_iter().map(Into::into).collect();

        let unsigned = build_unsigned_payment_with_assets(
            self.inner.network,
            &inputs,
            &self.inner.address,
            &to_address,
            lovelace,
            &asset_specs,
            &ProtocolParams::default(),
        )
        .map_err(|e| format!("build: {e}"))?;
        serde_json::to_string(&unsigned).map_err(|e| e.to_string())
    }

    #[tool(
        name = "wallet.submit_signed_tx",
        description = "Submit a pre-signed transaction. Args: signed_cbor_hex (hex-encoded signed tx CBOR from a cold-signer). Returns the on-chain tx hash on success. Use after wallet.send.unsigned + offline signing."
    )]
    async fn wallet_submit_signed_tx(
        &self,
        #[tool(aggr)] SubmitSignedArgs { signed_cbor_hex }: SubmitSignedArgs,
    ) -> Result<String, String> {
        let bytes = hex_decode(&signed_cbor_hex).map_err(|e| format!("decode: {e}"))?;
        self.inner
            .chain
            .submit_tx(&bytes)
            .await
            .map_err(|e| format!("submit: {e}"))
    }
}

#[tool(tool_box)]
impl ServerHandler for WalletService {
    fn get_info(&self) -> ServerInfo {
        ServerInfo {
            instructions: Some(
                "aldabra — Cardano lite wallet over MCP. Phase 1 (read): wallet.address, wallet.network, wallet.balance, wallet.utxos. Phase 2 (send): wallet.send (auto-sign), wallet.send.unsigned + wallet.submit_signed_tx (cold-sign flow), wallet.tx_status. Native-asset send + Plutus land in phase 3+.".into(),
            ),
            ..Default::default()
        }
    }
}
