//! sulkta-wallet — MCP server entry point.
//!
//! Speaks MCP over stdio. Any MCP client (Claude Code, OpenClaw, etc.)
//! launches this as a subprocess and gets a wallet's worth of tools.
//!
//! ## Phase 1 tools
//!
//! - `wallet.address` — return the derived base address (placeholder
//!   until wallet-core's CIP-1852 derivation lands)
//! - `wallet.balance` — query balance via the configured chain backend
//!
//! ## Phase 2-4 tools (TODO)
//!
//! See ROADMAP.md at the repo root.
//!
//! ## Config
//!
//! For now: hardcoded mainnet + a stub Koios client. Real config
//! loading + mnemonic-from-encrypted-file lands once the core
//! derivation API is real.
//!
//! ## Logging
//!
//! Stderr only — stdout is the MCP transport, must stay clean.

use anyhow::Result;
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> Result<()> {
    // Stderr only — stdout is MCP transport
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .init();

    tracing::info!("sulkta-wallet starting (phase 1 scaffold)");

    // TODO(phase 1):
    //   1. Load config (network, koios url, mnemonic path)
    //   2. Bootstrap mnemonic (interactive on first run, age-decrypt thereafter)
    //   3. Derive root key
    //   4. Build the chain backend
    //   5. Construct the MCP server with tool handlers
    //   6. Run it on stdio

    // For now: a smoke-test print so the binary actually does something
    // when invoked manually (not through MCP).
    tracing::info!(
        target_address = %wallet_core::derive_base_address(
            &dummy_root_key()?,
            wallet_core::Network::Mainnet,
            0,
            0,
        )?,
        "scaffold smoke test — derived placeholder address",
    );

    Ok(())
}

/// Phase 1 only — produces a zero-bytes RootKey so the placeholder
/// address derivation runs. Will be deleted once real mnemonic loading
/// lands.
fn dummy_root_key() -> Result<wallet_core::RootKey> {
    // Need a way to construct one from this crate without exposing
    // private fields. Phase 1: temporary public constructor on
    // wallet-core, gated behind a #[cfg(test)] or feature flag and
    // removed before phase 2.
    //
    // For tonight: this fn is a TODO marker — the smoke test won't
    // actually run until we finish wallet-core::Mnemonic::into_root_key.
    anyhow::bail!("phase 1 scaffold: real mnemonic loading not yet implemented")
}
