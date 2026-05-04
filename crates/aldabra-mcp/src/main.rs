//! aldabra — MCP server entry point.
//!
//! Speaks MCP over stdio. Any MCP client (Claude Code, OpenClaw, etc.)
//! launches this as a subprocess and gets a wallet's worth of tools.
//!
//! ## Phase 1 tools (target — server wiring lands in 1.7)
//!
//! - `wallet.address` — derived CIP-1852 base address
//! - `wallet.balance` — ADA + native-asset balance via chain backend
//! - `wallet.utxos`   — list UTXOs at the wallet address
//! - `wallet.network` — configured network selector
//!
//! ## Phase 2-4 tools
//!
//! See `ROADMAP.md` at the repo root.
//!
//! ## Logging
//!
//! Stderr only — stdout is the MCP transport, must stay clean.

mod bootstrap;
mod config;
mod tools;

use std::process::ExitCode;

use anyhow::Result;
use rmcp::{transport::stdio, ServiceExt};
use tracing_subscriber::EnvFilter;

use crate::config::Config;
use crate::tools::WalletService;

#[tokio::main]
async fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .init();

    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            tracing::error!("{e:#}");
            ExitCode::FAILURE
        }
    }
}

async fn run() -> Result<()> {
    let cfg = Config::load()?;
    tracing::info!(
        network = ?cfg.network,
        koios = %cfg.koios_base,
        account = cfg.account,
        index = cfg.index,
        data_dir = %cfg.data_dir.display(),
        "aldabra starting"
    );

    // First-run bootstrap reads the mnemonic from stdin, which would
    // collide with the MCP transport once `serve()` runs. So
    // bootstrap is gated behind a `--bootstrap` arg: do that once
    // out-of-band, then start the daemon normally.
    let bootstrap_only = std::env::args().any(|a| a == "--bootstrap");
    let mnemonic_path = bootstrap::mnemonic_path(&cfg.data_dir);

    if !mnemonic_path.exists() && !bootstrap_only {
        anyhow::bail!(
            "no mnemonic at {}. run `aldabra --bootstrap` first to set one up.",
            mnemonic_path.display()
        );
    }

    let root = bootstrap::load_or_create_root_key(&cfg.data_dir)?;
    let address = aldabra_core::derive_base_address(
        &root,
        cfg.network,
        cfg.account,
        cfg.index,
    )?;
    let payment_key =
        aldabra_core::derive_payment_key(&root, cfg.account, cfg.index);
    let stake_key = aldabra_core::derive_stake_key(&root, cfg.account);
    tracing::info!(%address, "derived base address");

    if bootstrap_only {
        eprintln!("aldabra: bootstrap complete. address = {address}");
        return Ok(());
    }

    // Hand off to the MCP server. From this point on stdin/stdout
    // belong to the JSON-RPC transport — no more eprintln-prompting.
    let service = WalletService::new(
        cfg.network,
        address,
        cfg.koios_base,
        payment_key,
        stake_key,
        cfg.max_send_lovelace,
    );
    let server = service
        .serve(stdio())
        .await
        .map_err(|e| anyhow::anyhow!("rmcp serve failed: {e}"))?;
    server
        .waiting()
        .await
        .map_err(|e| anyhow::anyhow!("rmcp wait failed: {e}"))?;
    Ok(())
}
