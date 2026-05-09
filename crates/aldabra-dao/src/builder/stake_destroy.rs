//! Build a `dao_stake_destroy` transaction.
//!
//! Destroys a stake UTxO, burning its StakeST token and returning the
//! locked governance tokens (TRP for Sulkta) + lovelace to the owner's
//! wallet.
//!
//! ## Tx shape
//!
//! - **Inputs**:
//!   - The stake UTxO to destroy (Plutus spend, redeemer = `Destroy`).
//!   - Optionally a funding wallet UTxO (the stake's lovelace itself
//!     usually covers fees, so we make funding optional via collateral
//!     selection — caller still needs ≥5 ADA collateral).
//! - **Collateral**: ADA-only ≥5 ADA wallet UTxO.
//! - **Reference inputs**: stake validator + StakeST minting policy.
//! - **Mint**: -1 StakeST (asset name = stake validator script hash).
//! - **Outputs**: a single wallet output carrying `(stake.lovelace + funding -
//!   fee)` ADA + the gov-token quantity that was locked.
//!
//! ## What the validator enforces
//!
//! From `Agora/Stake/Redeemers.hs` `pdestroy` (~L432):
//!
//! 1. Owner signs (`pisSignedBy False` — delegatees rejected).
//! 2. Stake is unlocked (`locked_by` is empty / no Created-or-Voted-or-Cosigned).
//! 3. No stake UTxO at `stakes_addr` in outputs (= the stake is burnt).
//!
//! From `Agora/Stake/Scripts.hs` `stakePolicy` burn branch (~L161):
//!
//! 4. `burntST == -spentST` — quantity burnt equals what's input.
//!    Single-stake destroy means burn -1.

use pallas_codec::minicbor;
use pallas_crypto::hash::Hash;
use pallas_txbuilder::{BuildConway, Input, Output, ScriptKind, StagingTransaction};

use crate::agora::stake::{Credential, StakeRedeemer};
use crate::config::{DaoConfig, DaoNetwork};
use crate::error::{DaoError, DaoResult};

use super::proposal_create::{
    parse_address, parse_script_hash, parse_tx_hash, ReferenceUtxo, StakeUtxoIn, WalletUtxo,
    MIN_COLLATERAL_LOVELACE, PROPOSAL_CREATE_MINT_EX_UNITS as DESTROY_MINT_EX_UNITS,
    PROPOSAL_CREATE_SPEND_EX_UNITS as DESTROY_SPEND_EX_UNITS,
};

const WALLET_CHANGE_MIN_LOVELACE: u64 = 1_000_000;

/// Args bundle for [`build_unsigned_stake_destroy`].
#[derive(Debug, Clone)]
pub struct StakeDestroyArgs {
    pub cfg: DaoConfig,
    pub stake_in: StakeUtxoIn,
    /// Owner's payment-credential hash. Must match `stake.owner` per
    /// validator (delegatees rejected).
    pub owner_pkh: Vec<u8>,
    pub change_address: String,
    pub wallet_utxos: Vec<WalletUtxo>,
    pub stake_validator_ref: ReferenceUtxo,
    pub stake_st_policy_ref: ReferenceUtxo,
    pub fee_lovelace: u64,
}

/// What [`build_unsigned_stake_destroy`] returns.
#[derive(Debug, Clone)]
pub struct UnsignedStakeDestroy {
    pub tx_cbor_hex: String,
    pub tx_hash_hex: String,
    /// How much gov-token quantity returns to the wallet.
    pub returned_gov_token_qty: u64,
    pub summary: String,
}

pub fn build_unsigned_stake_destroy(args: StakeDestroyArgs) -> DaoResult<UnsignedStakeDestroy> {
    // ---- preflight ------------------------------------------------------

    if !matches!(&args.stake_in.datum.owner, Credential::PubKey(h) if *h == args.owner_pkh) {
        return Err(DaoError::State(
            "owner pkh must equal stake.owner — delegatees cannot destroy".into(),
        ));
    }
    if !args.stake_in.datum.locked_by.is_empty() {
        return Err(DaoError::State(format!(
            "stake has {} active lock(s); destroy requires unlocked stake — \
             retract votes or wait for proposals to finish first",
            args.stake_in.datum.locked_by.len()
        )));
    }

    // ---- pick collateral ------------------------------------------------
    //
    // Destroy doesn't strictly need extra funding — the stake utxo itself
    // brings ~1.5 ADA which usually covers fees + min-utxo of the wallet
    // output. But we still need a separate ADA-only collateral.

    let mut ada_only: Vec<WalletUtxo> = args
        .wallet_utxos
        .iter()
        .filter(|u| u.is_ada_only())
        .cloned()
        .collect();
    ada_only.sort_by_key(|u| std::cmp::Reverse(u.lovelace));

    let collateral = ada_only
        .iter()
        .rev()
        .find(|u| u.lovelace >= MIN_COLLATERAL_LOVELACE)
        .ok_or_else(|| {
            DaoError::State(format!(
                "no ada-only wallet UTxO ≥ {} lovelace for collateral",
                MIN_COLLATERAL_LOVELACE
            ))
        })?
        .clone();

    // Optional funding utxo: pick if there's a separate one. If only one
    // ada-only utxo and it's used as collateral, we don't add funding —
    // the stake's own ada covers the fee.
    let funding = ada_only.iter().find(|u| {
        !(u.tx_hash_hex == collateral.tx_hash_hex && u.output_index == collateral.output_index)
    });

    // ---- redeemers ------------------------------------------------------

    let stake_spend_redeemer_cbor = minicbor::to_vec(&StakeRedeemer::Destroy.to_plutus_data()?)
        .map_err(|e| DaoError::Cbor(format!("stake redeemer encode: {e}")))?;
    let mint_redeemer_cbor = minicbor::to_vec(crate::agora::plutus_data::constr(0, vec![]))
        .map_err(|e| DaoError::Cbor(format!("mint redeemer encode: {e}")))?;

    // ---- balance --------------------------------------------------------

    let funding_lovelace = funding.map(|f| f.lovelace).unwrap_or(0);
    let total_in = args
        .stake_in
        .lovelace
        .checked_add(funding_lovelace)
        .ok_or_else(|| DaoError::State("input lovelace overflow".into()))?;
    let wallet_out_lovelace = total_in.checked_sub(args.fee_lovelace).ok_or_else(|| {
        DaoError::State(format!(
            "insufficient input: total_in={total_in} need fee={}",
            args.fee_lovelace
        ))
    })?;
    if wallet_out_lovelace < WALLET_CHANGE_MIN_LOVELACE {
        return Err(DaoError::State(format!(
            "wallet output lovelace {} below min ({}); add a funding utxo",
            wallet_out_lovelace, WALLET_CHANGE_MIN_LOVELACE
        )));
    }

    // ---- assemble -------------------------------------------------------

    let change_addr = parse_address(&args.change_address)?;

    let stake_input = Input::new(
        parse_tx_hash(&args.stake_in.tx_hash_hex)?,
        args.stake_in.output_index as u64,
    );
    let collateral_input = Input::new(
        parse_tx_hash(&collateral.tx_hash_hex)?,
        collateral.output_index as u64,
    );
    let stake_validator_ref_input = Input::new(
        parse_tx_hash(&args.stake_validator_ref.tx_hash_hex)?,
        args.stake_validator_ref.output_index as u64,
    );
    let stake_st_policy_ref_input = Input::new(
        parse_tx_hash(&args.stake_st_policy_ref.tx_hash_hex)?,
        args.stake_st_policy_ref.output_index as u64,
    );

    let stake_st_policy_hash = parse_script_hash(
        args.cfg
            .stake_st_policy
            .as_deref()
            .ok_or_else(|| DaoError::Config("stake_st_policy not set on DaoConfig".into()))?,
    )?;
    let stake_st_asset_name = hex::decode(&args.stake_in.stake_st_asset_name_hex)
        .map_err(|e| DaoError::Config(format!("stake_st_asset_name_hex decode: {e}")))?;
    let gov_token_policy_hash = parse_script_hash(&args.cfg.gov_token_policy)?;
    let gov_token_name_bytes = hex::decode(&args.cfg.gov_token_name_hex)
        .map_err(|e| DaoError::Config(format!("gov_token_name_hex decode: {e}")))?;

    let network_id = match args.cfg.network {
        DaoNetwork::Mainnet => 1u8,
        DaoNetwork::Preprod | DaoNetwork::Preview => 0u8,
    };

    // The wallet output: gov-tokens unlocked + lovelace residue.
    let mut wallet_output = Output::new(change_addr, wallet_out_lovelace);
    if args.stake_in.gov_token_qty > 0 {
        wallet_output = wallet_output
            .add_asset(
                gov_token_policy_hash,
                gov_token_name_bytes,
                args.stake_in.gov_token_qty,
            )
            .map_err(|e| DaoError::Backend(format!("add gov-token to wallet output: {e}")))?;
    }
    // Re-emit any native assets the funding utxo brought along.
    if let Some(f) = funding {
        for (policy_hex, name_hex, qty) in &f.assets {
            let policy = parse_script_hash(policy_hex)?;
            let name = hex::decode(name_hex)
                .map_err(|e| DaoError::Config(format!("asset name hex decode: {e}")))?;
            wallet_output = wallet_output
                .add_asset(policy, name, *qty)
                .map_err(|e| DaoError::Backend(format!("add asset to wallet output: {e}")))?;
        }
    }

    let mut staging = StagingTransaction::new();
    staging = staging.input(stake_input.clone());
    if let Some(f) = funding {
        staging = staging.input(Input::new(
            parse_tx_hash(&f.tx_hash_hex)?,
            f.output_index as u64,
        ));
    }
    staging = staging.collateral_input(collateral_input);
    staging = staging.reference_input(stake_validator_ref_input);
    staging = staging.reference_input(stake_st_policy_ref_input);
    staging = staging.output(wallet_output);

    // Burn -1 StakeST.
    staging = staging
        .mint_asset(stake_st_policy_hash, stake_st_asset_name, -1)
        .map_err(|e| DaoError::Backend(format!("mint_asset (burn): {e}")))?;

    staging = staging.add_spend_redeemer(
        stake_input,
        stake_spend_redeemer_cbor,
        Some(DESTROY_SPEND_EX_UNITS),
    );
    staging = staging.add_mint_redeemer(
        stake_st_policy_hash,
        mint_redeemer_cbor,
        Some(DESTROY_MINT_EX_UNITS),
    );

    let owner_pkh_arr: [u8; 28] = args.owner_pkh.as_slice().try_into().map_err(|_| {
        DaoError::Datum(format!(
            "owner_pkh must be 28 bytes, got {}",
            args.owner_pkh.len()
        ))
    })?;
    staging = staging.disclosed_signer(Hash::<28>::from(owner_pkh_arr));

    staging = staging.fee(args.fee_lovelace).network_id(network_id);

    // Wire V2 cost model — same fix as the proposal builders.
    // stake_validator + stakeSt policy are PlutusV2.
    staging = staging.language_view(
        ScriptKind::PlutusV2,
        aldabra_core::plutus_cost_models::PLUTUS_V2_COST_MODEL_PREPROD.to_vec(),
    );

    let built = staging
        .build_conway_raw()
        .map_err(|e| DaoError::Backend(format!("build_conway_raw: {e}")))?;

    let tx_cbor_hex = hex::encode(&built.tx_bytes.0);
    let tx_hash_hex = hex::encode(built.tx_hash.0);

    let summary = format!(
        "dao_stake_destroy_unsigned: dao={} returned_gov_token_qty={} owner_pkh={} fee={}",
        args.cfg.name,
        args.stake_in.gov_token_qty,
        hex::encode(&args.owner_pkh),
        args.fee_lovelace,
    );

    Ok(UnsignedStakeDestroy {
        tx_cbor_hex,
        tx_hash_hex,
        returned_gov_token_qty: args.stake_in.gov_token_qty,
        summary,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agora::stake::{ProposalAction, ProposalLock, StakeDatum};
    use crate::config::ScriptRefs;

    fn owner_pkh() -> Vec<u8> {
        hex::decode("84d08bace7a5f23591d80e91dccd43fa3ea55a8d974f208842b6f2f3").unwrap()
    }

    fn sample_args() -> StakeDestroyArgs {
        StakeDestroyArgs {
            cfg: DaoConfig {
                name: "sulkta".into(),
                description: None,
                governor_addr: "addr1w8v73wfrru7smn738k6c5xafqvl2tgsvct7dtztc4jwlf4c35jnmy".into(),
                stakes_addr: "addr1w8msu7psehjlcu5glzjgjtq53m4mk75c9d2p8hfjwyknmfqskkah8".into(),
                treasury_addr: "addr1wx2xrpft9f97ggz4u5yrkev4u340fzfsrqama95kp8l2v6qll696y".into(),
                gov_token_policy: "9c4bd4a90cdb73d9ff681215ecf7dea9fb183d916d30487d17098e05".into(),
                gov_token_name_hex: "546572726170696e".into(),
                initial_spend: "5a7e33f6c399a09b74d607397a20b105e6e1462dd67c6569fa7549eafcfe8cc5#0".into(),
                max_cosigners: 5,
                treasury_ref_config: "d9a1cdac8d196ad9303e0faedba992ff31f5bc2186740c362686cfad".into(),
                network: DaoNetwork::Mainnet,
                proposal_addr: None,
                stake_st_policy: Some(
                    "732ff23ade752d46c903c16866b0cb3e2e977216db594bb47c434696".into(),
                ),
                proposal_st_policy: None,
                script_refs: ScriptRefs::default(),
            },
            stake_in: StakeUtxoIn {
                tx_hash_hex: "0823a9406da1a62743c3f4edd0ffcfb3ad6fda02cb312825d29fe655c53564a6".into(),
                output_index: 1,
                lovelace: 1_555_910,
                gov_token_qty: 250,
                stake_st_asset_name_hex:
                    "f70e7830cde5fc7288f8a4892c148eebbb7a982b5413dd32712d3da4".into(),
                datum: StakeDatum {
                    staked_amount: 250,
                    owner: Credential::PubKey(owner_pkh()),
                    delegated_to: None,
                    locked_by: vec![],
                },
            },
            owner_pkh: owner_pkh(),
            change_address:
                "addr1qxzdpzavu7jlydv3mq8frhxdg0araf263kt57gygg2m09ucqy7r9f734y9k9thlh5h0cvl3s8j5ehqfsajp85d34c79s6f8sq6"
                    .into(),
            wallet_utxos: vec![
                WalletUtxo {
                    tx_hash_hex: "00".repeat(31) + "01",
                    output_index: 0,
                    lovelace: 10_000_000,
                    assets: vec![],
                },
                WalletUtxo {
                    tx_hash_hex: "00".repeat(31) + "02",
                    output_index: 0,
                    lovelace: 6_000_000,
                    assets: vec![],
                },
            ],
            stake_validator_ref: ReferenceUtxo {
                tx_hash_hex: "479b8203c8b84ce20bb0a1c6ee1f527f122d1ce3e655dfc54635061eff622aea".into(),
                output_index: 2,
            },
            stake_st_policy_ref: ReferenceUtxo {
                tx_hash_hex: "ed8f1daae3000000000000000000000000000000000000000000000000000000".into(),
                output_index: 0,
            },
            fee_lovelace: 2_000_000,
        }
    }

    #[test]
    fn builds_unsigned_destroy_for_sulkta() {
        let unsigned = build_unsigned_stake_destroy(sample_args()).unwrap();
        assert_eq!(unsigned.returned_gov_token_qty, 250);
        assert!(!unsigned.tx_cbor_hex.is_empty());
        assert_eq!(unsigned.tx_hash_hex.len(), 64);
        assert!(unsigned.summary.contains("sulkta"));
    }

    #[test]
    fn rejects_locked_stake() {
        let mut args = sample_args();
        args.stake_in.datum.locked_by.push(ProposalLock {
            proposal_id: 1,
            action: ProposalAction::Created,
        });
        let err = build_unsigned_stake_destroy(args).unwrap_err();
        assert!(err.to_string().contains("active lock"));
    }

    #[test]
    fn rejects_delegatee() {
        let mut args = sample_args();
        let other = vec![0xff; 28];
        args.stake_in.datum.owner = Credential::PubKey(other.clone());
        args.stake_in.datum.delegated_to = Some(Credential::PubKey(owner_pkh()));
        // owner_pkh is now the delegatee; validator rejects.
        let err = build_unsigned_stake_destroy(args).unwrap_err();
        assert!(err.to_string().contains("owner"));
    }

    #[test]
    fn destroy_works_without_funding_utxo() {
        let mut args = sample_args();
        // Only collateral; no second ada-only utxo. Stake's own ada (1.5M)
        // + nothing else - 2M fee = -500k → fails because wallet output
        // would go below min utxo. Let's bump stake lovelace to make it work.
        args.wallet_utxos = vec![WalletUtxo {
            tx_hash_hex: "00".repeat(32),
            output_index: 0,
            lovelace: 10_000_000,
            assets: vec![],
        }];
        args.stake_in.lovelace = 5_000_000; // enough to pay 2M fee + leave 3M
        let unsigned = build_unsigned_stake_destroy(args).unwrap();
        assert_eq!(unsigned.returned_gov_token_qty, 250);
    }
}
