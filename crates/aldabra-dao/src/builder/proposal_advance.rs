//! Build a `dao_proposal_advance` transaction.
//!
//! State machine that drives a proposal forward through statuses:
//!
//! ```text
//! Draft        ─[in drafting period + cosign threshold met]─→ VotingReady
//! Draft        ─[after drafting period]─────────────────────→ Finished (failed)
//! VotingReady  ─[in locking period + winner outcome exists]─→ Locked
//! VotingReady  ─[after locking period]──────────────────────→ Finished (failed)
//! Locked       ─[after executing period, GST not moved]────→ Finished (effect-less)
//! Locked       ─[in executing period, GST moved]───────────→ Finished (executed; GAT mint
//!                                                              happens in a separate
//!                                                              MintGATs governor tx)
//! ```
//!
//! For v1 we ship every transition EXCEPT the in-executing-period
//! Locked→Finished path, which requires the governor MintGATs tx that
//! mints + sends GATs to effect script addresses. That's a Phase 4c-bis
//! follow-up — Sulkta has never executed a proposal so the GAT minting
//! policy isn't even on chain yet.
//!
//! ## Tx shape (per transition)
//!
//! All transitions:
//! - **Inputs**: proposal UTxO (Plutus spend, redeemer = `AdvanceProposal`)
//!   + one funding wallet UTxO.
//! - **Collateral**: separate ADA-only ≥5 ADA wallet UTxO.
//! - **Reference inputs**: proposal validator script.
//! - **Outputs**: new proposal UTxO at `proposal_addr` with status
//!   mutated; rest of datum bit-exact.
//! - **No mints**.
//!
//! Draft→VotingReady **also** has:
//! - Every cosigner's stake UTxO as a **reference** input (not spent).
//!   This satisfies `witnessStakes` in the validator: it iterates
//!   `txInfo.referenceInputs`, sums every input that resolves to a
//!   StakeDatum, and verifies `sortedOwners == cosigners`.
//!
//! ## What the validator enforces
//!
//! From `Agora/Proposal/Scripts.hs` `PAdvanceProposal` (~L657):
//!
//! 1. Output proposal datum equals input with **only** `status` mutated.
//! 2. Branch by current status:
//!    - **Draft**: if within drafting period, sum of cosigner stakes
//!      (from ref inputs) ≥ thresholds.toVoting AND sorted owners equal
//!      proposal.cosigners → output status = VotingReady. If after
//!      drafting period → output status = Finished.
//!    - **VotingReady**: if within locking period, `pwinner'` returns
//!      Just (= a winning ResultTag exists with votes ≥ thresholds.execute
//!      and beats neutralOption) → output status = Locked. If after
//!      locking period → output status = Finished.
//!    - **Locked**: output status = Finished. If within executing
//!      period, GST must have been moved (= governor input present);
//!      otherwise GST must NOT be moved.
//!    - **Finished**: rejected.
//!
//! The drafting/locking/executing period definitions:
//!
//! - drafting:  `[starting_time, starting_time + draft_time]`
//! - voting:    `[starting_time + draft_time,
//!                starting_time + draft_time + voting_time]`
//! - locking:   `[starting_time + draft_time + voting_time,
//!                starting_time + draft_time + voting_time + locking_time]`
//! - executing: `[starting_time + draft_time + voting_time + locking_time,
//!                starting_time + draft_time + voting_time + locking_time
//!                  + executing_time]`

use pallas_codec::minicbor;
use pallas_crypto::hash::Hash;
use pallas_txbuilder::{BuildConway, Input, Output, ScriptKind, StagingTransaction};

use crate::agora::proposal::{
    ProposalDatum, ProposalRedeemer, ProposalStatus, ProposalThresholds,
    ProposalTimingConfig, ProposalVotes,
};
use crate::agora::stake::Credential;
use crate::config::{DaoConfig, DaoNetwork};
use crate::error::{DaoError, DaoResult};

use super::proposal_create::{
    parse_address, parse_script_hash, parse_tx_hash, ReferenceUtxo, WalletUtxo,
    MIN_COLLATERAL_LOVELACE, PROPOSAL_CREATE_SPEND_EX_UNITS as ADVANCE_SPEND_EX_UNITS,
    SCRIPT_OUTPUT_MIN_LOVELACE, VALIDITY_RANGE_SLOTS,
};
use super::proposal_cosign::insert_unique_sorted;
use super::proposal_vote::ProposalUtxoIn;

const WALLET_CHANGE_MIN_LOVELACE: u64 = 1_000_000;

/// Which transition this advance is performing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdvanceTransition {
    DraftToVotingReady,
    DraftToFinished,
    VotingReadyToLocked,
    VotingReadyToFinished,
    LockedToFinished,
}

impl AdvanceTransition {
    pub fn target_status(self) -> ProposalStatus {
        match self {
            AdvanceTransition::DraftToVotingReady => ProposalStatus::VotingReady,
            AdvanceTransition::VotingReadyToLocked => ProposalStatus::Locked,
            AdvanceTransition::DraftToFinished
            | AdvanceTransition::VotingReadyToFinished
            | AdvanceTransition::LockedToFinished => ProposalStatus::Finished,
        }
    }

    pub fn from_status(self) -> ProposalStatus {
        match self {
            AdvanceTransition::DraftToVotingReady | AdvanceTransition::DraftToFinished => {
                ProposalStatus::Draft
            }
            AdvanceTransition::VotingReadyToLocked
            | AdvanceTransition::VotingReadyToFinished => ProposalStatus::VotingReady,
            AdvanceTransition::LockedToFinished => ProposalStatus::Locked,
        }
    }
}

/// Cosigner stake UTxO that needs to be referenced (not spent) when
/// advancing Draft → VotingReady. Built from on-chain `StakeUtxo` data.
#[derive(Debug, Clone)]
pub struct CosignerStakeRef {
    pub tx_hash_hex: String,
    pub output_index: u32,
    /// Stake's owner credential — must equal one of `proposal.cosigners`.
    pub owner: Credential,
    pub staked_amount: i64,
}

/// Args bundle for [`build_unsigned_proposal_advance`].
#[derive(Debug, Clone)]
pub struct ProposalAdvanceArgs {
    pub cfg: DaoConfig,
    pub proposal: ProposalUtxoIn,
    /// Which transition to perform. Validator branches on input status,
    /// so picking the wrong one will fail. Caller computes from current
    /// status + chain-tip time.
    pub transition: AdvanceTransition,
    /// Cosigner stake refs, ONE PER cosigner in `proposal.datum.cosigners`.
    /// Only used for Draft→VotingReady; ignored for other transitions
    /// but caller should pass `vec![]` for clarity.
    pub cosigner_stake_refs: Vec<CosignerStakeRef>,
    /// Reference UTxO citing the proposal validator script.
    pub proposal_validator_ref: ReferenceUtxo,
    /// Wallet change address.
    pub change_address: String,
    /// Spendable wallet UTxOs (funding + collateral).
    pub wallet_utxos: Vec<WalletUtxo>,
    /// Wallet's payment-credential hash (28 bytes) — needed for the
    /// disclosed_signer; the funding utxo's vkey witness will sign.
    pub advancer_pkh: Vec<u8>,
    /// Current chain tip slot. Used as the floor for `valid_from_slot`
    /// when no caller override is supplied.
    pub tip_slot: u64,
    /// Optional explicit `valid_from_slot` override. When `None`, the
    /// builder uses `tip_slot`. Set this when the MCP layer (or any
    /// other caller) needs to clamp the range to fit inside a phase
    /// window — e.g. early Draft→VotingReady advance whose validity
    /// range must sit fully inside the drafting period rather than
    /// straddling drafting_end.
    pub valid_from_slot_override: Option<u64>,
    /// Optional explicit `invalid_from_slot` override (= validity
    /// upper-bound, exclusive). When `None`, the builder uses
    /// `tip_slot + VALIDITY_RANGE_SLOTS`. Pair with
    /// `valid_from_slot_override` for phase-clamped advances.
    pub invalid_from_slot_override: Option<u64>,
    /// Estimated total fee.
    pub fee_lovelace: u64,
}

/// What [`build_unsigned_proposal_advance`] returns.
#[derive(Debug, Clone)]
pub struct UnsignedProposalAdvance {
    pub tx_cbor_hex: String,
    pub tx_hash_hex: String,
    pub proposal_id: i64,
    pub from_status: ProposalStatus,
    pub to_status: ProposalStatus,
    pub summary: String,
}

/// Build the unsigned proposal-advance tx.
pub fn build_unsigned_proposal_advance(
    args: ProposalAdvanceArgs,
) -> DaoResult<UnsignedProposalAdvance> {
    let proposal_id = args.proposal.datum.proposal_id;
    let from_status = args.proposal.datum.status;
    let to_status = args.transition.target_status();

    // ---- preflight: from_status matches transition ----------------------

    if from_status != args.transition.from_status() {
        return Err(DaoError::State(format!(
            "transition {:?} expects from-status {:?}, but proposal #{} is currently {:?}",
            args.transition,
            args.transition.from_status(),
            proposal_id,
            from_status
        )));
    }

    // ---- preflight: per-transition rules --------------------------------

    match args.transition {
        AdvanceTransition::DraftToVotingReady => {
            // (i) cosigner_stake_refs count == proposal.cosigners count.
            if args.cosigner_stake_refs.len() != args.proposal.datum.cosigners.len() {
                return Err(DaoError::State(format!(
                    "expected {} cosigner stake refs (one per cosigner), got {}",
                    args.proposal.datum.cosigners.len(),
                    args.cosigner_stake_refs.len()
                )));
            }
            // (ii) sorted owners list from refs equals proposal.cosigners
            // (already sorted unique per the cosign builder's invariant).
            // We rebuild via insert_unique_sorted so any caller that passed
            // refs in arbitrary order still gets the right comparison.
            let mut sorted_ref_owners: Vec<Credential> = Vec::new();
            for r in &args.cosigner_stake_refs {
                sorted_ref_owners = insert_unique_sorted(&sorted_ref_owners, &r.owner)?;
            }
            if sorted_ref_owners != args.proposal.datum.cosigners {
                return Err(DaoError::State(format!(
                    "sorted cosigner-stake owners do not match proposal.cosigners exactly — \
                     ref order or membership wrong"
                )));
            }
            // (iii) sum of staked_amounts ≥ thresholds.to_voting.
            let total: i128 = args
                .cosigner_stake_refs
                .iter()
                .map(|r| r.staked_amount as i128)
                .sum();
            let thresh = args.proposal.datum.thresholds.to_voting as i128;
            if total < thresh {
                return Err(DaoError::State(format!(
                    "sum of cosigner staked amounts {} < to_voting threshold {}",
                    total, thresh
                )));
            }
        }
        AdvanceTransition::VotingReadyToLocked => {
            // pwinner' votes thresholds.execute must return Just.
            // Implement client-side: find max-vote tag, check votes ≥ execute,
            // and check it strictly beats every other tag.
            let votes = &args.proposal.datum.votes.0;
            let exec_threshold = args.proposal.datum.thresholds.execute;
            let max = votes.iter().max_by_key(|(_, v)| *v).copied();
            let Some((_winner_tag, max_votes)) = max else {
                return Err(DaoError::State(
                    "proposal has no votes map; cannot determine winner".into(),
                ));
            };
            if max_votes < exec_threshold {
                return Err(DaoError::State(format!(
                    "winning votes {} < execute threshold {}",
                    max_votes, exec_threshold
                )));
            }
            // Tie check: more than one tag has max_votes → no winner.
            let max_count = votes.iter().filter(|(_, v)| *v == max_votes).count();
            if max_count > 1 {
                return Err(DaoError::State(format!(
                    "vote tie at {} between {} options; no winning outcome",
                    max_votes, max_count
                )));
            }
        }
        AdvanceTransition::DraftToFinished
        | AdvanceTransition::VotingReadyToFinished
        | AdvanceTransition::LockedToFinished => {
            // No additional preflight beyond the from-status match. The
            // validator checks timing on chain — caller must ensure
            // tx validity range is in the right period (we don't compute
            // ms-from-slot here for simplicity; caller-or-tool's
            // responsibility).
        }
    }

    // ---- pick funding + collateral --------------------------------------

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
    let funding = ada_only
        .iter()
        .find(|u| {
            !(u.tx_hash_hex == collateral.tx_hash_hex
                && u.output_index == collateral.output_index)
        })
        .cloned()
        .ok_or_else(|| {
            DaoError::State("need a SECOND ada-only wallet UTxO for funding".into())
        })?;

    // ---- new proposal datum: only status mutated ------------------------

    let new_proposal = ProposalDatum {
        proposal_id,
        effects_raw: args.proposal.datum.effects_raw.clone(),
        status: to_status,
        cosigners: args.proposal.datum.cosigners.clone(),
        thresholds: ProposalThresholds {
            ..args.proposal.datum.thresholds.clone()
        },
        votes: ProposalVotes(args.proposal.datum.votes.0.clone()),
        timing_config: ProposalTimingConfig {
            ..args.proposal.datum.timing_config.clone()
        },
        starting_time: args.proposal.datum.starting_time,
    };

    let new_proposal_datum_pd = new_proposal.to_plutus_data()?;
    let new_proposal_datum_cbor = minicbor::to_vec(&new_proposal_datum_pd)
        .map_err(|e| DaoError::Cbor(format!("new proposal datum encode: {e}")))?;

    let proposal_spend_redeemer_cbor =
        minicbor::to_vec(&ProposalRedeemer::AdvanceProposal.to_plutus_data()?)
            .map_err(|e| DaoError::Cbor(format!("proposal redeemer encode: {e}")))?;

    // ---- balance + change ----------------------------------------------

    let new_proposal_lovelace = args.proposal.lovelace.max(SCRIPT_OUTPUT_MIN_LOVELACE);
    let total_in = args
        .proposal
        .lovelace
        .checked_add(funding.lovelace)
        .ok_or_else(|| DaoError::State("input lovelace overflow".into()))?;
    let total_out = new_proposal_lovelace
        .checked_add(args.fee_lovelace)
        .ok_or_else(|| DaoError::State("output lovelace overflow".into()))?;
    let change_lovelace = total_in.checked_sub(total_out).ok_or_else(|| {
        DaoError::State(format!(
            "insufficient input: total_in={total_in} need={total_out}"
        ))
    })?;
    if change_lovelace > 0 && change_lovelace < WALLET_CHANGE_MIN_LOVELACE {
        return Err(DaoError::State(format!(
            "change lovelace {change_lovelace} below min UTxO ({WALLET_CHANGE_MIN_LOVELACE})"
        )));
    }

    // ---- assemble StagingTransaction ------------------------------------

    let proposal_addr = parse_address(args.cfg.proposal_addr.as_deref().ok_or_else(|| {
        DaoError::Config("proposal_addr not set on DaoConfig".into())
    })?)?;
    let change_addr = parse_address(&args.change_address)?;

    let proposal_input = Input::new(
        parse_tx_hash(&args.proposal.tx_hash_hex)?,
        args.proposal.output_index as u64,
    );
    let funding_input = Input::new(parse_tx_hash(&funding.tx_hash_hex)?, funding.output_index as u64);
    let collateral_input = Input::new(
        parse_tx_hash(&collateral.tx_hash_hex)?,
        collateral.output_index as u64,
    );
    let proposal_validator_ref_input = Input::new(
        parse_tx_hash(&args.proposal_validator_ref.tx_hash_hex)?,
        args.proposal_validator_ref.output_index as u64,
    );

    let proposal_st_policy_hash = parse_script_hash(args.cfg.proposal_st_policy.as_deref().ok_or_else(|| {
        DaoError::Config("proposal_st_policy not set on DaoConfig".into())
    })?)?;
    let proposal_st_asset_name = hex::decode(&args.proposal.proposal_st_asset_name_hex)
        .map_err(|e| DaoError::Config(format!("proposal_st_asset_name_hex decode: {e}")))?;

    let network_id = match args.cfg.network {
        DaoNetwork::Mainnet => 1u8,
        DaoNetwork::Preprod | DaoNetwork::Preview => 0u8,
    };

    let new_proposal_output = Output::new(proposal_addr, new_proposal_lovelace)
        .set_inline_datum(new_proposal_datum_cbor.clone())
        .add_asset(proposal_st_policy_hash, proposal_st_asset_name, 1)
        .map_err(|e| DaoError::Backend(format!("add proposal_st asset: {e}")))?;

    let mut staging = StagingTransaction::new();
    staging = staging.input(proposal_input.clone());
    staging = staging.input(funding_input.clone());
    staging = staging.collateral_input(collateral_input);
    staging = staging.reference_input(proposal_validator_ref_input);

    // For Draft→VotingReady, every cosigner's stake utxo goes in as a
    // reference input. Validator iterates txInfo.referenceInputs and
    // sums their staked_amount.
    if args.transition == AdvanceTransition::DraftToVotingReady {
        for r in &args.cosigner_stake_refs {
            let r_input = Input::new(parse_tx_hash(&r.tx_hash_hex)?, r.output_index as u64);
            staging = staging.reference_input(r_input);
        }
    }

    staging = staging.output(new_proposal_output);

    if change_lovelace > 0 {
        let mut change_output = Output::new(change_addr, change_lovelace);
        for (policy_hex, name_hex, qty) in &funding.assets {
            let policy = parse_script_hash(policy_hex)?;
            let name = hex::decode(name_hex)
                .map_err(|e| DaoError::Config(format!("asset name hex decode: {e}")))?;
            change_output = change_output
                .add_asset(policy, name, *qty)
                .map_err(|e| DaoError::Backend(format!("add asset to change: {e}")))?;
        }
        staging = staging.output(change_output);
    }

    staging = staging.add_spend_redeemer(
        proposal_input,
        proposal_spend_redeemer_cbor,
        Some(ADVANCE_SPEND_EX_UNITS),
    );

    // Validity range. Honor caller-supplied overrides if set — that's
    // how the MCP layer clamps the range to fit inside a phase window
    // (e.g. early Draft→VotingReady advance must sit fully inside the
    // drafting period). Default behavior (None overrides) keeps the
    // legacy `[tip, tip + 1799]` range that's right for Sulkta-shape
    // 30-min windows but fails on tighter/expired windows.
    let valid_from = args.valid_from_slot_override.unwrap_or(args.tip_slot);
    let invalid_from = args
        .invalid_from_slot_override
        .unwrap_or(args.tip_slot + VALIDITY_RANGE_SLOTS);
    if invalid_from <= valid_from {
        return Err(DaoError::State(format!(
            "validity range degenerate: valid_from={valid_from}, invalid_from={invalid_from}; \
             override values must satisfy invalid_from > valid_from"
        )));
    }
    staging = staging.valid_from_slot(valid_from);
    staging = staging.invalid_from_slot(invalid_from);

    let advancer_pkh_arr: [u8; 28] = args
        .advancer_pkh
        .as_slice()
        .try_into()
        .map_err(|_| DaoError::Datum(format!(
            "advancer_pkh must be 28 bytes, got {}",
            args.advancer_pkh.len()
        )))?;
    staging = staging.disclosed_signer(Hash::<28>::from(advancer_pkh_arr));

    staging = staging.fee(args.fee_lovelace).network_id(network_id);

    // Wire V2 cost model so pallas computes script_data_hash. Without
    // this the chain rejects with PPViewHashesDontMatch — same trap
    // proposal_create + plutus_mint hit. All Agora validators we
    // witness here (proposal_validator, proposalSt policy when burning)
    // are PlutusV2 on the preprod linker output.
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
        "dao_proposal_advance_unsigned: dao={} proposal_id={} {:?} → {:?} fee={}",
        args.cfg.name, proposal_id, from_status, to_status, args.fee_lovelace,
    );

    Ok(UnsignedProposalAdvance {
        tx_cbor_hex,
        tx_hash_hex,
        proposal_id,
        from_status,
        to_status,
        summary,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agora::plutus_data::constr;
    use crate::config::ScriptRefs;

    fn pkh_a() -> Vec<u8> { vec![0x10; 28] }
    fn pkh_b() -> Vec<u8> { vec![0x80; 28] }
    fn advancer_pkh() -> Vec<u8> {
        hex::decode("84d08bace7a5f23591d80e91dccd43fa3ea55a8d974f208842b6f2f3").unwrap()
    }

    fn sample_proposal_datum() -> ProposalDatum {
        ProposalDatum {
            proposal_id: 1,
            effects_raw: constr(0, vec![]),
            status: ProposalStatus::Draft,
            cosigners: vec![
                Credential::PubKey(pkh_a()),
                Credential::PubKey(pkh_b()),
            ],
            thresholds: ProposalThresholds {
                execute: 20,
                create: 100,
                to_voting: 100,
                vote: 1,
                cosign: 1,
            },
            votes: ProposalVotes(vec![(0, 0), (1, 0)]),
            timing_config: ProposalTimingConfig {
                draft_time: 7 * 86400 * 1000,
                voting_time: 7 * 86400 * 1000,
                locking_time: 48 * 3600 * 1000,
                executing_time: 24 * 3600 * 1000,
                min_stake_voting_time: 60 * 60 * 1000,
                voting_time_range_max_width: 30 * 60 * 1000,
            },
            starting_time: 1_780_000_000_000,
        }
    }

    fn sample_args(
        transition: AdvanceTransition,
        proposal_overrides: impl FnOnce(&mut ProposalDatum),
    ) -> ProposalAdvanceArgs {
        let mut datum = sample_proposal_datum();
        datum.status = transition.from_status();
        proposal_overrides(&mut datum);

        ProposalAdvanceArgs {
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
                proposal_addr: Some(
                    "addr1w8uydw7xer6wml2pgpv8jphdenxrgwpmdxwaqfj2h5sk45sj8nk40".into(),
                ),
                stake_st_policy: Some(
                    "732ff23ade752d46c903c16866b0cb3e2e977216db594bb47c434696".into(),
                ),
                proposal_st_policy: Some(
                    "9c78c11e4e4f49d4874d4ecb7d42675f545251d0affba5d7162097fd".into(),
                ),
                script_refs: ScriptRefs::default(),
            },
            proposal: ProposalUtxoIn {
                tx_hash_hex: "1111111111111111111111111111111111111111111111111111111111111111".into(),
                output_index: 0,
                lovelace: 2_000_000,
                proposal_st_asset_name_hex: "".into(),
                datum,
            },
            transition,
            cosigner_stake_refs: vec![
                CosignerStakeRef {
                    tx_hash_hex: "22".repeat(32),
                    output_index: 0,
                    owner: Credential::PubKey(pkh_a()),
                    staked_amount: 60,
                },
                CosignerStakeRef {
                    tx_hash_hex: "33".repeat(32),
                    output_index: 0,
                    owner: Credential::PubKey(pkh_b()),
                    staked_amount: 60,
                },
            ],
            proposal_validator_ref: ReferenceUtxo {
                tx_hash_hex: "ed8f1daae3000000000000000000000000000000000000000000000000000001".into(),
                output_index: 1,
            },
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
            advancer_pkh: advancer_pkh(),
            tip_slot: 180_062_536,
            valid_from_slot_override: None,
            invalid_from_slot_override: None,
            fee_lovelace: 2_500_000,
        }
    }

    #[test]
    fn draft_to_voting_ready_happy_path() {
        let args = sample_args(AdvanceTransition::DraftToVotingReady, |_| {});
        let unsigned = build_unsigned_proposal_advance(args).unwrap();
        assert_eq!(unsigned.from_status, ProposalStatus::Draft);
        assert_eq!(unsigned.to_status, ProposalStatus::VotingReady);
        assert_eq!(unsigned.proposal_id, 1);
    }

    #[test]
    fn draft_to_voting_ready_rejects_below_threshold() {
        let args = sample_args(AdvanceTransition::DraftToVotingReady, |d| {
            d.thresholds.to_voting = 1000;
        });
        let err = build_unsigned_proposal_advance(args).unwrap_err();
        assert!(err.to_string().contains("to_voting threshold"));
    }

    #[test]
    fn draft_to_voting_ready_rejects_owner_mismatch() {
        let mut args = sample_args(AdvanceTransition::DraftToVotingReady, |_| {});
        // Replace cosigner_stake_refs[0] owner with a different pkh.
        args.cosigner_stake_refs[0].owner = Credential::PubKey(vec![0xff; 28]);
        let err = build_unsigned_proposal_advance(args).unwrap_err();
        assert!(err.to_string().contains("do not match proposal.cosigners"));
    }

    #[test]
    fn draft_to_voting_ready_rejects_count_mismatch() {
        let mut args = sample_args(AdvanceTransition::DraftToVotingReady, |_| {});
        args.cosigner_stake_refs.pop();
        let err = build_unsigned_proposal_advance(args).unwrap_err();
        assert!(err.to_string().contains("cosigner stake refs"));
    }

    #[test]
    fn draft_to_finished_ok() {
        let args = sample_args(AdvanceTransition::DraftToFinished, |_| {});
        let unsigned = build_unsigned_proposal_advance(args).unwrap();
        assert_eq!(unsigned.to_status, ProposalStatus::Finished);
    }

    #[test]
    fn voting_ready_to_locked_happy() {
        let args = sample_args(AdvanceTransition::VotingReadyToLocked, |d| {
            // Pre-set winning votes — tag 0 has 50 votes, tag 1 has 0.
            // execute threshold is 20, so tag 0 wins decisively.
            d.votes = ProposalVotes(vec![(0, 50), (1, 0)]);
        });
        let unsigned = build_unsigned_proposal_advance(args).unwrap();
        assert_eq!(unsigned.from_status, ProposalStatus::VotingReady);
        assert_eq!(unsigned.to_status, ProposalStatus::Locked);
    }

    #[test]
    fn voting_ready_to_locked_rejects_no_winner() {
        let args = sample_args(AdvanceTransition::VotingReadyToLocked, |d| {
            // Tied votes → no winner.
            d.votes = ProposalVotes(vec![(0, 50), (1, 50)]);
        });
        let err = build_unsigned_proposal_advance(args).unwrap_err();
        assert!(err.to_string().contains("tie"));
    }

    #[test]
    fn voting_ready_to_locked_rejects_below_execute() {
        let args = sample_args(AdvanceTransition::VotingReadyToLocked, |d| {
            d.votes = ProposalVotes(vec![(0, 5), (1, 0)]);
        });
        let err = build_unsigned_proposal_advance(args).unwrap_err();
        assert!(err.to_string().contains("execute threshold"));
    }

    #[test]
    fn voting_ready_to_finished_ok() {
        let args = sample_args(AdvanceTransition::VotingReadyToFinished, |_| {});
        let unsigned = build_unsigned_proposal_advance(args).unwrap();
        assert_eq!(unsigned.to_status, ProposalStatus::Finished);
    }

    #[test]
    fn locked_to_finished_ok() {
        let args = sample_args(AdvanceTransition::LockedToFinished, |_| {});
        let unsigned = build_unsigned_proposal_advance(args).unwrap();
        assert_eq!(unsigned.from_status, ProposalStatus::Locked);
        assert_eq!(unsigned.to_status, ProposalStatus::Finished);
    }

    #[test]
    fn rejects_transition_status_mismatch() {
        let mut args = sample_args(AdvanceTransition::DraftToVotingReady, |_| {});
        args.proposal.datum.status = ProposalStatus::VotingReady;
        let err = build_unsigned_proposal_advance(args).unwrap_err();
        assert!(err.to_string().contains("expects from-status"));
    }
}
