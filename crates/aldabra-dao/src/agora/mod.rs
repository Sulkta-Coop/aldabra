//! Agora type ports.
//!
//! Each submodule mirrors one Agora Haskell module
//! ([`Agora.Stake`](https://github.com/Liqwid-Labs/agora/blob/master/agora/Agora/Stake.hs),
//! [`Agora.Proposal`](https://github.com/Liqwid-Labs/agora/blob/master/agora/Agora/Proposal.hs),
//! etc) and exposes:
//!
//! - Plain Rust types matching the Haskell ADTs.
//! - `From<&T> for pallas_primitives::PlutusData` for encoding (writing
//!   datums + redeemers into transactions we build).
//! - `TryFrom<&PlutusData> for T` for decoding (reading datums from
//!   on-chain UTxOs).
//!
//! ## Encoding rules
//!
//! Agora's Plutarch types use one of three encoding shapes:
//!
//! | Shape                     | Plutus encoding                   | Used for |
//! |---------------------------|-----------------------------------|----------|
//! | `ProductIsData T`         | `Constr 0 [field0, field1, ...]`  | Records (StakeDatum, GovernorDatum, ProposalDatum, ProposalThresholds, ProposalTimingConfig, ProposalLock) |
//! | `EnumIsData T`            | `Constr i []`                     | Plain enums (ProposalStatus) |
//! | `makeIsDataIndexed`       | `Constr i [field0, ...]`          | Sum types with payload (StakeRedeemer, ProposalRedeemer, ProposalAction, GovernorRedeemer) |
//! | newtype over `Integer`    | `BigInt`                          | ProposalId, ResultTag, ProposalStartingTime, MaxTimeRangeWidth |
//! | newtype over `Map k v`    | `Map [(k,v)]`                     | ProposalVotes, ProposalEffectGroup |
//!
//! The Constr indices for sum-type-with-payload variants come from
//! explicit `makeIsDataIndexed [('Foo, 0), ('Bar, 1), ...]` calls in
//! Agora's source. We MUST match those exactly — the validator
//! pattern-matches on Constr index and any mismatch is a flat
//! script failure.
//!
//! ## Common scaffolding
//!
//! Each submodule has its own types and impls; this module exposes
//! a few shared helpers ([`plutus_data`]) used across all of them.

pub mod governor;
pub mod proposal;
pub mod stake;
pub mod treasury;

pub mod authority_token;
pub mod plutus_data;
pub mod reference_scripts;

#[cfg(feature = "escrow_wip")]
pub mod escrow;

pub use governor::{GovernorDatum, GovernorRedeemer};
pub use proposal::{
    ProposalDatum, ProposalRedeemer, ProposalStatus, ProposalThresholds, ProposalTimingConfig,
    ProposalVotes,
};
pub use stake::{Credential, ProposalAction, ProposalLock, StakeDatum, StakeRedeemer};
