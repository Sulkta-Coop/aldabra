//! Governor datum + redeemer.
//!
//! Mirrors [`Agora.Governor`](https://github.com/Liqwid-Labs/agora/blob/master/agora/Agora/Governor.hs).
//!
//! Each DAO has exactly one governor UTxO at its `governor_addr`. The
//! GovernorDatum carries the DAO's parameters (thresholds, timings) and
//! the proposal-id counter.

use pallas_primitives::PlutusData;

use crate::agora::plutus_data::{as_int, as_product, int, product};
use crate::agora::proposal::{ProposalThresholds, ProposalTimingConfig};
use crate::error::{DaoError, DaoResult};

/// `GovernorDatum` — ProductIsData → `Constr 0 [...]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GovernorDatum {
    pub proposal_thresholds: ProposalThresholds,
    pub next_proposal_id: i64,
    pub proposal_timings: ProposalTimingConfig,
    /// `MaxTimeRangeWidth` newtype over POSIXTime — ms.
    pub create_proposal_time_range_max_width: i64,
    pub maximum_created_proposals_per_stake: i64,
}

impl GovernorDatum {
    pub fn to_plutus_data(&self) -> DaoResult<PlutusData> {
        // ProductIsData → Array, NOT Constr 0.
        // Verified against Sulkta's live governor UTxO 2026-05-05.
        Ok(product(vec![
            self.proposal_thresholds.to_plutus_data()?,
            int(self.next_proposal_id as i128)?,
            self.proposal_timings.to_plutus_data()?,
            int(self.create_proposal_time_range_max_width as i128)?,
            int(self.maximum_created_proposals_per_stake as i128)?,
        ]))
    }

    pub fn from_plutus_data(pd: &PlutusData) -> DaoResult<Self> {
        let fields = as_product(pd)?;
        if fields.len() != 5 {
            return Err(DaoError::Datum(format!(
                "GovernorDatum expects Array with 5 fields, got {}",
                fields.len()
            )));
        }
        Ok(GovernorDatum {
            proposal_thresholds: ProposalThresholds::from_plutus_data(&fields[0])?,
            next_proposal_id: as_int(&fields[1])? as i64,
            proposal_timings: ProposalTimingConfig::from_plutus_data(&fields[2])?,
            create_proposal_time_range_max_width: as_int(&fields[3])? as i64,
            maximum_created_proposals_per_stake: as_int(&fields[4])? as i64,
        })
    }
}

/// `GovernorRedeemer` — EnumIsData (declaration order):
/// 0=CreateProposal, 1=MintGATs, 2=MutateGovernor.
///
/// **Encoded as plain Integer**, not `Constr i []` — same Plutarch
/// `EnumIsData` pattern as `ProposalStatus` (verified against Sulkta's
/// on-chain Proposal #0 status field). No on-chain governor-redeemer
/// has been used yet to corroborate, but consistency with ProposalStatus
/// is overwhelming evidence. If Phase 4a's first dao_proposal_create
/// surfaces a mismatch, swap back to constr(self as u64, vec![]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GovernorRedeemer {
    CreateProposal = 0,
    MintGATs = 1,
    MutateGovernor = 2,
}

impl GovernorRedeemer {
    pub fn to_plutus_data(self) -> DaoResult<PlutusData> {
        int(self as i128)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn governor_datum_round_trip() {
        let g = GovernorDatum {
            proposal_thresholds: ProposalThresholds {
                execute: 50,
                create: 100,
                to_voting: 100,
                vote: 1,
                cosign: 10,
            },
            next_proposal_id: 2,
            proposal_timings: ProposalTimingConfig {
                draft_time: 7 * 86400 * 1000,
                voting_time: 7 * 86400 * 1000,
                locking_time: 48 * 3600 * 1000,
                executing_time: 24 * 3600 * 1000,
                min_stake_voting_time: 60_000,
                voting_time_range_max_width: 60_000,
            },
            create_proposal_time_range_max_width: 60_000,
            maximum_created_proposals_per_stake: 3,
        };
        let pd = g.to_plutus_data().unwrap();
        assert_eq!(GovernorDatum::from_plutus_data(&pd).unwrap(), g);
    }

    #[test]
    fn governor_redeemer_encodes_as_integer() {
        // Per Plutarch EnumIsData (matches ProposalStatus shape verified
        // on chain). Plain Integer, not Constr i [].
        for (r, expected) in [
            (GovernorRedeemer::CreateProposal, 0i128),
            (GovernorRedeemer::MintGATs, 1),
            (GovernorRedeemer::MutateGovernor, 2),
        ] {
            let pd = r.to_plutus_data().unwrap();
            assert_eq!(as_int(&pd).unwrap(), expected, "{:?}", r);
        }
    }

    /// Decode Sulkta's live governor datum from on-chain CBOR bytes and assert
    /// the resulting struct matches the README parameters.
    ///
    /// This is the end-to-end Phase 0 validation: our type port matches what
    /// Plutarch actually emits.
    ///
    /// Source: Koios `address_info` for `addr1w8v73wfrru7smn738k6c5xafqvl2tgsvct7dtztc4jwlf4c35jnmy`
    /// at the only governor UTxO `7c8db1432a07143eaf7755257baf8691a8e24ee8b2f3a139fa1ce222f2821c47#1`.
    /// Captured 2026-05-05.
    #[test]
    fn decodes_sulkta_live_governor_datum() {
        use pallas_primitives::PlutusData;

        let cbor_hex = "9f9f14186418640101ff019f1a240c84001a240c84001a0a4cb8001a05265c001a0036ee801a001b7740ff1a001b774014ff";
        let bytes = hex::decode(cbor_hex).unwrap();
        let pd: PlutusData = pallas_codec::minicbor::decode(&bytes).unwrap();
        let gov = GovernorDatum::from_plutus_data(&pd).expect("decode Sulkta governor");

        assert_eq!(gov.proposal_thresholds.execute, 20);
        assert_eq!(gov.proposal_thresholds.create, 100);
        assert_eq!(gov.proposal_thresholds.to_voting, 100);
        assert_eq!(gov.proposal_thresholds.vote, 1);
        assert_eq!(gov.proposal_thresholds.cosign, 1);
        assert_eq!(gov.next_proposal_id, 1);
        assert_eq!(gov.proposal_timings.draft_time, 7 * 86_400 * 1000);
        assert_eq!(gov.proposal_timings.voting_time, 7 * 86_400 * 1000);
        assert_eq!(gov.proposal_timings.locking_time, 48 * 3600 * 1000);
        assert_eq!(gov.proposal_timings.executing_time, 24 * 3600 * 1000);
        assert_eq!(gov.proposal_timings.min_stake_voting_time, 60 * 60 * 1000);
        assert_eq!(
            gov.proposal_timings.voting_time_range_max_width,
            30 * 60 * 1000
        );
        assert_eq!(gov.create_proposal_time_range_max_width, 30 * 60 * 1000);
        assert_eq!(gov.maximum_created_proposals_per_stake, 20);
    }
}
