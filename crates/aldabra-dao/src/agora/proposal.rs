//! Proposal datum + redeemer.
//!
//! Mirrors [`Agora.Proposal`](https://github.com/Liqwid-Labs/agora/blob/master/agora/Agora/Proposal.hs).
//!
//! ## Effects map (deferred)
//!
//! `ProposalDatum.effects` is a `Map ResultTag (Map ScriptHash ProposalEffectMetadata)`.
//! Effect metadata isn't needed for **voting** (Phase 3) — only for
//! **proposal creation** (Phase 4) and **proposal advance** (when minting GATs).
//! For Phase 1/3 we decode it into a typed shape but treat it as opaque
//! when re-encoding (round-trip preserves bytes via PlutusData).
//!
//! Concretely we expose [`ProposalDatum::effects_raw`] as the raw
//! PlutusData. Phase 4 will replace it with a typed `EffectsMap`.

use pallas_codec::utils::{KeyValuePairs, MaybeIndefArray};
use pallas_primitives::PlutusData;

use crate::agora::plutus_data::{
    as_array, as_constr, as_int, as_map, as_product, constr, int, product,
};
use crate::agora::stake::Credential;
use crate::error::{DaoError, DaoResult};

/// `data ProposalStatus = Draft | VotingReady | Locked | Finished`
/// via `EnumIsData` → `Constr i []` for `i` ∈ `[0,3]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProposalStatus {
    Draft,
    VotingReady,
    Locked,
    Finished,
}

impl ProposalStatus {
    pub fn to_plutus_data(self) -> PlutusData {
        constr(self as u64, vec![])
    }

    pub fn from_plutus_data(pd: &PlutusData) -> DaoResult<Self> {
        let (idx, fields) = as_constr(pd)?;
        if !fields.is_empty() {
            return Err(DaoError::Datum(format!(
                "ProposalStatus expects 0 fields, got {}",
                fields.len()
            )));
        }
        Ok(match idx {
            0 => ProposalStatus::Draft,
            1 => ProposalStatus::VotingReady,
            2 => ProposalStatus::Locked,
            3 => ProposalStatus::Finished,
            other => {
                return Err(DaoError::Datum(format!(
                    "ProposalStatus expects 0..=3, got {other}"
                )))
            }
        })
    }
}

/// `ProposalThresholds` — ProductIsData → `Constr 0 [execute, create, toVoting, vote, cosign]`.
///
/// All fields are `Tagged GTTag Integer` upstream but on the wire they're plain Integer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProposalThresholds {
    pub execute: i64,
    pub create: i64,
    pub to_voting: i64,
    pub vote: i64,
    pub cosign: i64,
}

impl ProposalThresholds {
    pub fn to_plutus_data(&self) -> DaoResult<PlutusData> {
        // ProductIsData → Array.
        Ok(product(vec![
            int(self.execute as i128)?,
            int(self.create as i128)?,
            int(self.to_voting as i128)?,
            int(self.vote as i128)?,
            int(self.cosign as i128)?,
        ]))
    }

    pub fn from_plutus_data(pd: &PlutusData) -> DaoResult<Self> {
        let fields = as_product(pd)?;
        if fields.len() != 5 {
            return Err(DaoError::Datum(format!(
                "ProposalThresholds expects Array with 5 fields, got {}",
                fields.len()
            )));
        }
        Ok(ProposalThresholds {
            execute: as_int(&fields[0])? as i64,
            create: as_int(&fields[1])? as i64,
            to_voting: as_int(&fields[2])? as i64,
            vote: as_int(&fields[3])? as i64,
            cosign: as_int(&fields[4])? as i64,
        })
    }
}

/// `ProposalTimingConfig` — ProductIsData → `Constr 0 [...]`.
///
/// All fields are `POSIXTime` (milliseconds) except `votingTimeRangeMaxWidth`
/// which is `MaxTimeRangeWidth` (newtype over POSIXTime); on the wire both
/// encode as plain Integer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProposalTimingConfig {
    pub draft_time: i64,
    pub voting_time: i64,
    pub locking_time: i64,
    pub executing_time: i64,
    pub min_stake_voting_time: i64,
    pub voting_time_range_max_width: i64,
}

impl ProposalTimingConfig {
    pub fn to_plutus_data(&self) -> DaoResult<PlutusData> {
        Ok(product(vec![
            int(self.draft_time as i128)?,
            int(self.voting_time as i128)?,
            int(self.locking_time as i128)?,
            int(self.executing_time as i128)?,
            int(self.min_stake_voting_time as i128)?,
            int(self.voting_time_range_max_width as i128)?,
        ]))
    }

    pub fn from_plutus_data(pd: &PlutusData) -> DaoResult<Self> {
        let fields = as_product(pd)?;
        if fields.len() != 6 {
            return Err(DaoError::Datum(format!(
                "ProposalTimingConfig expects Array with 6 fields, got {}",
                fields.len()
            )));
        }
        Ok(ProposalTimingConfig {
            draft_time: as_int(&fields[0])? as i64,
            voting_time: as_int(&fields[1])? as i64,
            locking_time: as_int(&fields[2])? as i64,
            executing_time: as_int(&fields[3])? as i64,
            min_stake_voting_time: as_int(&fields[4])? as i64,
            voting_time_range_max_width: as_int(&fields[5])? as i64,
        })
    }
}

/// `ProposalVotes = Map ResultTag Integer` — newtype over Map; encodes as a Plutus Map.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProposalVotes(pub Vec<(i64, i64)>);

impl ProposalVotes {
    pub fn to_plutus_data(&self) -> DaoResult<PlutusData> {
        let pairs = self
            .0
            .iter()
            .map(|(k, v)| Ok((int(*k as i128)?, int(*v as i128)?)))
            .collect::<DaoResult<Vec<_>>>()?;
        Ok(PlutusData::Map(KeyValuePairs::from(pairs)))
    }

    pub fn from_plutus_data(pd: &PlutusData) -> DaoResult<Self> {
        let entries = as_map(pd)?;
        let out = entries
            .into_iter()
            .map(|(k, v)| Ok((as_int(k)? as i64, as_int(v)? as i64)))
            .collect::<DaoResult<Vec<_>>>()?;
        Ok(ProposalVotes(out))
    }
}

/// `ProposalDatum` — ProductIsData → `Constr 0 [...]`.
///
/// `effects` and `cosigners` are kept as raw PlutusData / typed Vec for
/// Phase 1 reads. For Phase 4 (proposal create) we'll replace `effects_raw`
/// with a typed `EffectsMap`.
#[derive(Debug, Clone, PartialEq)]
pub struct ProposalDatum {
    pub proposal_id: i64,
    /// Map ResultTag (Map ScriptHash ProposalEffectMetadata).
    /// Opaque for Phase 1; kept as PlutusData for round-trip integrity.
    pub effects_raw: PlutusData,
    pub status: ProposalStatus,
    pub cosigners: Vec<Credential>,
    pub thresholds: ProposalThresholds,
    pub votes: ProposalVotes,
    pub timing_config: ProposalTimingConfig,
    /// `ProposalStartingTime` newtype → encodes as plain Integer (POSIXTime ms).
    pub starting_time: i64,
}

impl ProposalDatum {
    pub fn to_plutus_data(&self) -> DaoResult<PlutusData> {
        let cosigners_pd: Vec<PlutusData> = self
            .cosigners
            .iter()
            .map(|c| c.to_plutus_data())
            .collect();
        Ok(product(vec![
            int(self.proposal_id as i128)?,
            self.effects_raw.clone(),
            self.status.to_plutus_data(),
            PlutusData::Array(MaybeIndefArray::Indef(cosigners_pd)),
            self.thresholds.to_plutus_data()?,
            self.votes.to_plutus_data()?,
            self.timing_config.to_plutus_data()?,
            int(self.starting_time as i128)?,
        ]))
    }

    pub fn from_plutus_data(pd: &PlutusData) -> DaoResult<Self> {
        let fields = as_product(pd)?;
        if fields.len() != 8 {
            return Err(DaoError::Datum(format!(
                "ProposalDatum expects Array with 8 fields, got {}",
                fields.len()
            )));
        }
        Ok(ProposalDatum {
            proposal_id: as_int(&fields[0])? as i64,
            effects_raw: fields[1].clone(),
            status: ProposalStatus::from_plutus_data(&fields[2])?,
            cosigners: as_array(&fields[3])?
                .iter()
                .map(Credential::from_plutus_data)
                .collect::<DaoResult<Vec<_>>>()?,
            thresholds: ProposalThresholds::from_plutus_data(&fields[4])?,
            votes: ProposalVotes::from_plutus_data(&fields[5])?,
            timing_config: ProposalTimingConfig::from_plutus_data(&fields[6])?,
            starting_time: as_int(&fields[7])? as i64,
        })
    }
}

/// Test if `as_constr` is the right call (sum type) vs `as_product` (record).
/// Documented for new contributors — Plutarch's two encoding shapes look
/// identical from the Rust struct side but produce very different CBOR.
#[allow(dead_code)]
fn _shape_dispatch_doc() {}

/// `ProposalRedeemer` — `makeIsDataIndexed`:
/// 0=Vote ResultTag, 1=Cosign, 2=UnlockStake, 3=AdvanceProposal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProposalRedeemer {
    Vote(i64),
    Cosign,
    UnlockStake,
    AdvanceProposal,
}

impl ProposalRedeemer {
    pub fn to_plutus_data(&self) -> DaoResult<PlutusData> {
        Ok(match self {
            ProposalRedeemer::Vote(tag) => constr(0, vec![int(*tag as i128)?]),
            ProposalRedeemer::Cosign => constr(1, vec![]),
            ProposalRedeemer::UnlockStake => constr(2, vec![]),
            ProposalRedeemer::AdvanceProposal => constr(3, vec![]),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proposal_status_indices() {
        for (s, i) in [
            (ProposalStatus::Draft, 0u64),
            (ProposalStatus::VotingReady, 1),
            (ProposalStatus::Locked, 2),
            (ProposalStatus::Finished, 3),
        ] {
            let pd = s.to_plutus_data();
            let (idx, _) = as_constr(&pd).unwrap();
            assert_eq!(idx, i);
            assert_eq!(ProposalStatus::from_plutus_data(&pd).unwrap(), s);
        }
    }

    #[test]
    fn thresholds_round_trip() {
        let t = ProposalThresholds {
            execute: 50,
            create: 100,
            to_voting: 100,
            vote: 1,
            cosign: 10,
        };
        let pd = t.to_plutus_data().unwrap();
        assert_eq!(ProposalThresholds::from_plutus_data(&pd).unwrap(), t);
    }

    #[test]
    fn timing_round_trip() {
        let tc = ProposalTimingConfig {
            draft_time: 7 * 86400 * 1000,
            voting_time: 7 * 86400 * 1000,
            locking_time: 48 * 3600 * 1000,
            executing_time: 24 * 3600 * 1000,
            min_stake_voting_time: 60_000,
            voting_time_range_max_width: 60_000,
        };
        let pd = tc.to_plutus_data().unwrap();
        assert_eq!(ProposalTimingConfig::from_plutus_data(&pd).unwrap(), tc);
    }

    #[test]
    fn votes_round_trip() {
        let v = ProposalVotes(vec![(0, 50), (1, 0)]);
        let pd = v.to_plutus_data().unwrap();
        assert_eq!(ProposalVotes::from_plutus_data(&pd).unwrap(), v);
    }

    #[test]
    fn proposal_redeemer_indices() {
        for (r, i) in [
            (ProposalRedeemer::Vote(0), 0u64),
            (ProposalRedeemer::Cosign, 1),
            (ProposalRedeemer::UnlockStake, 2),
            (ProposalRedeemer::AdvanceProposal, 3),
        ] {
            let pd = r.to_plutus_data().unwrap();
            let (idx, _) = as_constr(&pd).unwrap();
            assert_eq!(idx, i);
        }
    }

    #[test]
    fn proposal_datum_round_trip_minimal() {
        let pd_unit = constr(0, vec![]); // opaque effects placeholder
        let datum = ProposalDatum {
            proposal_id: 1,
            effects_raw: pd_unit,
            status: ProposalStatus::Draft,
            cosigners: vec![Credential::PubKey(vec![0u8; 28])],
            thresholds: ProposalThresholds {
                execute: 50,
                create: 100,
                to_voting: 100,
                vote: 1,
                cosign: 10,
            },
            votes: ProposalVotes(vec![(0, 0), (1, 0)]),
            timing_config: ProposalTimingConfig {
                draft_time: 1,
                voting_time: 2,
                locking_time: 3,
                executing_time: 4,
                min_stake_voting_time: 5,
                voting_time_range_max_width: 6,
            },
            starting_time: 1_700_000_000_000,
        };
        let pd = datum.to_plutus_data().unwrap();
        assert_eq!(ProposalDatum::from_plutus_data(&pd).unwrap(), datum);
    }
}
