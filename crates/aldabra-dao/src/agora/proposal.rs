//! Proposal datum + redeemer.
//!
//! Mirrors [`Agora.Proposal`](https://github.com/Liqwid-Labs/agora/blob/master/agora/Agora/Proposal.hs).
//!
//! ## Effects map (typed as of Phase 4c-bis-1, 2026-05-06)
//!
//! `ProposalDatum.effects` is a `Map ResultTag (Map ScriptHash ProposalEffectMetadata)`
//! exposed as the typed [`EffectsMap`] struct. Each `ProposalEffectMetadata`
//! carries `{ datum_hash, script_hash: Option<_> }` — when an effected
//! proposal advances Locked → Finished, the governor's MintGATs path
//! mints one GAT per (script_hash, metadata) pair to the
//! `script_hash`'s validator address with `datum_hash` as the output
//! datum hash. See `memory/spec-gat-minting-phase4c-bis.md` for the
//! full path.

use pallas_codec::utils::{KeyValuePairs, MaybeIndefArray};
use pallas_primitives::PlutusData;

use crate::agora::plutus_data::{
    as_array, as_bytes, as_constr, as_int, as_map, as_product, bytes, constr, int, product,
};
use crate::agora::stake::Credential;
use crate::error::{DaoError, DaoResult};

/// `data ProposalStatus = Draft | VotingReady | Locked | Finished`
/// via `EnumIsData` → **plain `Integer`** (NOT `Constr i []`).
///
/// **Encoding correction 2026-05-05:** initial Phase 0 spec assumed
/// `EnumIsData` produces `Constr i []`. Real on-chain proposal #0 has
/// status field encoded as bare `BigInt(3)` (CBOR `03`). Plutarch's
/// `EnumIsData` actually emits Integer-as-index in this Agora version.
/// Correction verified by audit-sulkta-agora-2026-05-05.md.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProposalStatus {
    Draft = 0,
    VotingReady = 1,
    Locked = 2,
    Finished = 3,
}

impl ProposalStatus {
    pub fn to_plutus_data(self) -> DaoResult<PlutusData> {
        int(self as i128)
    }

    pub fn from_plutus_data(pd: &PlutusData) -> DaoResult<Self> {
        let n = as_int(pd)?;
        Ok(match n {
            0 => ProposalStatus::Draft,
            1 => ProposalStatus::VotingReady,
            2 => ProposalStatus::Locked,
            3 => ProposalStatus::Finished,
            other => {
                return Err(DaoError::Datum(format!(
                    "ProposalStatus expects integer 0..=3, got {other}"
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

/// `ProposalEffectMetadata` — ProductIsData → CBOR Array `[datum_hash, maybe_script_hash]`.
///
/// Field order matches `Agora.Proposal.ProposalEffectMetadata`:
/// 1. `datum_hash :: DatumHash` (32 bytes) — hash of the datum sent to
///    the effect validator together with the GAT.
/// 2. `script_hash :: Maybe ScriptHash` (28 bytes) — when `Some`, this
///    becomes the GAT's asset_name (auth-check pattern). When `None`,
///    GAT asset_name is the empty bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProposalEffectMetadata {
    pub datum_hash: Vec<u8>,
    pub script_hash: Option<Vec<u8>>,
}

impl ProposalEffectMetadata {
    pub fn to_plutus_data(&self) -> DaoResult<PlutusData> {
        if self.datum_hash.len() != 32 {
            return Err(DaoError::Datum(format!(
                "ProposalEffectMetadata.datum_hash must be 32 bytes, got {}",
                self.datum_hash.len()
            )));
        }
        if let Some(ref h) = self.script_hash {
            if h.len() != 28 {
                return Err(DaoError::Datum(format!(
                    "ProposalEffectMetadata.script_hash must be 28 bytes, got {}",
                    h.len()
                )));
            }
        }
        let maybe_sh = match &self.script_hash {
            Some(h) => constr(0, vec![bytes(h)]),
            None => constr(1, vec![]),
        };
        Ok(product(vec![bytes(&self.datum_hash), maybe_sh]))
    }

    pub fn from_plutus_data(pd: &PlutusData) -> DaoResult<Self> {
        let fields = as_product(pd)?;
        if fields.len() != 2 {
            return Err(DaoError::Datum(format!(
                "ProposalEffectMetadata expects Array [datum_hash, maybe_script_hash], got {} fields",
                fields.len()
            )));
        }
        let datum_hash = as_bytes(&fields[0])?;
        if datum_hash.len() != 32 {
            return Err(DaoError::Datum(format!(
                "ProposalEffectMetadata.datum_hash must be 32 bytes, got {}",
                datum_hash.len()
            )));
        }
        let (idx, inner) = as_constr(&fields[1])?;
        let script_hash = match (idx, inner.len()) {
            (0, 1) => {
                let h = as_bytes(&inner[0])?;
                if h.len() != 28 {
                    return Err(DaoError::Datum(format!(
                        "ProposalEffectMetadata.script_hash must be 28 bytes, got {}",
                        h.len()
                    )));
                }
                Some(h)
            }
            (1, 0) => None,
            _ => {
                return Err(DaoError::Datum(format!(
                    "Maybe<ScriptHash> expects Constr 0[1] | 1[0], got Constr {idx} with {} fields",
                    inner.len()
                )));
            }
        };
        Ok(ProposalEffectMetadata {
            datum_hash,
            script_hash,
        })
    }
}

/// `EffectsMap` — `Map ResultTag (Map ScriptHash ProposalEffectMetadata)`.
///
/// Encoded as a nested Plutus Map. Outer keys are ResultTag (Integer),
/// inner keys are 28-byte script hashes, inner values are
/// `ProposalEffectMetadata`. Keys preserved in insertion order — Plutus
/// uses `==` on Data which doesn't care about map ordering for set
/// equality, but the validator's `mkRecordConstr expectedDatum` builds
/// the map in the same order we got it, so preserving order is the
/// safe default.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct EffectsMap(pub Vec<(i64, Vec<(Vec<u8>, ProposalEffectMetadata)>)>);

impl EffectsMap {
    /// Build an InfoOnly map: every result_tag maps to an empty inner map.
    /// Use for proposals that never trigger effects regardless of outcome.
    pub fn info_only(result_tags: &[i64]) -> Self {
        EffectsMap(result_tags.iter().map(|t| (*t, Vec::new())).collect())
    }

    pub fn to_plutus_data(&self) -> DaoResult<PlutusData> {
        let outer = self
            .0
            .iter()
            .map(|(tag, inner)| {
                let inner_pairs = inner
                    .iter()
                    .map(|(sh, meta)| {
                        if sh.len() != 28 {
                            return Err(DaoError::Datum(format!(
                                "EffectsMap inner script hash must be 28 bytes, got {}",
                                sh.len()
                            )));
                        }
                        Ok((bytes(sh), meta.to_plutus_data()?))
                    })
                    .collect::<DaoResult<Vec<_>>>()?;
                let inner_pd = PlutusData::Map(KeyValuePairs::from(inner_pairs));
                Ok((int(*tag as i128)?, inner_pd))
            })
            .collect::<DaoResult<Vec<_>>>()?;
        Ok(PlutusData::Map(KeyValuePairs::from(outer)))
    }

    pub fn from_plutus_data(pd: &PlutusData) -> DaoResult<Self> {
        let outer_entries = as_map(pd)?;
        let mut out: Vec<(i64, Vec<(Vec<u8>, ProposalEffectMetadata)>)> = Vec::new();
        for (k, v) in outer_entries {
            let tag = as_int(k)? as i64;
            let inner_entries = as_map(v)?;
            let mut inner: Vec<(Vec<u8>, ProposalEffectMetadata)> = Vec::new();
            for (ik, iv) in inner_entries {
                let sh = as_bytes(ik)?;
                if sh.len() != 28 {
                    return Err(DaoError::Datum(format!(
                        "EffectsMap inner script hash must be 28 bytes, got {}",
                        sh.len()
                    )));
                }
                let meta = ProposalEffectMetadata::from_plutus_data(iv)?;
                inner.push((sh, meta));
            }
            out.push((tag, inner));
        }
        Ok(EffectsMap(out))
    }

    /// Returns the inner map for `result_tag`, or empty if absent.
    pub fn for_tag(&self, tag: i64) -> &[(Vec<u8>, ProposalEffectMetadata)] {
        for (t, inner) in &self.0 {
            if *t == tag {
                return inner;
            }
        }
        &[]
    }

    /// True iff at least one result_tag has an empty inner map. Mirrors
    /// the validator's `phasNeutralEffect` check on `proposal.effects`.
    pub fn has_neutral_effect(&self) -> bool {
        self.0.iter().any(|(_, inner)| inner.is_empty())
    }

    /// Set of result_tag keys, preserving insertion order. Used for
    /// `pisEffectsVotesCompatible` (effects keys == votes keys).
    pub fn keys(&self) -> Vec<i64> {
        self.0.iter().map(|(t, _)| *t).collect()
    }
}

/// `ProposalDatum` — ProductIsData → `Constr 0 [...]`.
///
/// AUDIT-2026-05-06 / Phase 4c-bis-1: `effects_raw: PlutusData` replaced
/// with typed `effects: EffectsMap`. The opaque-bytes shape from Phase 1
/// is gone — every code path now sees the structure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProposalDatum {
    pub proposal_id: i64,
    /// Map ResultTag (Map ScriptHash ProposalEffectMetadata).
    pub effects: EffectsMap,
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
            self.effects.to_plutus_data()?,
            self.status.to_plutus_data()?,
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
            effects: EffectsMap::from_plutus_data(&fields[1])?,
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
    fn proposal_status_encodes_as_integer() {
        // Per Plutarch EnumIsData in this Agora version (verified against
        // Sulkta's Proposal #0 on chain): plain Integer, NOT Constr i [].
        for (s, expected) in [
            (ProposalStatus::Draft, 0i128),
            (ProposalStatus::VotingReady, 1),
            (ProposalStatus::Locked, 2),
            (ProposalStatus::Finished, 3),
        ] {
            let pd = s.to_plutus_data().unwrap();
            assert_eq!(as_int(&pd).unwrap(), expected, "{:?}", s);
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
        use crate::agora::plutus_data::as_constr;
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

    /// Decode Sulkta's Proposal #0 from on-chain bytes. Real-world
    /// regression for the type port — same role as the GovernorDatum
    /// live-decode test, but for a proposal.
    ///
    /// Source: Koios `address_info` for proposal validator address
    /// `addr1w8uydw7xer6wml2pgpv8jphdenxrgwpmdxwaqfj2h5sk45sj8nk40`,
    /// only UTxO at `0823a9406da1...#0`. Captured 2026-05-05.
    #[test]
    fn decodes_sulkta_live_proposal_zero() {
        use pallas_primitives::PlutusData;

        let cbor_hex = "9f00a200a001a1581c92b7725bb0c7c06083af729d38f5589c2f85f16c83fe48860399e96f9f5820046dff6c96199a55715c65b9ae62c3be1b6600038cc3116eeb20886a7d66e83cd87a80ff039fd8799f581cc5e3425f44c1909b6caab4d80d88aebe85f328bd209eeab03ca2bfdaffff9f14186418640101ffa2000001009f1a240c84001a240c84001a0a4cb8001a05265c001a0036ee801a001b7740ff1b0000019c7d5c4d17ff";
        let bytes = hex::decode(cbor_hex).unwrap();
        let pd: PlutusData = pallas_codec::minicbor::decode(&bytes).unwrap();
        let prop = ProposalDatum::from_plutus_data(&pd).expect("decode Proposal #0");

        assert_eq!(prop.proposal_id, 0);
        assert_eq!(prop.status, ProposalStatus::Finished);
        assert_eq!(prop.cosigners.len(), 1);
        // Cobb's pkh
        assert!(matches!(
            &prop.cosigners[0],
            Credential::PubKey(h) if hex::encode(h) == "c5e3425f44c1909b6caab4d80d88aebe85f328bd209eeab03ca2bfda"
        ));
        assert_eq!(prop.thresholds.execute, 20);
        assert_eq!(prop.thresholds.create, 100);
        assert_eq!(prop.thresholds.vote, 1);
        assert_eq!(prop.votes.0, vec![(0, 0), (1, 0)]); // zero votes ever cast
        assert_eq!(prop.timing_config.draft_time, 7 * 86_400 * 1000);
        assert_eq!(prop.timing_config.voting_time, 7 * 86_400 * 1000);
        // Decoded from CBOR `1b 0000019c7d5c4d17` = 1771629726999 ms = 2026-04-21 15:42:06 UTC
        assert_eq!(prop.starting_time, 1_771_629_726_999);

        // Phase 4c-bis-1 typed-effects assertion. Sulkta #0 is NOT pure
        // InfoOnly (despite earlier session notes calling it that): tag 0
        // has empty effects but tag 1 has a real effect targeting script
        // hash 92b7..96f with datum hash 046dff..e83c, no auth-script
        // wrapper. The proposal still has phasNeutralEffect because tag 0
        // is empty. This anchors the typed decoder against the actual
        // effected-proposal shape.
        assert_eq!(prop.effects.keys(), vec![0i64, 1]);
        assert!(prop.effects.has_neutral_effect(), "tag 0 must be empty");
        assert!(prop.effects.for_tag(0).is_empty());
        let tag1 = prop.effects.for_tag(1);
        assert_eq!(tag1.len(), 1, "tag 1 has exactly one effect");
        let (effect_script_hash, effect_meta) = &tag1[0];
        assert_eq!(
            hex::encode(effect_script_hash),
            "92b7725bb0c7c06083af729d38f5589c2f85f16c83fe48860399e96f"
        );
        assert_eq!(
            hex::encode(&effect_meta.datum_hash),
            "046dff6c96199a55715c65b9ae62c3be1b6600038cc3116eeb20886a7d66e83c"
        );
        assert!(effect_meta.script_hash.is_none(), "no auth-script wrapper");

        // Round-trip via PlutusData. Same caveat as the live-stake tests:
        // can't byte-exact (def-vs-indef array drift between pallas-codec
        // and chain), so check decode(reencode(decode(cbor))) == decode.
        let re_encoded = pallas_codec::minicbor::to_vec(&prop.to_plutus_data().unwrap()).unwrap();
        let re_pd: PlutusData = pallas_codec::minicbor::decode(&re_encoded).unwrap();
        let round_tripped =
            ProposalDatum::from_plutus_data(&re_pd).expect("re-decode proposal #0");
        assert_eq!(round_tripped, prop, "round-trip lost a field");
    }

    #[test]
    fn proposal_datum_round_trip_minimal() {
        let datum = ProposalDatum {
            proposal_id: 1,
            effects: EffectsMap::info_only(&[0, 1]),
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
