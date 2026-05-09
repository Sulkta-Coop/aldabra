//! Stake datum + redeemer.
//!
//! Mirrors [`Agora.Stake`](https://github.com/Liqwid-Labs/agora/blob/master/agora/Agora/Stake.hs).
//!
//! On chain, each user's stake is one UTxO at the stakes script address
//! holding:
//!
//! - The locked governance tokens (in the value).
//! - A `StakeDatum` (inline datum) carrying owner / delegation / vote-locks.
//! - A "stake state thread" token from the Agora stake-policy minting policy
//!   (proves the UTxO is a real stake, not someone sending TRP to the
//!   address by accident).
//!
//! This module is the type port + encode/decode only. Tx assembly lives
//! in [`crate::builder`].

use pallas_codec::utils::MaybeIndefArray;
use pallas_primitives::PlutusData;

use crate::agora::plutus_data::{
    as_array, as_bytes, as_constr, as_int, as_product, bytes, constr, int, product,
};
use crate::error::{DaoError, DaoResult};

/// Cardano credential — either a public-key hash or a script hash.
///
/// Mirrors `PlutusLedgerApi.V1.Credential.Credential`. Encoding:
///
/// - `PubKeyCredential pkh` → `Constr 0 [bytes pkh]`
/// - `ScriptCredential sh`  → `Constr 1 [bytes sh]`
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Credential {
    PubKey(Vec<u8>),
    Script(Vec<u8>),
}

impl Credential {
    pub fn to_plutus_data(&self) -> PlutusData {
        match self {
            Credential::PubKey(h) => constr(0, vec![bytes(h)]),
            Credential::Script(h) => constr(1, vec![bytes(h)]),
        }
    }

    pub fn from_plutus_data(pd: &PlutusData) -> DaoResult<Self> {
        let (idx, fields) = as_constr(pd)?;
        if fields.len() != 1 {
            return Err(DaoError::Datum(format!(
                "Credential expects 1 field, got {}",
                fields.len()
            )));
        }
        let h = as_bytes(&fields[0])?;
        match idx {
            0 => Ok(Credential::PubKey(h)),
            1 => Ok(Credential::Script(h)),
            other => Err(DaoError::Datum(format!(
                "Credential expects Constr 0 or 1, got {other}"
            ))),
        }
    }
}

/// What the stake was used for.
///
/// Per `Agora.Stake.ProposalAction` — `makeIsDataIndexed` order:
/// - `Created`             → `Constr 0 []`
/// - `Voted tag time`      → `Constr 1 [int tag, int posix_time]`
/// - `Cosigned`            → `Constr 2 []`
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProposalAction {
    Created,
    Voted { result_tag: i64, posix_time: i64 },
    Cosigned,
}

impl ProposalAction {
    pub fn to_plutus_data(&self) -> DaoResult<PlutusData> {
        Ok(match self {
            ProposalAction::Created => constr(0, vec![]),
            ProposalAction::Voted {
                result_tag,
                posix_time,
            } => constr(
                1,
                vec![int(*result_tag as i128)?, int(*posix_time as i128)?],
            ),
            ProposalAction::Cosigned => constr(2, vec![]),
        })
    }

    pub fn from_plutus_data(pd: &PlutusData) -> DaoResult<Self> {
        let (idx, fields) = as_constr(pd)?;
        Ok(match idx {
            0 => {
                if !fields.is_empty() {
                    return Err(DaoError::Datum(
                        "ProposalAction::Created expects 0 fields".into(),
                    ));
                }
                ProposalAction::Created
            }
            1 => {
                if fields.len() != 2 {
                    return Err(DaoError::Datum(format!(
                        "ProposalAction::Voted expects 2 fields, got {}",
                        fields.len()
                    )));
                }
                let result_tag = as_int(&fields[0])? as i64;
                let posix_time = as_int(&fields[1])? as i64;
                ProposalAction::Voted {
                    result_tag,
                    posix_time,
                }
            }
            2 => {
                if !fields.is_empty() {
                    return Err(DaoError::Datum(
                        "ProposalAction::Cosigned expects 0 fields".into(),
                    ));
                }
                ProposalAction::Cosigned
            }
            other => {
                return Err(DaoError::Datum(format!(
                    "ProposalAction expects Constr 0/1/2, got {other}"
                )))
            }
        })
    }
}

/// One row in `StakeDatum.lockedBy`.
///
/// `ProposalLock { proposalId :: ProposalId, action :: ProposalAction }`
/// → `Constr 0 [int proposal_id, action]` (ProductIsData encoding).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProposalLock {
    pub proposal_id: i64,
    pub action: ProposalAction,
}

impl ProposalLock {
    pub fn to_plutus_data(&self) -> DaoResult<PlutusData> {
        // ProductIsData → CBOR Array, NOT Constr 0.
        Ok(product(vec![
            int(self.proposal_id as i128)?,
            self.action.to_plutus_data()?,
        ]))
    }

    pub fn from_plutus_data(pd: &PlutusData) -> DaoResult<Self> {
        let fields = as_product(pd)?;
        if fields.len() != 2 {
            return Err(DaoError::Datum(format!(
                "ProposalLock expects Array [Int, ProposalAction], got {} fields",
                fields.len()
            )));
        }
        let proposal_id = as_int(&fields[0])? as i64;
        let action = ProposalAction::from_plutus_data(&fields[1])?;
        Ok(ProposalLock {
            proposal_id,
            action,
        })
    }
}

/// `StakeDatum` — the inline datum on a stake UTxO.
///
/// Encoding (ProductIsData → `Constr 0 [...]`):
///
/// `Constr 0 [int staked_amount, owner_credential, maybe_delegated_to, [proposal_locks...]]`
///
/// `Maybe Credential` encoding (Plutus `Maybe`):
/// - `Just c`  → `Constr 0 [c]`
/// - `Nothing` → `Constr 1 []`
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StakeDatum {
    /// Amount of governance token (TRP) locked. Voting weight.
    pub staked_amount: i64,
    /// Stake owner; only this credential may move/destroy this stake.
    pub owner: Credential,
    /// Optional: another credential allowed to vote with this stake.
    pub delegated_to: Option<Credential>,
    /// Active vote / cosign / create locks. Must be empty to deposit/withdraw.
    pub locked_by: Vec<ProposalLock>,
}

impl StakeDatum {
    pub fn to_plutus_data(&self) -> DaoResult<PlutusData> {
        // `Maybe Credential` is a sum type → Constr-encoded.
        // `Credential` itself is a sum type → Constr-encoded.
        // The outer StakeDatum is a record → ProductIsData (Array).
        let delegated_pd = match &self.delegated_to {
            Some(c) => constr(0, vec![c.to_plutus_data()]),
            None => constr(1, vec![]),
        };
        let locks_pd: Vec<PlutusData> = self
            .locked_by
            .iter()
            .map(|l| l.to_plutus_data())
            .collect::<DaoResult<Vec<_>>>()?;
        Ok(product(vec![
            int(self.staked_amount as i128)?,
            self.owner.to_plutus_data(),
            delegated_pd,
            PlutusData::Array(MaybeIndefArray::Indef(locks_pd)),
        ]))
    }

    pub fn from_plutus_data(pd: &PlutusData) -> DaoResult<Self> {
        let fields = as_product(pd)?;
        if fields.len() != 4 {
            return Err(DaoError::Datum(format!(
                "StakeDatum expects Array [Int, Credential, Maybe Credential, [ProposalLock]], \
                got {} fields",
                fields.len()
            )));
        }
        let staked_amount = as_int(&fields[0])? as i64;
        let owner = Credential::from_plutus_data(&fields[1])?;
        let delegated_to = {
            let (j, f) = as_constr(&fields[2])?;
            match (j, f.len()) {
                (0, 1) => Some(Credential::from_plutus_data(&f[0])?),
                (1, 0) => None,
                _ => return Err(DaoError::Datum(format!(
                    "Maybe<Credential> expects Constr 0[1] | 1[0], got Constr {j} with {} fields",
                    f.len()
                ))),
            }
        };
        let locked_by = as_array(&fields[3])?
            .iter()
            .map(ProposalLock::from_plutus_data)
            .collect::<DaoResult<Vec<_>>>()?;
        Ok(StakeDatum {
            staked_amount,
            owner,
            delegated_to,
            locked_by,
        })
    }
}

/// `StakeRedeemer` — `makeIsDataIndexed` order:
/// 0=DepositWithdraw 1=Destroy 2=PermitVote 3=RetractVotes
/// 4=DelegateTo 5=ClearDelegate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StakeRedeemer {
    /// Deposit (positive) or withdraw (negative) GT. Stake must be unlocked.
    DepositWithdraw(i64),
    /// Destroy the stake, returning all GT to the wallet. Must be unlocked.
    Destroy,
    /// Permit a vote to be added (used in conjunction with the Proposal-Vote
    /// path; this redeemer goes on the stake input).
    PermitVote,
    /// Retract previously-cast votes from finished or in-progress proposals.
    RetractVotes,
    /// Delegate this stake's voting power to another credential.
    DelegateTo(Credential),
    /// Clear an existing delegation.
    ClearDelegate,
}

impl StakeRedeemer {
    pub fn to_plutus_data(&self) -> DaoResult<PlutusData> {
        Ok(match self {
            StakeRedeemer::DepositWithdraw(n) => constr(0, vec![int(*n as i128)?]),
            StakeRedeemer::Destroy => constr(1, vec![]),
            StakeRedeemer::PermitVote => constr(2, vec![]),
            StakeRedeemer::RetractVotes => constr(3, vec![]),
            StakeRedeemer::DelegateTo(c) => constr(4, vec![c.to_plutus_data()]),
            StakeRedeemer::ClearDelegate => constr(5, vec![]),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pkh() -> Vec<u8> {
        hex::decode("84d08bace7a5f23591d80e91dccd43fa3ea55a8d974f208842b6f2f3").unwrap()
    }

    #[test]
    fn credential_round_trip() {
        let c = Credential::PubKey(pkh());
        let pd = c.to_plutus_data();
        assert_eq!(Credential::from_plutus_data(&pd).unwrap(), c);

        let s = Credential::Script(vec![0u8; 28]);
        let pd = s.to_plutus_data();
        assert_eq!(Credential::from_plutus_data(&pd).unwrap(), s);
    }

    #[test]
    fn proposal_action_round_trip() {
        for a in [
            ProposalAction::Created,
            ProposalAction::Voted {
                result_tag: 0,
                posix_time: 1_700_000_000_000,
            },
            ProposalAction::Cosigned,
        ] {
            let pd = a.to_plutus_data().unwrap();
            assert_eq!(ProposalAction::from_plutus_data(&pd).unwrap(), a);
        }
    }

    #[test]
    fn stake_datum_round_trip_no_locks() {
        let s = StakeDatum {
            staked_amount: 50,
            owner: Credential::PubKey(pkh()),
            delegated_to: None,
            locked_by: vec![],
        };
        let pd = s.to_plutus_data().unwrap();
        assert_eq!(StakeDatum::from_plutus_data(&pd).unwrap(), s);
    }

    #[test]
    fn stake_datum_round_trip_with_lock_and_delegation() {
        let s = StakeDatum {
            staked_amount: 100,
            owner: Credential::PubKey(pkh()),
            delegated_to: Some(Credential::PubKey(vec![0xaa; 28])),
            locked_by: vec![
                ProposalLock {
                    proposal_id: 1,
                    action: ProposalAction::Voted {
                        result_tag: 0,
                        posix_time: 1_700_000_000_000,
                    },
                },
                ProposalLock {
                    proposal_id: 2,
                    action: ProposalAction::Created,
                },
            ],
        };
        let pd = s.to_plutus_data().unwrap();
        assert_eq!(StakeDatum::from_plutus_data(&pd).unwrap(), s);
    }

    /// Decode Kayos's actual on-chain stake from Sulkta's stakes_addr.
    /// Anchors the StakeDatum type port to a real UTxO so a future
    /// encoding refactor can't silently break decode of existing stakes.
    ///
    /// Source: Koios `address_info` for stakes addr
    /// `addr1w8msu7psehjlcu5glzjgjtq53m4mk75c9d2p8hfjwyknmfqskkah8`,
    /// utxo `d5b73a9d1e0fc4cedaf25b1172d379ad36bc39ec8516005cd70b12f9b5bdaa2f#0`.
    /// Captured 2026-05-06.
    #[test]
    fn decodes_sulkta_live_kayos_stake() {
        use pallas_primitives::PlutusData;
        let cbor_hex =
            "9f1832d8799f581c84d08bace7a5f23591d80e91dccd43fa3ea55a8d974f208842b6f2f3ffd87a8080ff";
        let bytes = hex::decode(cbor_hex).unwrap();
        let pd: PlutusData = pallas_codec::minicbor::decode(&bytes).unwrap();
        let stake = StakeDatum::from_plutus_data(&pd).expect("decode Kayos stake");
        assert_eq!(stake.staked_amount, 50);
        assert!(matches!(
            &stake.owner,
            Credential::PubKey(h) if hex::encode(h) == "84d08bace7a5f23591d80e91dccd43fa3ea55a8d974f208842b6f2f3"
        ));
        assert!(stake.delegated_to.is_none());
        assert!(stake.locked_by.is_empty());

        // Round-trip via StakeDatum. Encode our decoded stake, decode
        // the result, assert the struct survives unchanged. We CAN'T
        // assert byte-exact CBOR because pallas-codec emits def-encoded
        // arrays while chain CBOR uses indef (`9f ... ff`) — both are
        // Plutus-structurally-equal so the validator's `==` accepts
        // either. The meaningful invariant is: round-trip preserves
        // every typed field, no silent drift across encode/decode.
        let re_encoded = pallas_codec::minicbor::to_vec(stake.to_plutus_data().unwrap()).unwrap();
        let re_pd: pallas_primitives::PlutusData =
            pallas_codec::minicbor::decode(&re_encoded).unwrap();
        let round_tripped = StakeDatum::from_plutus_data(&re_pd).expect("re-decode");
        assert_eq!(round_tripped, stake, "round-trip lost a field");
    }

    /// Same shape as `decodes_sulkta_live_kayos_stake` but for Cobb's
    /// stake (250 Terrapin). Two-witness regression — catches drift
    /// even if the Kayos test happens to flatten over a bug.
    #[test]
    fn decodes_sulkta_live_cobb_stake() {
        use pallas_primitives::PlutusData;
        let cbor_hex =
            "9f18fad8799f581cc5e3425f44c1909b6caab4d80d88aebe85f328bd209eeab03ca2bfdaffd87a8080ff";
        let bytes = hex::decode(cbor_hex).unwrap();
        let pd: PlutusData = pallas_codec::minicbor::decode(&bytes).unwrap();
        let stake = StakeDatum::from_plutus_data(&pd).expect("decode Cobb stake");
        assert_eq!(stake.staked_amount, 250);
        assert!(matches!(
            &stake.owner,
            Credential::PubKey(h) if hex::encode(h) == "c5e3425f44c1909b6caab4d80d88aebe85f328bd209eeab03ca2bfda"
        ));
        assert!(stake.delegated_to.is_none());
        assert!(stake.locked_by.is_empty());

        let re_encoded = pallas_codec::minicbor::to_vec(stake.to_plutus_data().unwrap()).unwrap();
        let re_pd: pallas_primitives::PlutusData =
            pallas_codec::minicbor::decode(&re_encoded).unwrap();
        let round_tripped = StakeDatum::from_plutus_data(&re_pd).expect("re-decode");
        assert_eq!(round_tripped, stake, "round-trip lost a field");
    }

    #[test]
    fn stake_redeemer_indices_match_make_is_data_indexed() {
        let cases = [
            (StakeRedeemer::DepositWithdraw(0), 0),
            (StakeRedeemer::Destroy, 1),
            (StakeRedeemer::PermitVote, 2),
            (StakeRedeemer::RetractVotes, 3),
            (
                StakeRedeemer::DelegateTo(Credential::PubKey(vec![0u8; 28])),
                4,
            ),
            (StakeRedeemer::ClearDelegate, 5),
        ];
        for (r, expected_idx) in cases {
            let pd = r.to_plutus_data().unwrap();
            let (idx, _) = as_constr(&pd).unwrap();
            assert_eq!(idx, expected_idx, "{:?}", r);
        }
    }
}
