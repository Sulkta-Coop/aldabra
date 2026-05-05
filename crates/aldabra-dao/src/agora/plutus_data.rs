//! Shared PlutusData helpers for Agora type ports.
//!
//! Plutus's `Constr` tag encoding rule (CDDL):
//!
//! - For constructor index `i` ∈ `[0, 6]`: tag = `121 + i`, `any_constructor = None`.
//! - For `i` ∈ `[7, 127]`:                  tag = `1280 + (i - 7)`, `any_constructor = None`.
//! - For `i` >= 128:                        tag = `102`, `any_constructor = Some(i)`.
//!
//! All Agora sum types we care about have ≤ 4 variants, so we always
//! land in the first branch. We still implement the general form for
//! correctness — the cost is zero (one match arm).

use pallas_codec::utils::MaybeIndefArray;
use pallas_primitives::{BigInt, BoundedBytes, Constr, PlutusData};

use crate::error::{DaoError, DaoResult};

/// Build a `Constr i [fields...]` PlutusData with the right tag rule.
///
/// Returns the PlutusData ready to drop into a parent structure.
pub fn constr(index: u64, fields: Vec<PlutusData>) -> PlutusData {
    let (tag, any_constructor) = if index <= 6 {
        (121 + index, None)
    } else if index <= 127 {
        (1280 + (index - 7), None)
    } else {
        (102, Some(index))
    };
    PlutusData::Constr(Constr {
        tag,
        any_constructor,
        fields: MaybeIndefArray::Def(fields),
    })
}

/// Encode a Plutarch `ProductIsData` record — a CBOR Array, NOT a `Constr 0`.
///
/// **Important:** Plutarch optimizes record encodings via the `ProductIsData`
/// pattern, which serializes as a plain CBOR list of fields rather than the
/// generic-derived `Constr 0 [...]`. Verified against the live Sulkta
/// GovernorDatum UTxO 2026-05-05: outer wire bytes start `9f9f...` (indefinite
/// array of indefinite arrays) — i.e. arrays, not the `d8 79` Constr-121 tag.
///
/// We emit indefinite-length arrays to match Plutarch's wire output. Both
/// definite and indefinite are accepted on decode (see [`as_array`]).
///
/// All Agora product datums use this encoding:
///   - StakeDatum, ProposalLock
///   - ProposalDatum, ProposalThresholds, ProposalTimingConfig
///   - GovernorDatum
///
/// Sum-type variants (Credential, ProposalAction, redeemers, ProposalStatus)
/// keep [`constr`] encoding — their derives are `makeIsDataIndexed` or
/// `EnumIsData`, both of which produce `Constr i [...]`.
pub fn product(fields: Vec<PlutusData>) -> PlutusData {
    PlutusData::Array(MaybeIndefArray::Indef(fields))
}

/// Decode a `ProductIsData` record back into its field list. Alias for
/// [`as_array`]; the separate name documents intent at call sites.
pub fn as_product(pd: &PlutusData) -> DaoResult<&Vec<PlutusData>> {
    as_array(pd)
}

/// Encode a non-negative integer as PlutusData::BigInt.
///
/// Agora uses `Integer` everywhere, but in practice all our numbers
/// (lovelace, token quantity, POSIX millis) fit well inside i128. If
/// a future field exceeds that we can swap to `BigInt::BigUInt` —
/// none currently do.
pub fn int(n: i128) -> DaoResult<PlutusData> {
    let i = i64::try_from(n).map_err(|_| {
        DaoError::Datum(format!("integer {n} exceeds i64 — needs BigInt::Big{{U,N}}Int impl"))
    })?;
    Ok(PlutusData::BigInt(BigInt::Int(i.into())))
}

/// Encode a byte string as PlutusData::BoundedBytes.
pub fn bytes(bs: &[u8]) -> PlutusData {
    PlutusData::BoundedBytes(BoundedBytes::from(bs.to_vec()))
}

// ---------- decode helpers --------------------------------------------------

/// Inspect a PlutusData::Constr. Returns (constructor_index, fields).
pub fn as_constr(pd: &PlutusData) -> DaoResult<(u64, &Vec<PlutusData>)> {
    match pd {
        PlutusData::Constr(c) => {
            let idx = if let Some(i) = c.any_constructor {
                i
            } else if (121..=127).contains(&c.tag) {
                c.tag - 121
            } else if (1280..=1400).contains(&c.tag) {
                c.tag - 1280 + 7
            } else {
                return Err(DaoError::Datum(format!(
                    "unknown Constr tag {} (no any_constructor)",
                    c.tag
                )));
            };
            let (MaybeIndefArray::Def(ref fields) | MaybeIndefArray::Indef(ref fields)) =
                c.fields;
            Ok((idx, fields))
        }
        other => Err(DaoError::Datum(format!(
            "expected Constr, got {other:?}"
        ))),
    }
}

/// Decode a PlutusData integer into i128.
pub fn as_int(pd: &PlutusData) -> DaoResult<i128> {
    match pd {
        PlutusData::BigInt(BigInt::Int(i)) => {
            // pallas's BigInt::Int wraps a `minicbor::data::Int`. Convert via
            // i128 (Int → i128 is total since CBOR spec encodes [-2^64, 2^64-1]
            // — minicbor's Int can't exceed i128's range).
            Ok(i128::from(*i))
        }
        PlutusData::BigInt(BigInt::BigUInt(b)) => {
            let bs = b.as_slice();
            if bs.len() > 16 {
                return Err(DaoError::Datum("BigUInt exceeds 128 bits".into()));
            }
            let mut buf = [0u8; 16];
            buf[16 - bs.len()..].copy_from_slice(bs);
            Ok(i128::from_be_bytes(buf).max(0))
        }
        PlutusData::BigInt(BigInt::BigNInt(b)) => {
            let bs = b.as_slice();
            if bs.len() > 16 {
                return Err(DaoError::Datum("BigNInt exceeds 128 bits".into()));
            }
            let mut buf = [0u8; 16];
            buf[16 - bs.len()..].copy_from_slice(bs);
            // Plutus BigNInt is "negative of (n+1)" per CBOR convention.
            let n = i128::from_be_bytes(buf);
            Ok(-n - 1)
        }
        other => Err(DaoError::Datum(format!(
            "expected BigInt, got {other:?}"
        ))),
    }
}

/// Decode a PlutusData::BoundedBytes into a Vec<u8>.
pub fn as_bytes(pd: &PlutusData) -> DaoResult<Vec<u8>> {
    match pd {
        PlutusData::BoundedBytes(b) => {
            // `BoundedBytes` impls `AsRef<Vec<u8>>` AND `AsRef<[u8]>`, so we
            // pin the slice variant explicitly to disambiguate.
            let bs: &[u8] = b.as_ref();
            Ok(bs.to_vec())
        }
        other => Err(DaoError::Datum(format!(
            "expected BoundedBytes, got {other:?}"
        ))),
    }
}

/// Decode a PlutusData::Array (works for both Def and Indef encodings).
pub fn as_array(pd: &PlutusData) -> DaoResult<&Vec<PlutusData>> {
    match pd {
        PlutusData::Array(MaybeIndefArray::Def(v)) | PlutusData::Array(MaybeIndefArray::Indef(v)) => {
            Ok(v)
        }
        other => Err(DaoError::Datum(format!(
            "expected Array, got {other:?}"
        ))),
    }
}

/// Decode a PlutusData::Map into a vector of (key, value) refs, preserving order.
pub fn as_map(pd: &PlutusData) -> DaoResult<Vec<(&PlutusData, &PlutusData)>> {
    match pd {
        PlutusData::Map(kvp) => Ok(kvp.iter().map(|(k, v)| (k, v)).collect()),
        other => Err(DaoError::Datum(format!(
            "expected Map, got {other:?}"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn constr_low_index_uses_121_plus_i() {
        let pd = constr(0, vec![]);
        if let PlutusData::Constr(c) = pd {
            assert_eq!(c.tag, 121);
            assert!(c.any_constructor.is_none());
        } else {
            panic!("expected Constr");
        }
    }

    #[test]
    fn constr_index_6_is_127() {
        let pd = constr(6, vec![]);
        if let PlutusData::Constr(c) = pd {
            assert_eq!(c.tag, 127);
        } else {
            panic!();
        }
    }

    #[test]
    fn constr_index_7_uses_1280_path() {
        let pd = constr(7, vec![]);
        if let PlutusData::Constr(c) = pd {
            assert_eq!(c.tag, 1280);
        } else {
            panic!();
        }
    }

    #[test]
    fn round_trip_constr_index() {
        for i in [0u64, 1, 5, 6, 7, 8, 100, 127] {
            let pd = constr(i, vec![]);
            let (decoded, _fields) = as_constr(&pd).unwrap();
            assert_eq!(decoded, i, "round-trip Constr index {i}");
        }
    }

    #[test]
    fn round_trip_int() {
        for n in [0i128, 1, -1, 100, -100, i64::MAX as i128, i64::MIN as i128] {
            let pd = int(n).unwrap();
            assert_eq!(as_int(&pd).unwrap(), n, "round-trip int {n}");
        }
    }

    #[test]
    fn round_trip_bytes() {
        let bs: &[u8] = &[0xde, 0xad, 0xbe, 0xef];
        let pd = bytes(bs);
        assert_eq!(as_bytes(&pd).unwrap(), bs);
    }
}
