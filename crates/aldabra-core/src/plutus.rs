//! Plutus script spend.
//!
//! Spend a UTXO locked at a Plutus script address by providing:
//! - the script CBOR (or a reference input that holds it — TODO)
//! - the redeemer (CBOR-encoded `PlutusData`)
//! - the datum (witness-attached, OR inline on the locked UTXO)
//! - execution units (memory + steps) — pre-computed for now;
//!   real budget estimation needs an evaluator (uplc / aiken). See
//!   [`DEFAULT_EX_UNITS`] for a generous placeholder.
//! - a collateral input (≥ 5 ADA) from the wallet's normal UTXOs;
//!   consumed if the script fails on-chain.
//!
//! ## Phase 4.1–4.3 scope
//!
//! Single Plutus input, single output, single collateral. Reference
//! inputs (4.2 expansion) and live ExUnits estimation (4.4) are
//! follow-ups. ExUnits today come from the caller.

use bech32::FromBase32;
use pallas_crypto::hash::Hash;
use pallas_txbuilder::{BuildConway, ExUnits, Input, Output, ScriptKind, StagingTransaction};

use crate::sign::add_witness;
use crate::tx::InputUtxo;
use crate::{Network, PaymentKey, ProtocolParams, WalletError};

/// Generous default `ExUnits` budget — wide enough to validate any
/// "trivial" Plutus validator (`always_succeeds`, simple equality
/// checks). Real validators will need a tuned budget; pass explicit
/// values to [`build_signed_plutus_spend`] when the validator's
/// budget is known.
pub const DEFAULT_EX_UNITS: PlutusExUnits = PlutusExUnits {
    mem: 14_000_000,
    steps: 10_000_000_000,
};

/// Mirror of `pallas_txbuilder::ExUnits` so the public API doesn't
/// drag pallas types into the caller's namespace.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PlutusExUnits {
    pub mem: u64,
    pub steps: u64,
}

impl From<PlutusExUnits> for ExUnits {
    fn from(p: PlutusExUnits) -> Self {
        ExUnits {
            mem: p.mem,
            steps: p.steps,
        }
    }
}

/// Plutus script language.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlutusVersion {
    V1,
    V2,
    V3,
}

impl PlutusVersion {
    fn to_script_kind(self) -> ScriptKind {
        match self {
            Self::V1 => ScriptKind::PlutusV1,
            Self::V2 => ScriptKind::PlutusV2,
            Self::V3 => ScriptKind::PlutusV3,
        }
    }
}

/// Minimum collateral lovelace per the Conway-era protocol params
/// (5 ADA — collateral pays 150% of fee on script failure, but the
/// UTXO itself must hold ≥ 5 ADA for chain rules).
pub const MIN_COLLATERAL_LOVELACE: u64 = 5_000_000;

fn parse_address(bech32: &str) -> Result<pallas_addresses::Address, WalletError> {
    pallas_addresses::Address::from_bech32(bech32).map_err(|e| WalletError::Address(e.to_string()))
}

fn parse_tx_hash(hex_str: &str) -> Result<Hash<32>, WalletError> {
    if hex_str.len() != 64 {
        return Err(WalletError::Derivation(format!(
            "expected 64-char hex tx_hash, got {}",
            hex_str.len()
        )));
    }
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = u8::from_str_radix(&hex_str[i * 2..i * 2 + 2], 16)
            .map_err(|_| WalletError::Derivation(format!("invalid hex in tx_hash: {hex_str}")))?;
    }
    Ok(Hash::<32>::new(out))
}

fn network_id_for(network: Network) -> u8 {
    match network {
        Network::Mainnet => 1,
        Network::Preview | Network::Preprod => 0,
    }
}

/// Specifies the UTXO at the Plutus script address that we're spending.
#[derive(Debug, Clone)]
pub struct PlutusInput {
    pub tx_hash_hex: String,
    pub output_index: u32,
    /// Lovelace held at this UTXO — needed for fee/balance math.
    pub lovelace: u64,
}

/// Build + sign a Plutus script spend.
///
/// Picks the largest wallet UTXO with ≥ 5 ADA as collateral (rejects
/// if no UTXO qualifies). Sends `payout_lovelace` to `payout_address`
/// and routes the rest (locked UTXO leftover + collateral fee
/// adjustments) to the wallet's change address.
#[allow(clippy::too_many_arguments)]
pub fn build_signed_plutus_spend(
    payment_key: &PaymentKey,
    network: Network,
    locked: &PlutusInput,
    script_version: PlutusVersion,
    script_cbor: &[u8],
    redeemer_cbor: &[u8],
    // `Some(datum_cbor)` if the locked UTXO uses a witness datum,
    // `None` if the datum is inline on the locked UTXO.
    witness_datum_cbor: Option<&[u8]>,
    available_utxos: &[InputUtxo],
    change_address_bech32: &str,
    payout_address_bech32: &str,
    payout_lovelace: u64,
    ex_units: PlutusExUnits,
    params: &ProtocolParams,
) -> Result<Vec<u8>, WalletError> {
    let change_addr = parse_address(change_address_bech32)?;
    let payout_addr = parse_address(payout_address_bech32)?;
    let network_id = network_id_for(network);

    // PLUTUS-2 audit fix: collateral MUST be ADA-only (chain rejects
    // collateral inputs that carry native assets).
    let mut ada_only: Vec<InputUtxo> = available_utxos
        .iter()
        .filter(|u| u.assets.is_empty())
        .cloned()
        .collect();
    ada_only.sort_by_key(|u| std::cmp::Reverse(u.lovelace));

    // AUDIT4-2 fix: pick the SMALLEST ADA-only UTXO that still
    // qualifies for collateral (≥ 5 ADA), so the LARGEST stays
    // available for funding the spend. Previously we did the
    // inverse — collateral got the biggest utxo, funding got
    // whatever scrap was next, and a typical wallet (one big
    // change utxo + a tiny self-send leftover) couldn't cover
    // payout + fee + min_utxo even with billions of lovelace
    // sitting in the change. Surfaced 2026-05-04 audit-4 phase F2.
    //
    // Collateral is NEVER consumed on the happy path — it's only
    // seized if the script fails — so its size beyond the 5-ADA
    // floor is wasted budget. Funding, by contrast, must cover
    // (payout + fee + change_min_utxo), so we want it big.
    let collateral = ada_only
        .iter()
        .rev()
        .find(|u| u.lovelace >= MIN_COLLATERAL_LOVELACE)
        .ok_or_else(|| {
            WalletError::Derivation(format!(
                "no ADA-only wallet UTXO ≥ {} lovelace available for collateral",
                MIN_COLLATERAL_LOVELACE
            ))
        })?
        .clone();

    // PLUTUS-1 audit fix: collateral is NOT consumed on the happy
    // path — it's only seized if the script fails. So we need a
    // SEPARATE regular input to fund payout + fee + change.
    //
    // Pick the LARGEST ADA-only UTXO that's not the collateral —
    // funding has to cover payout + script-execution fee + change
    // min_utxo, which can run several ADA at default budgets.
    let funding = ada_only
        .iter()
        .find(|u| {
            !(u.tx_hash_hex == collateral.tx_hash_hex && u.output_index == collateral.output_index)
        })
        .cloned()
        .ok_or_else(|| {
            WalletError::Derivation(
                "need a SECOND ADA-only wallet UTXO to fund the spend (separate from collateral). \
                 split a UTXO first or top up the wallet."
                    .into(),
            )
        })?;

    // Regular inputs (consumed on happy path): locked + funding.
    // Collateral is held off-line and only consumed on script failure.
    let total_in = locked.lovelace.saturating_add(funding.lovelace);

    // PLUTUS-3 audit fix: Plutus tx fee = size_fee + ExUnits_fee.
    // ExUnits dominates for typical scripts (~1.5 ADA at default budget).
    let ex_fee = params.ex_units_fee(ex_units.mem, ex_units.steps);
    let fee_pass1 = 1_000_000u64.saturating_add(ex_fee);
    let need = payout_lovelace
        .checked_add(fee_pass1)
        .and_then(|x| x.checked_add(params.min_utxo_lovelace))
        .ok_or_else(|| WalletError::Derivation("amount overflow".into()))?;
    if total_in < need {
        return Err(WalletError::Derivation(format!(
            "insufficient lovelace for plutus spend: have {total_in} (locked+funding), need {need}"
        )));
    }

    let locked_input = Input::new(
        parse_tx_hash(&locked.tx_hash_hex)?,
        locked.output_index as u64,
    );
    let funding_input = Input::new(
        parse_tx_hash(&funding.tx_hash_hex)?,
        funding.output_index as u64,
    );
    let collateral_input = Input::new(
        parse_tx_hash(&collateral.tx_hash_hex)?,
        collateral.output_index as u64,
    );

    let build_with_fee =
        |fee: u64, change_lovelace: u64| -> Result<StagingTransaction, WalletError> {
            let mut staging = StagingTransaction::new();
            // PLUTUS-1: locked + funding as regular inputs (both consumed
            // on happy path); collateral as collateral_input only.
            staging = staging.input(locked_input.clone());
            staging = staging.input(funding_input.clone());
            staging = staging.collateral_input(collateral_input.clone());
            staging = staging.output(Output::new(payout_addr.clone(), payout_lovelace));
            if change_lovelace > 0 {
                staging = staging.output(Output::new(change_addr.clone(), change_lovelace));
            }
            staging = staging
                .script(script_version.to_script_kind(), script_cbor.to_vec())
                .add_spend_redeemer(
                    locked_input.clone(),
                    redeemer_cbor.to_vec(),
                    Some(ex_units.into()),
                )
                .fee(fee)
                .network_id(network_id);
            if let Some(d) = witness_datum_cbor {
                staging = staging.datum(d.to_vec());
            }
            // PLUTUS-4 audit fix: pallas-txbuilder only computes
            // script_data_hash if language_view is set. Without it, the
            // body's hash is None and the chain rejects with
            // PPViewHashesDontMatch. PlutusV3 path requires a V3 cost
            // model — caller-supplied via ProtocolParams.
            if let Some(cost_model) = params.plutus_v3_cost_model.as_deref() {
                if matches!(script_version, PlutusVersion::V3) {
                    staging =
                        staging.language_view(script_version.to_script_kind(), cost_model.to_vec());
                }
            }
            Ok(staging)
        };

    // Pass 1 — placeholder fee, measure unsigned size.
    let change_pass1 = total_in
        .checked_sub(payout_lovelace.saturating_add(fee_pass1))
        .ok_or_else(|| {
            WalletError::Derivation("pass1: insufficient lovelace for plutus spend".into())
        })?;
    let staging1 = build_with_fee(fee_pass1, change_pass1)?;
    let unsigned = staging1
        .build_conway_raw()
        .map_err(|e| WalletError::Derivation(format!("conway build (pass1): {e}")))?
        .tx_bytes
        .0;
    // 128 bytes overhead for the single VKey witness we'll add.
    let est_signed = (unsigned.len() as u64) + 128;
    // size fee + ExUnits fee.
    let size_fee = params.min_fee_for_size(est_signed);
    let real_fee = size_fee.saturating_add(ex_fee);

    let final_change = total_in
        .checked_sub(payout_lovelace.saturating_add(real_fee))
        .ok_or_else(|| {
            WalletError::Derivation(format!(
                "insufficient funds for fee: total_in={total_in} payout={payout_lovelace} fee={real_fee} (size={size_fee} + ex={ex_fee})"
            ))
        })?;
    if final_change < params.min_utxo_lovelace {
        return Err(WalletError::Derivation(format!(
            "change after payout+fee ({final_change}) below min utxo. top up.",
        )));
    }

    let staging2 = build_with_fee(real_fee, final_change)?;
    let built = staging2
        .build_conway_raw()
        .map_err(|e| WalletError::Derivation(format!("conway build (final): {e}")))?;

    add_witness(payment_key, &built.tx_bytes.0)
}

/// Sanity helper for callers that want to validate a script bech32
/// (e.g. `addr1z...` or `addr_test1z...`) before constructing a spend.
pub fn looks_like_script_address(addr_bech32: &str) -> bool {
    bech32::decode(addr_bech32)
        .ok()
        .and_then(|(_, data, _)| Vec::<u8>::from_base32(&data).ok())
        .map(|bytes| {
            // First byte's high nibble is the address type. Type 0001
            // is a script-payment + key-delegation address; types 2,
            // 3, 5, 7 also have script payment parts. Matches header
            // bits where bit 4 = 1 for script payment.
            bytes
                .first()
                .map(|b| (b >> 4) & 0b0001 != 0)
                .unwrap_or(false)
        })
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Mnemonic;

    const ABANDON_ART: &str = concat!(
        "abandon abandon abandon abandon abandon abandon ",
        "abandon abandon abandon abandon abandon abandon ",
        "abandon abandon abandon abandon abandon abandon ",
        "abandon abandon abandon abandon abandon art",
    );

    fn payment_from_canonical() -> PaymentKey {
        let root = Mnemonic::from_phrase(ABANDON_ART)
            .unwrap()
            .into_root_key()
            .unwrap();
        crate::derive::derive_payment_key(&root, 0, 0)
    }

    fn change_address(network: Network) -> String {
        let root = Mnemonic::from_phrase(ABANDON_ART)
            .unwrap()
            .into_root_key()
            .unwrap();
        crate::derive_base_address(&root, network, 0, 0).unwrap()
    }

    fn payout_address() -> String {
        let root = Mnemonic::from_phrase(ABANDON_ART)
            .unwrap()
            .into_root_key()
            .unwrap();
        crate::derive_base_address(&root, Network::Preprod, 0, 1).unwrap()
    }

    /// Trivial Plutus V3 "always succeeds" script CBOR. It's just a
    /// constant `True` term in untyped Plutus Core, encoded
    /// minimally. For tests we don't need it to actually validate
    /// anything; we just need tx-build to accept it.
    const ALWAYS_TRUE_PLUTUS_V3_CBOR: [u8; 6] = [
        0x46, // bytes(6)
        0x01, 0x00, 0x00, 0x32, 0x22, // arbitrary placeholder
    ];

    /// Minimal Plutus Data redeemer: `Constr 0 []` (unit). CBOR is
    /// `0xd87980` (tag 121, empty array). 3 bytes.
    const UNIT_REDEEMER_CBOR: [u8; 3] = [0xd8, 0x79, 0x80];

    #[test]
    #[allow(clippy::assertions_on_constants)]
    fn ex_units_default_is_generous() {
        // Tautological today (DEFAULT_EX_UNITS is a const), but the
        // intent is to guard against a future shrink that would make
        // trivial validators fail to validate. Keep the check.
        assert!(DEFAULT_EX_UNITS.mem >= 1_000_000);
        assert!(DEFAULT_EX_UNITS.steps >= 100_000_000);
    }

    #[test]
    fn ex_units_fee_matches_known_values() {
        // PLUTUS-3 audit fix: fee for default budget should be ~1.5 ADA.
        let p = ProtocolParams::default();
        let fee = p.ex_units_fee(DEFAULT_EX_UNITS.mem, DEFAULT_EX_UNITS.steps);
        // 14M mem * 0.0577 + 10B steps * 7.21e-5
        // = 807_800 + 721_000 = 1_528_800 lovelace
        // ceil-rounding may bump by 1.
        assert!(
            (1_528_800..=1_528_802).contains(&fee),
            "fee {} not in expected range ~1.529 ADA",
            fee
        );
    }

    #[test]
    fn rejects_when_no_funding_input_separate_from_collateral() {
        let payment = payment_from_canonical();
        let change = change_address(Network::Preprod);
        let payout = payout_address();
        let locked = PlutusInput {
            tx_hash_hex: "deadbeef".repeat(8),
            output_index: 0,
            lovelace: 50_000_000,
        };
        // Only ONE wallet UTXO — collateral pick consumes it; no
        // separate funding UTXO available. PLUTUS-1 fix should
        // reject with a clear error rather than building a tx that
        // chain rejects.
        let utxos = vec![InputUtxo {
            tx_hash_hex: "cafebabe".repeat(8),
            output_index: 0,
            lovelace: 100_000_000,
            assets: Default::default(),
        }];
        let err = build_signed_plutus_spend(
            &payment,
            Network::Preprod,
            &locked,
            PlutusVersion::V3,
            &ALWAYS_TRUE_PLUTUS_V3_CBOR,
            &UNIT_REDEEMER_CBOR,
            None,
            &utxos,
            &change,
            &payout,
            10_000_000,
            DEFAULT_EX_UNITS,
            &ProtocolParams::default(),
        )
        .expect_err("expected a 'need second utxo' error");
        match err {
            WalletError::Derivation(m) => assert!(m.contains("SECOND")),
            other => panic!("expected Derivation, got {other:?}"),
        }
    }

    #[test]
    fn rejects_when_collateral_candidate_has_assets() {
        let payment = payment_from_canonical();
        let change = change_address(Network::Preprod);
        let payout = payout_address();
        let locked = PlutusInput {
            tx_hash_hex: "deadbeef".repeat(8),
            output_index: 0,
            lovelace: 50_000_000,
        };
        // Largest UTXO has assets — must NOT be picked as collateral.
        // No ADA-only UTXO ≥ 5 ADA → rejected.
        let mut with_assets = InputUtxo {
            tx_hash_hex: "cafebabe".repeat(8),
            output_index: 0,
            lovelace: 100_000_000,
            assets: Default::default(),
        };
        with_assets.assets.insert("ee".repeat(28) + "deadbeef", 1);
        let utxos = vec![with_assets];
        let err = build_signed_plutus_spend(
            &payment,
            Network::Preprod,
            &locked,
            PlutusVersion::V3,
            &ALWAYS_TRUE_PLUTUS_V3_CBOR,
            &UNIT_REDEEMER_CBOR,
            None,
            &utxos,
            &change,
            &payout,
            10_000_000,
            DEFAULT_EX_UNITS,
            &ProtocolParams::default(),
        )
        .expect_err("expected ADA-only collateral error");
        match err {
            WalletError::Derivation(m) => {
                assert!(
                    m.contains("ADA-only") || m.contains("collateral"),
                    "expected ADA-only / collateral message, got: {m}"
                )
            }
            other => panic!("expected Derivation, got {other:?}"),
        }
    }

    #[test]
    fn build_signed_plutus_spend_produces_cbor() {
        let payment = payment_from_canonical();
        let change = change_address(Network::Preprod);
        let payout = payout_address();

        let locked = PlutusInput {
            tx_hash_hex: "deadbeef".repeat(8),
            output_index: 0,
            lovelace: 50_000_000,
        };
        // PLUTUS-1+2 audit fix: spend path needs TWO ADA-only wallet
        // UTXOs — one for collateral, one for funding.
        let utxos = vec![
            InputUtxo {
                tx_hash_hex: "cafebabe".repeat(8),
                output_index: 0,
                lovelace: 100_000_000,
                assets: Default::default(),
            },
            InputUtxo {
                tx_hash_hex: "feedface".repeat(8),
                output_index: 0,
                lovelace: 50_000_000,
                assets: Default::default(),
            },
        ];

        let cbor = build_signed_plutus_spend(
            &payment,
            Network::Preprod,
            &locked,
            PlutusVersion::V3,
            &ALWAYS_TRUE_PLUTUS_V3_CBOR,
            &UNIT_REDEEMER_CBOR,
            None,
            &utxos,
            &change,
            &payout,
            10_000_000,
            DEFAULT_EX_UNITS,
            &ProtocolParams::default(),
        )
        .expect("plutus spend builds + signs");
        assert!(cbor.len() > 200);

        use pallas_primitives::Fragment;
        let tx = pallas_primitives::conway::Tx::decode_fragment(&cbor)
            .expect("decode plutus spend cbor");
        // Inputs include the locked UTXO + collateral.
        assert!(!tx.transaction_body.inputs.to_vec().is_empty());
        // Witness set should hold our PlutusV3 script + redeemer.
        let witness = tx.transaction_witness_set;
        assert!(
            witness.plutus_v3_script.is_some(),
            "plutus v3 script witness present"
        );
        assert!(witness.redeemer.is_some(), "redeemer witness present");
    }

    /// AUDIT4-2 regression. A wallet with one tiny qualifying UTXO
    /// alongside one huge UTXO must pick the tiny one for collateral
    /// and the huge one for funding (not the inverse). Pre-fix, the
    /// huge UTXO became collateral and funding fell back to the
    /// tiny 5-ADA scrap, too small to cover payout, script-exec
    /// fee, and change min_utxo. Surfaced 2026-05-04 audit-4 phase F2.
    #[test]
    fn picks_smallest_qualifying_collateral_largest_funding() {
        let payment = payment_from_canonical();
        let change = change_address(Network::Preprod);
        let payout = payout_address();
        let locked = PlutusInput {
            tx_hash_hex: "deadbeef".repeat(8),
            output_index: 0,
            lovelace: 6_000_000,
        };
        // Two utxos: one barely-qualifying-for-collateral (5 ADA),
        // one huge (1000 ADA). Pre-fix would put the 1000 ADA into
        // collateral and the 5 ADA into funding — too small to
        // cover a 4 ADA payout + ~3 ADA fee+min_utxo. Post-fix,
        // collateral=5 ADA, funding=1000 ADA, builds cleanly.
        let utxos = vec![
            InputUtxo {
                tx_hash_hex: "aaaa".repeat(16),
                output_index: 0,
                lovelace: 1_000_000_000, // 1000 ADA
                assets: Default::default(),
            },
            InputUtxo {
                tx_hash_hex: "bbbb".repeat(16),
                output_index: 0,
                lovelace: 5_000_000, // exactly the floor
                assets: Default::default(),
            },
        ];

        let cbor = build_signed_plutus_spend(
            &payment,
            Network::Preprod,
            &locked,
            PlutusVersion::V3,
            &ALWAYS_TRUE_PLUTUS_V3_CBOR,
            &UNIT_REDEEMER_CBOR,
            None,
            &utxos,
            &change,
            &payout,
            4_000_000,
            DEFAULT_EX_UNITS,
            &ProtocolParams::default(),
        )
        .expect("post-fix plutus spend builds with mixed-size utxos");
        assert!(cbor.len() > 200);
    }

    #[test]
    fn build_signed_plutus_spend_rejects_no_collateral() {
        let payment = payment_from_canonical();
        let change = change_address(Network::Preprod);
        let payout = payout_address();
        let locked = PlutusInput {
            tx_hash_hex: "deadbeef".repeat(8),
            output_index: 0,
            lovelace: 50_000_000,
        };
        // No wallet UTXO ≥ 5 ADA.
        let utxos = vec![
            InputUtxo {
                tx_hash_hex: "cafebabe".repeat(8),
                output_index: 0,
                lovelace: 1_000_000,
                assets: Default::default(),
            },
            InputUtxo {
                tx_hash_hex: "feedface".repeat(8),
                output_index: 0,
                lovelace: 1_000_000,
                assets: Default::default(),
            },
        ];
        let err = build_signed_plutus_spend(
            &payment,
            Network::Preprod,
            &locked,
            PlutusVersion::V3,
            &ALWAYS_TRUE_PLUTUS_V3_CBOR,
            &UNIT_REDEEMER_CBOR,
            None,
            &utxos,
            &change,
            &payout,
            10_000_000,
            DEFAULT_EX_UNITS,
            &ProtocolParams::default(),
        )
        .expect_err("expected no-collateral error");
        match err {
            WalletError::Derivation(m) => assert!(m.contains("collateral")),
            other => panic!("expected Derivation, got {other:?}"),
        }
    }

    #[test]
    fn looks_like_script_address_detects_payment_kind() {
        // A regular base address — not a script address.
        let regular = change_address(Network::Mainnet);
        assert!(!looks_like_script_address(&regular));
    }
}
