//! Decode + summarize a Conway-era tx CBOR for human review.
//!
//! Used by `wallet.tx_summary` (Phase 4 / audit HIGH-2 fix). Before
//! a caller hands a pre-built CBOR to `wallet.sign_partial` or
//! `wallet.submit_signed_tx`, they should pull a summary through here
//! and review what the tx actually does — what's being spent, where
//! funds are going, what's being minted, what certs are present.
//!
//! No I/O. Pure decode → typed summary. Caller serializes to JSON.

use pallas_primitives::conway::{
    Certificate, PseudoTransactionOutput, StakeCredential, TransactionOutput, Tx, Value,
};
use pallas_primitives::Fragment;
use pallas_traverse::ComputeHash;
use serde::Serialize;

use crate::WalletError;

/// Top-level summary of a Conway-era transaction.
#[derive(Debug, Clone, Serialize)]
pub struct TxSummary {
    /// Body hash (matches what witnesses sign). 64-char hex.
    pub tx_hash: String,
    /// Number of inputs being consumed.
    pub num_inputs: usize,
    /// One entry per output, in tx order.
    pub outputs: Vec<OutputSummary>,
    /// Fee in lovelace.
    pub fee_lovelace: u64,
    /// 0 = testnet header byte, 1 = mainnet header byte. None means
    /// the field wasn't set (rare in practice).
    pub network_id: Option<u8>,
    /// `valid_from_slot` if set (tx invalid before this slot).
    pub valid_from_slot: Option<u64>,
    /// `invalid_from_slot` if set (tx invalid at-or-after this slot).
    pub invalid_from_slot: Option<u64>,
    /// Certificates in the tx body. Common: stake registration,
    /// stake delegation, DRep ops.
    pub certificates: Vec<CertificateSummary>,
    /// Mint actions. Positive amounts mint, negative amounts burn.
    pub mint: Vec<MintEntry>,
    /// Number of `VKeyWitness` entries currently in the witness set.
    /// 0 = unsigned. Each call to `wallet.sign_partial` adds one.
    pub vkey_witness_count: usize,
    /// Whether the tx body declares an `auxiliary_data_hash`. If true,
    /// `auxiliary_data_present` says whether the actual aux data
    /// rides along (a hash without data is malformed).
    pub auxiliary_data_hash_set: bool,
    pub auxiliary_data_present: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct OutputSummary {
    /// Hex of the raw address bytes — caller can decode bech32 if they
    /// want a friendlier render. Avoids embedding pallas-addresses
    /// here.
    pub address_hex: String,
    pub lovelace: u64,
    /// Native assets riding with this output. Empty for ADA-only.
    pub assets: Vec<AssetEntry>,
    /// True if the output carries an inline datum (Plutus / CIP-68).
    pub has_inline_datum: bool,
    /// True if the output declares a reference script.
    pub has_reference_script: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct AssetEntry {
    pub policy_id_hex: String,
    pub asset_name_hex: String,
    pub quantity: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct MintEntry {
    pub policy_id_hex: String,
    pub asset_name_hex: String,
    /// Negative for burn.
    pub quantity: i64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CertificateSummary {
    StakeRegistration {
        credential_hex: String,
    },
    StakeDeregistration {
        credential_hex: String,
    },
    StakeDelegation {
        credential_hex: String,
        pool_id_hex: String,
    },
    /// Catch-all for cert types we haven't surfaced explicitly yet
    /// (pool registration, DRep ops, Voltaire-era combos).
    Other {
        debug: String,
    },
}

fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{:02x}", b));
    }
    s
}

fn credential_hex(c: &StakeCredential) -> String {
    match c {
        StakeCredential::AddrKeyhash(h) => hex(h.as_ref()),
        StakeCredential::ScriptHash(h) => hex(h.as_ref()),
    }
}

fn cert_summary(c: &Certificate) -> CertificateSummary {
    match c {
        Certificate::StakeRegistration(cred) => CertificateSummary::StakeRegistration {
            credential_hex: credential_hex(cred),
        },
        Certificate::StakeDeregistration(cred) => CertificateSummary::StakeDeregistration {
            credential_hex: credential_hex(cred),
        },
        Certificate::StakeDelegation(cred, pool) => CertificateSummary::StakeDelegation {
            credential_hex: credential_hex(cred),
            pool_id_hex: hex(pool.as_ref()),
        },
        other => CertificateSummary::Other {
            debug: format!("{other:?}"),
        },
    }
}

fn output_summary(out: &TransactionOutput) -> OutputSummary {
    match out {
        PseudoTransactionOutput::Legacy(legacy) => {
            let (lovelace, assets) = decode_alonzo_value(&legacy.amount);
            OutputSummary {
                address_hex: hex(&legacy.address),
                lovelace,
                assets,
                has_inline_datum: false,
                has_reference_script: false,
            }
        }
        PseudoTransactionOutput::PostAlonzo(po) => {
            let has_inline = matches!(
                po.datum_option.as_ref(),
                Some(pallas_primitives::conway::PseudoDatumOption::Data(_))
            );
            let has_ref = po.script_ref.is_some();
            let (lovelace, assets) = decode_conway_value(&po.value);
            OutputSummary {
                address_hex: hex(&po.address),
                lovelace,
                assets,
                has_inline_datum: has_inline,
                has_reference_script: has_ref,
            }
        }
    }
}

fn decode_conway_value(v: &Value) -> (u64, Vec<AssetEntry>) {
    match v {
        Value::Coin(c) => (*c, vec![]),
        Value::Multiasset(coin, multi) => {
            let mut assets = Vec::new();
            for (policy, names) in multi.iter() {
                for (name, qty) in names.iter() {
                    let name_bytes: &[u8] = name.as_ref();
                    let qty_u64: u64 = (*qty).into();
                    assets.push(AssetEntry {
                        policy_id_hex: hex(policy.as_ref()),
                        asset_name_hex: hex(name_bytes),
                        quantity: qty_u64,
                    });
                }
            }
            (*coin, assets)
        }
    }
}

fn decode_alonzo_value(v: &pallas_primitives::alonzo::Value) -> (u64, Vec<AssetEntry>) {
    use pallas_primitives::alonzo::Value as AV;
    match v {
        AV::Coin(c) => (*c, vec![]),
        AV::Multiasset(coin, multi) => {
            let mut assets = Vec::new();
            for (policy, names) in multi.iter() {
                for (name, qty) in names.iter() {
                    let name_bytes: &[u8] = name.as_ref();
                    assets.push(AssetEntry {
                        policy_id_hex: hex(policy.as_ref()),
                        asset_name_hex: hex(name_bytes),
                        quantity: *qty,
                    });
                }
            }
            (*coin, assets)
        }
    }
}

/// Decode + summarize a Conway-era tx CBOR. Caller serializes the
/// returned struct to JSON.
pub fn summarize_tx(cbor_bytes: &[u8]) -> Result<TxSummary, WalletError> {
    let tx = Tx::decode_fragment(cbor_bytes)
        .map_err(|e| WalletError::Derivation(format!("decode tx: {e}")))?;
    let body = &tx.transaction_body;
    let body_hash = body.compute_hash();

    let outputs: Vec<OutputSummary> = body.outputs.iter().map(output_summary).collect();

    let certificates: Vec<CertificateSummary> = body
        .certificates
        .as_ref()
        .map(|c| c.iter().map(cert_summary).collect())
        .unwrap_or_default();

    let mut mint_entries: Vec<MintEntry> = Vec::new();
    if let Some(mint) = body.mint.as_ref() {
        for (policy, names) in mint.iter() {
            for (name, qty) in names.iter() {
                let name_bytes: &[u8] = name.as_ref();
                mint_entries.push(MintEntry {
                    policy_id_hex: hex(policy.as_ref()),
                    asset_name_hex: hex(name_bytes),
                    quantity: i64::from(*qty),
                });
            }
        }
    }

    let vkey_witness_count = tx
        .transaction_witness_set
        .vkeywitness
        .as_ref()
        .map(|w| w.len())
        .unwrap_or(0);

    let auxiliary_data_hash_set = body.auxiliary_data_hash.is_some();
    let auxiliary_data_present = matches!(
        tx.auxiliary_data,
        pallas_codec::utils::Nullable::Some(_)
    );

    Ok(TxSummary {
        tx_hash: hex(body_hash.as_ref()),
        num_inputs: body.inputs.len(),
        outputs,
        fee_lovelace: body.fee,
        network_id: body.network_id.as_ref().map(|n| match n {
            pallas_primitives::conway::NetworkId::Testnet => 0u8,
            pallas_primitives::conway::NetworkId::Mainnet => 1u8,
        }),
        valid_from_slot: body.validity_interval_start,
        invalid_from_slot: body.ttl,
        certificates,
        mint: mint_entries,
        vkey_witness_count,
        auxiliary_data_hash_set,
        auxiliary_data_present,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tx::{build_unsigned_payment, InputUtxo, ProtocolParams};
    use crate::{Mnemonic, Network};

    const ABANDON_ART: &str = concat!(
        "abandon abandon abandon abandon abandon abandon ",
        "abandon abandon abandon abandon abandon abandon ",
        "abandon abandon abandon abandon abandon abandon ",
        "abandon abandon abandon abandon abandon art",
    );

    fn fixture_unsigned_payment_cbor() -> Vec<u8> {
        let root = Mnemonic::from_phrase(ABANDON_ART)
            .unwrap()
            .into_root_key()
            .unwrap();
        let change = crate::derive_base_address(&root, Network::Preprod, 0, 0).unwrap();
        let to = crate::derive_base_address(&root, Network::Preprod, 0, 1).unwrap();
        let utxos = vec![InputUtxo {
            tx_hash_hex: "deadbeef".repeat(8),
            output_index: 0,
            lovelace: 100_000_000,
            assets: Default::default(),
        }];
        let unsigned = build_unsigned_payment(
            Network::Preprod,
            &utxos,
            &change,
            &to,
            10_000_000,
            &ProtocolParams::default(),
        )
        .unwrap();
        crate::tx::hex_decode(&unsigned.cbor_hex).unwrap()
    }

    #[test]
    fn summarizes_simple_payment() {
        let cbor = fixture_unsigned_payment_cbor();
        let s = summarize_tx(&cbor).unwrap();
        assert_eq!(s.tx_hash.len(), 64);
        assert_eq!(s.num_inputs, 1);
        // Send + change = 2 outputs.
        assert_eq!(s.outputs.len(), 2);
        // Recipient gets 10M.
        assert!(s.outputs.iter().any(|o| o.lovelace == 10_000_000));
        assert!(s.fee_lovelace > 0);
        assert_eq!(s.vkey_witness_count, 0, "unsigned tx has no witnesses");
        assert!(s.certificates.is_empty());
        assert!(s.mint.is_empty());
    }

    #[test]
    fn rejects_garbage_cbor() {
        assert!(summarize_tx(b"not cbor").is_err());
    }
}
