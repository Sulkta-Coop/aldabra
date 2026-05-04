//! Partial-witness signing for multi-party flows.
//!
//! Cardano transactions can carry multiple `VKeyWitness` entries. For
//! single-sig wallets only one is needed; for multi-sig policies (e.g.
//! ADAMaps treasury 2-of-2) each party signs the same tx body and
//! hands the partially-signed CBOR to the next signer.
//!
//! [`add_witness`] decodes a Conway-era tx CBOR, signs the body hash
//! with this wallet's payment key, appends a `VKeyWitness`, and
//! re-encodes. Idempotent in spirit — calling it twice with the same
//! key produces a tx with two identical witnesses, which is wasteful
//! but not invalid; the chain dedupes on submission. For real flows
//! each party calls it once.
//!
//! ## Workflow (e.g. MAP 2-of-2 treasury)
//!
//! 1. Cobb builds an unsigned mint via `wallet.send.unsigned` (or a
//!    future `wallet.mint.unsigned` for treasury-policy mints).
//! 2. Cobb passes the unsigned hex to his offline aldabra instance,
//!    which calls [`add_witness`] with Cobb's treasury key.
//! 3. Cobb hands the once-signed hex to Kayos's instance.
//! 4. Kayos calls [`add_witness`] with the second treasury key.
//! 5. Either party calls `wallet.submit_signed_tx`.

use pallas_codec::minicbor;
use pallas_codec::utils::NonEmptySet;
use pallas_crypto::key::ed25519::SecretKeyExtended;
use pallas_primitives::conway::{Tx, VKeyWitness};
use pallas_primitives::Fragment;
use pallas_traverse::ComputeHash;
use zeroize::Zeroize;

use crate::{PaymentKey, WalletError};

/// Append a vkeywitness from the given payment key to an existing
/// (unsigned or partially-signed) Conway tx. Returns the new CBOR.
pub fn add_witness(
    payment_key: &PaymentKey,
    cbor_bytes: &[u8],
) -> Result<Vec<u8>, WalletError> {
    let mut tx = Tx::decode_fragment(cbor_bytes)
        .map_err(|e| WalletError::Derivation(format!("decode tx: {e}")))?;

    // The body hash is what the witness signs. minicbor::to_vec to be
    // sure we hash the canonical encoding rather than the raw input
    // slice (which may not be canonical if it came from another
    // encoder).
    let body_hash = tx.transaction_body.compute_hash();

    // M-1 audit fix: stack copy gets zeroized after from_bytes
    // consumes it.
    let mut extended_bytes: [u8; 64] = payment_key.xprv().extended_secret_key();
    let secret = SecretKeyExtended::from_bytes(extended_bytes)
        .map_err(|e| WalletError::Derivation(format!("invalid extended secret: {e}")));
    extended_bytes.zeroize();
    let secret = secret?;
    let signature = secret.sign(body_hash.as_ref());
    let pubkey = secret.public_key();

    let pubkey_bytes: [u8; 32] = pubkey
        .as_ref()
        .try_into()
        .map_err(|_| WalletError::Derivation("pubkey length mismatch".into()))?;
    let signature_bytes: [u8; 64] = signature
        .as_ref()
        .try_into()
        .map_err(|_| WalletError::Derivation("signature length mismatch".into()))?;

    let new_witness = VKeyWitness {
        vkey: pubkey_bytes.to_vec().into(),
        signature: signature_bytes.to_vec().into(),
    };

    let mut witnesses = tx
        .transaction_witness_set
        .vkeywitness
        .map(|w| w.to_vec())
        .unwrap_or_default();
    witnesses.push(new_witness);
    tx.transaction_witness_set.vkeywitness = NonEmptySet::from_vec(witnesses);

    let encoded = minicbor::to_vec(&tx)
        .map_err(|e| WalletError::Derivation(format!("encode tx: {e}")))?;
    Ok(encoded)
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

    fn second_address() -> String {
        let root = Mnemonic::from_phrase(ABANDON_ART)
            .unwrap()
            .into_root_key()
            .unwrap();
        crate::derive_base_address(&root, Network::Preprod, 0, 1).unwrap()
    }

    fn fixture_unsigned_payment() -> Vec<u8> {
        let change = change_address(Network::Preprod);
        let utxos = vec![InputUtxo {
            tx_hash_hex: "deadbeef".repeat(8),
            output_index: 0,
            lovelace: 100_000_000,
            assets: Default::default(),
        }];
        let result = build_unsigned_payment(
            Network::Preprod,
            &utxos,
            &change,
            &second_address(),
            10_000_000,
            &ProtocolParams::default(),
        )
        .unwrap();
        crate::tx::hex_decode(&result.cbor_hex).unwrap()
    }

    #[test]
    fn add_witness_increases_witness_count_by_one() {
        let unsigned = fixture_unsigned_payment();
        let signed = add_witness(&payment_from_canonical(), &unsigned).unwrap();
        let tx = Tx::decode_fragment(&signed).unwrap();
        let count = tx
            .transaction_witness_set
            .vkeywitness
            .map(|w| w.to_vec().len())
            .unwrap_or(0);
        assert_eq!(count, 1, "should have exactly one witness after first sign");
    }

    #[test]
    fn add_witness_twice_yields_two_witnesses() {
        let unsigned = fixture_unsigned_payment();
        let once = add_witness(&payment_from_canonical(), &unsigned).unwrap();
        let twice = add_witness(&payment_from_canonical(), &once).unwrap();
        let tx = Tx::decode_fragment(&twice).unwrap();
        let count = tx
            .transaction_witness_set
            .vkeywitness
            .map(|w| w.to_vec().len())
            .unwrap_or(0);
        assert_eq!(count, 2, "duplicate-sign produces two witnesses");
    }

    #[test]
    fn add_witness_preserves_body() {
        let unsigned = fixture_unsigned_payment();
        let body_hash_before = Tx::decode_fragment(&unsigned)
            .unwrap()
            .transaction_body
            .compute_hash();
        let signed = add_witness(&payment_from_canonical(), &unsigned).unwrap();
        let body_hash_after = Tx::decode_fragment(&signed)
            .unwrap()
            .transaction_body
            .compute_hash();
        assert_eq!(
            body_hash_before, body_hash_after,
            "signing must not mutate the body — only the witness set"
        );
    }

    #[test]
    fn add_witness_rejects_garbage() {
        let r = add_witness(&payment_from_canonical(), b"not cbor");
        assert!(r.is_err());
    }
}
