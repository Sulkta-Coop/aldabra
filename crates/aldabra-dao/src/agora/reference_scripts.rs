//! Locate Agora reference-script UTxOs on chain.
//!
//! Agora's compiled validators and minting policies are too big to inline
//! in every transaction (~16 KB each). Cardano's solution is **reference
//! inputs**: a UTxO can carry a `reference_script` payload, and any other
//! tx can cite that UTxO to use its script bytes without paying the size
//! cost again.
//!
//! For Sulkta's DAO (and any other Agora deployment), the reference UTxOs
//! sit at the shared stakes script address: 268+ UTxOs each carrying a
//! different Agora-related script in `reference_script`. We need to find:
//!
//! - The stake validator (lives at `stakes_addr`'s payment-credential)
//! - The proposal validator (lives at the proposal script address — derived
//!   from same Agora deployment)
//! - The governor validator (lives at `governor_addr`'s payment-cred)
//! - The treasury validator (lives at `treasury_addr`'s payment-cred)
//! - The stake-state-thread minting policy (parameterized by gov token)
//! - The proposal-state-thread minting policy
//! - The GAT minting policy
//!
//! ## Reference-script discovery
//!
//! Rather than trusting an external published registry, refs are
//! discovered from the chain directly:
//!
//! 1. Decode each contract address (governor / stakes / treasury) to
//!    extract its payment-credential script hash.
//! 2. Query Koios for all UTxOs at the stakes_addr (the shared deploy spot).
//! 3. For each UTxO with a `reference_script.hash`, match against:
//!    - The 4 validator script hashes from step 1
//!    - The 3 minting-policy script hashes (computed in Phase 4 from
//!      Agora source CBOR bytes; for Phase 1 reads we don't need them)
//! 4. Cache the (script_purpose, ref_utxo) mapping in memory; refresh on
//!    cache miss.
//!
//! This module is empty for Phase 1 (read-only doesn't need refs).
//! Phase 2 (stake create) and Phase 3 (vote) need it; populated then.
