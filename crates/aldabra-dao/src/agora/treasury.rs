//! Treasury — no datum, no redeemer.
//!
//! Per [`Agora.Treasury`](https://github.com/Liqwid-Labs/agora/blob/master/agora/Agora/Treasury.hs):
//! the treasury validator's only check is *"a single authority token (GAT)
//! has been burned in this transaction"*. No datum is read, no redeemer
//! is interpreted — the validator literally accepts any spend that
//! satisfies that one condition.
//!
//! Tx-shape helpers for spending the treasury (i.e. proposal-execution)
//! land in [`crate::builder`] when Phase 4 ships. This module is a
//! placeholder and a documentation anchor.

// Intentionally empty for now; populated in Phase 4 with helpers like:
//   pub fn build_treasury_spend(...) -> DaoResult<StagingTransaction>
