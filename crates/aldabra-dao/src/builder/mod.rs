//! Plutus tx builders for DAO operations.
//!
//! Each operation lives in its own submodule so signing paths are
//! auditable in isolation. Naming convention matches the MCP tool
//! surface: `stake_create`, `proposal_vote`, etc.
//!
//! Phase scope (mirrors [`crate`] phase plan):
//!
//! | Phase | Module                | What it ships |
//! |-------|-----------------------|---------------|
//! | 2     | `stake_create`        | Lock TRP at stakes script with fresh StakeDatum |
//! | 3     | `proposal_vote`       | Spend stake (PermitVote) + proposal (Vote tag) |
//! | 4     | `proposal_create`     | Spend governor (CreateProposal), mint proposal-ST |
//! | 4     | `proposal_advance`    | State-machine transition redeemer |
//! | 4     | `stake_destroy`       | Spend stake (Destroy), return TRP to wallet |
//!
//! Empty for Phase 1; populated as each phase lands.
