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
//! | 4a    | `proposal_create`     | Spend governor (CreateProposal), mint ProposalST |
//! | 4b    | `proposal_cosign`     | Add additional cosigner to a Draft proposal |
//! | 3     | `proposal_vote`       | Spend stake (PermitVote) + proposal (Vote tag) |
//! | 4c    | `proposal_advance`    | State-machine transition redeemer |
//! | 4d    | `stake_destroy`       | Spend stake (Destroy), return gov-tokens to wallet |
//! | 4e    | `treasury_execute`    | Burn GAT + spend treasury per effect datum |
//! | def.  | `stake_create`        | Lock gov-tokens at stakes script (deferred — both |
//! |       |                       | live wallets already have stakes) |

pub mod escrow_agree;
pub mod escrow_deposit;
pub mod escrow_open;
pub mod escrow_refund_timeout;
pub mod escrow_settle;
pub mod escrow_veto;
pub mod proposal_advance;
pub mod proposal_cosign;
pub mod proposal_create;
pub mod proposal_retract_votes;
pub mod proposal_vote;
pub mod stake_destroy;
