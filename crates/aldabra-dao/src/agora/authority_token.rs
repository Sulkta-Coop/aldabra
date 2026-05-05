//! Authority Token (GAT) helpers.
//!
//! Mirrors [`Agora.AuthorityToken`](https://github.com/Liqwid-Labs/agora/blob/master/agora/Agora/AuthorityToken.hs).
//!
//! GATs are one-shot capability tokens minted by the governor when a
//! proposal succeeds, and sent to that proposal's effect script(s).
//! Each effect script consumes + burns its GAT to authorize its effect
//! (typically: spend the treasury for a treasury-withdraw effect, or
//! mutate the governor for a parameter-change effect).
//!
//! ## Phase scope
//!
//! - **Phase 3 (vote)**: GATs are not minted yet — proposals are still
//!   in Draft / VotingReady / Locked states. We don't touch this module.
//! - **Phase 4 (advance + execute)**: When `ProposalRedeemer::AdvanceProposal`
//!   transitions a Locked proposal to Finished, the same tx must mint
//!   one GAT per effect script. This module will provide
//!   `build_gat_mint(...)` to assemble that.
//!
//! Empty for Phase 1; documentation anchor for the upcoming code.
