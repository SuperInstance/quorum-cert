//! # quorum-cert
//!
//! A `no_std`, zero-heap verifier for BFT quorum / commitment certificates:
//! the estate's first consensus-adjacent kernel. Someone hands you a
//! certificate claiming "a quorum committed value X in (view, round)".
//! This crate re-derives whether that claim is backed, without trusting the
//! stored verdict:
//!
//! 1. **Quorum threshold** — at least `2f+1` distinct replicas with valid
//!    votes, exact integer arithmetic cross-checked by exact i128 rational
//!    comparison `votes/n > 2/3` (camel-exact). No floats.
//! 2. **No equivocation** — at most one vote per replica per view, within
//!    the certificate and across a presented chain / caller-threaded
//!    [`ViewLog`].
//! 3. **View/round monotonicity** — `(view, round)` never goes backwards
//!    against the predecessor commit.
//! 4. **Value binding** — the committed value is exactly the one every
//!    vote signed.
//! 5. **Chaining** — the certificate's `prev_head` equals the predecessor
//!    commit's re-derived head on a domain-separated SHA-256 chain
//!    (honest-core); [`verify_chain`] re-derives every head from genesis.
//!
//! Three-valued verdict: [`QuorumVerdict::Committed`] /
//! [`QuorumVerdict::NotCommitted`] (structural shortfall, exact check named)
//! / [`QuorumVerdict::Forged`] (binding or cryptographic failure, exact
//! check named). Classification is check-driven; the stored claim is inert
//! metadata and any class mismatch is reported as `claim_mismatch`.
//!
//! # Honest boundary
//!
//! - This verifies a certificate's **arithmetic + equivocation + chaining**.
//!   It is NOT liveness, NOT network delivery, NOT the consensus protocol,
//!   NOT a BFT engine. A `Committed` verdict means "this certificate is
//!   well-formed and quorum-backed", never "the network agreed".
//! - Stage-1 **keyed commitments** (MAC-like SHA-256 under per-replica
//!   secret keys), NOT real signatures: anyone holding a replica's key can
//!   forge its vote. Real Ed25519 is stage-2.
//! - Equivocation is detected within a presented certificate/chain or a
//!   caller-threaded [`ViewLog`]; separate calls without a shared log do
//!   not cross-check. Cross-chain fork detection beyond that is out of
//!   scope.
//! - Single-certificate [`verify`] trusts its predecessor anchor out of
//!   band; the anchor must come from a trusted channel separate from the
//!   certificate stream. [`verify_chain`] re-derives everything from
//!   genesis.
//! - Strict: one bad vote refuses the whole certificate.
//!
//! # Composition (estate organs, registry versions)
//!
//! | organ | version | what it supplies |
//! |---|---|---|
//! | honest-core | =0.1.2 | SHA-256, digest type, domain-separated chain heads, Verdict/Refusal vocabulary |
//! | receipt-ledger | =0.2.3 | one hash-chained receipt per verification event (std feature) |
//! | camel-exact | =0.3.0 | exact i128 rational threshold cross-check |
//! | weight-journal | =0.1.2 | Hlc logical timestamp word |
//!
//! honest-core and weight-journal pin to 0.1.2 because receipt-ledger 0.2.3
//! exact-pins those versions; the deltas to 0.1.4/0.2.0 are additive or
//! metadata-only for everything used here (see PRE-REGISTRATION.md §3).
//! Zero third-party dependencies.
//!
//! # Features
//!
//! Default `std` adds the receipt layer ([`QuorumLedger`]); receipt-ledger
//! is std-only. `--no-default-features` builds the same `no_std`, heap-free
//! verification kernel without receipts.
//!
//! ```
//! use quorum_cert::{
//!     genesis_head, Certificate, Claim, Config, KeyRing, QuorumVerdict, VerifyCtx,
//!     Vote, CERT_DOMAIN, Hlc, Sha256,
//! };
//! use quorum_cert::verify;
//!
//! let keys = KeyRing::new(&[[0x11; 32], [0x22; 32], [0x33; 32], [0x44; 32]]).unwrap();
//! let cfg = Config::new(4, 1).unwrap(); // n = 3f+1, quorum = 3
//! let genesis = b"quorum-cert-demo";
//! let value = Sha256::digest_parts(&[b"value-0"]);
//! let votes: Vec<Vote> = (0..3)
//!     .map(|r| Vote::sign(r, 1, 1, value, keys.key(r).unwrap()))
//!     .collect();
//! let cert = Certificate::with_votes(
//!     1, 1, value, genesis_head(CERT_DOMAIN, genesis),
//!     Claim::Committed, Hlc::new(1_700_000_000_000, 0).unwrap(), &votes,
//! ).unwrap();
//! let ctx = VerifyCtx { config: cfg, keys: &keys, genesis, predecessor: None };
//! assert_eq!(verify(&cert, &ctx, None).verdict, QuorumVerdict::Committed);
//! ```

#![cfg_attr(not(feature = "std"), no_std)]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod cert;
pub mod chain;
pub mod config;
pub mod verdict;
pub mod verify;
pub mod viewlog;
pub mod vote;

#[cfg(feature = "std")]
pub mod receipts;

pub use cert::{Certificate, Claim};
pub use chain::{verify_chain, BadCert, ChainReport};
pub use config::{Config, KeyRing};
pub use verdict::{Check, Fault, QuorumVerdict, Verification};
pub use verify::{verify, PredecessorRef, VerifyCtx};
pub use viewlog::{ViewLog, VoteRef};
pub use vote::Vote;

pub use honest_core::{genesis_head, Digest, Sha256};
pub use weight_journal::record::Hlc;

#[cfg(feature = "std")]
pub use receipt_ledger::{
    payload_sha256, Anchor, Ledger, Outcome, Receipt, Verdict, WhereMeasured,
};
#[cfg(feature = "std")]
pub use receipts::QuorumLedger;

/// Maximum replicas (and votes) a certificate can carry: fixed capacity,
/// no heap.
pub const MAX_REPLICAS: usize = 64;

/// Maximum votes per certificate (one per replica).
pub const MAX_VOTES: usize = MAX_REPLICAS;

/// Domain separator for the certificate chain.
pub const CERT_DOMAIN: &[u8] = b"quorum-cert/cert/v1";

/// Domain separator for vote keyed commitments.
pub const VOTE_DOMAIN: &[u8] = b"quorum-cert/vote/v1";

// The README example uses the std receipt layer; run it only with std.
#[cfg(all(doctest, feature = "std"))]
#[doc = include_str!("../README.md")]
pub struct ReadmeDoctests;
