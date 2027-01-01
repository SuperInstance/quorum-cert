//! Chain verification: re-derive every head from genesis.

use crate::cert::Certificate;
use crate::config::{Config, KeyRing};
use crate::verdict::{QuorumVerdict, Verification};
use crate::verify::{verify, PredecessorRef, VerifyCtx};
use crate::viewlog::ViewLog;
use crate::CERT_DOMAIN;
use honest_core::genesis_head;

/// A refused certificate inside a chain: its index and re-derived verdict.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BadCert {
    /// Zero-based index of the first non-Committed certificate.
    pub index: u32,
    /// Its re-derived verdict (NotCommitted or Forged, never Committed).
    pub verdict: QuorumVerdict,
}

/// The outcome of verifying a presented chain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChainReport {
    /// How many leading certificates verified Committed.
    pub verified: u32,
    /// The first non-Committed certificate, if any. Verification stops there.
    pub first_bad: Option<BadCert>,
}

/// Verify a chain of certificates from genesis: every head is re-derived,
/// every link and every (view, round) step is checked, and one ViewLog is
/// threaded through the whole chain for cross-certificate equivocation.
///
/// Stops at the FIRST non-Committed certificate and names its index. An
/// empty chain reports `verified = 0, first_bad = None`.
///
/// When `log` is supplied it is threaded through (and written only by
/// Committed certificates), so equivocation against earlier accepted
/// certificates outside this slice is also caught; otherwise a fresh
/// chain-local log is used.
pub fn verify_chain(
    certs: &[Certificate],
    config: Config,
    keys: &KeyRing,
    genesis: &[u8],
    mut log: Option<&mut ViewLog>,
) -> ChainReport {
    let mut own_log = ViewLog::new();
    let mut prev_head = genesis_head(CERT_DOMAIN, genesis);
    let mut prev_view_round: Option<(u64, u64)> = None;
    let mut verified = 0u32;
    for (i, cert) in certs.iter().enumerate() {
        let predecessor = prev_view_round.map(|(view, round)| PredecessorRef {
            head: prev_head,
            view,
            round,
        });
        let ctx = VerifyCtx {
            config,
            keys,
            genesis,
            predecessor,
        };
        let v: Verification = match log.as_mut() {
            Some(l) => verify(cert, &ctx, Some(l)),
            None => verify(cert, &ctx, Some(&mut own_log)),
        };
        if !v.verdict.committed() {
            return ChainReport {
                verified,
                first_bad: Some(BadCert {
                    index: i as u32,
                    verdict: v.verdict,
                }),
            };
        }
        prev_head = v.head;
        prev_view_round = Some((cert.view, cert.round));
        verified += 1;
    }
    ChainReport {
        verified,
        first_bad: None,
    }
}
