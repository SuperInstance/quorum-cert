//! Single-certificate verification: all five checks, re-derived.

use crate::cert::Certificate;
use crate::config::{Config, KeyRing};
use crate::verdict::{classify, Check, Fault, QuorumVerdict, Verification};
use crate::viewlog::{ViewLog, VoteRef};
use crate::{CERT_DOMAIN, MAX_REPLICAS};
use camel_exact::Rat;
use honest_core::{genesis_head, Digest};

/// An out-of-band predecessor anchor: the predecessor commit's re-derived
/// head and its (view, round).
///
/// TRUST MODEL: this anchor is trusted input, like a genesis anchor. It must
/// come from a trusted channel SEPARATE from the certificate stream — a
/// poisoned anchor poisons everything chained to it. Use
/// [`crate::verify_chain`] to re-derive every head from genesis instead.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PredecessorRef {
    /// The predecessor commit's chain head.
    pub head: Digest,
    /// The predecessor's view.
    pub view: u64,
    /// The predecessor's round.
    pub round: u64,
}

/// Everything a single verification needs besides the certificate.
pub struct VerifyCtx<'a> {
    /// The replica configuration (re-checked, never trusted).
    pub config: Config,
    /// The stage-1 key ring (must key exactly `config.n` replicas).
    pub keys: &'a KeyRing,
    /// Genesis bytes of the certificate chain.
    pub genesis: &'a [u8],
    /// Predecessor anchor; `None` means this is the genesis certificate.
    pub predecessor: Option<PredecessorRef>,
}

/// The exact-rational quorum cross-check: `distinct/n > 2/3` in i128
/// rational arithmetic (camel-exact), never floating point. For a valid
/// config (n == 3f+1) this is equivalent to `distinct >= 2f+1`; the frozen
/// threshold rule requires BOTH to hold.
fn rational_quorum(distinct: u32, n: u32) -> bool {
    match (Rat::new(distinct as i128, n as i128), Rat::new(2, 3)) {
        (Ok(ratio), Ok(two_thirds)) => ratio > two_thirds,
        _ => false,
    }
}

/// Re-derive the verdict for one certificate. The stored claim is never
/// trusted; `log`, when supplied, is consulted for cross-call equivocation
/// and written ONLY if the verdict is Committed.
///
/// Frozen check order (first violation named): Config -> Capacity ->
/// UnknownReplica -> Commitment -> WrongView -> WrongRound -> ValueMismatch
/// -> Equivocation -> BelowQuorum -> ChainLink -> Monotonicity.
/// A vote counts toward quorum only after its MAC and semantic checks pass.
pub fn verify(
    cert: &Certificate,
    ctx: &VerifyCtx<'_>,
    mut log: Option<&mut ViewLog>,
) -> Verification {
    let head = cert.head();
    let refuse = |fault: Fault| Verification {
        verdict: classify(fault),
        claim_mismatch: cert.claimed != classify(fault).claim_class(),
        head,
    };

    // 1. Config: sizing rule and key-ring agreement.
    let cfg = ctx.config;
    if !cfg.valid() || ctx.keys.n() != cfg.n {
        return refuse(Fault {
            check: Check::Config,
            replica: None,
            index: None,
            got: cfg.n as u64,
            want: 3 * (cfg.f as u64) + 1,
        });
    }
    let n = cfg.n;

    // 2. Capacity: more votes than replicas.
    if cert.vote_count() > n {
        return refuse(Fault {
            check: Check::Capacity,
            replica: None,
            index: None,
            got: cert.vote_count() as u64,
            want: n as u64,
        });
    }

    // 3-7. Per-vote checks, in presentation order. MAC verification comes
    // FIRST among per-vote checks: an unauthenticated garbage vote can never
    // frame an honest replica for a semantic violation (framing defense).
    for (i, v) in cert.votes().iter().enumerate() {
        let idx = i as u32;
        if v.replica >= n {
            return refuse(Fault {
                check: Check::UnknownReplica,
                replica: Some(v.replica),
                index: Some(idx),
                got: v.replica as u64,
                want: n as u64,
            });
        }
        let key = ctx.keys.key(v.replica).expect("replica < n checked above");
        if !v.attests_under(key) {
            return refuse(Fault {
                check: Check::Commitment,
                replica: Some(v.replica),
                index: Some(idx),
                got: 0,
                want: 0,
            });
        }
        if v.view != cert.view {
            return refuse(Fault {
                check: Check::WrongView,
                replica: Some(v.replica),
                index: Some(idx),
                got: v.view,
                want: cert.view,
            });
        }
        if v.round != cert.round {
            return refuse(Fault {
                check: Check::WrongRound,
                replica: Some(v.replica),
                index: Some(idx),
                got: v.round,
                want: cert.round,
            });
        }
        if v.value_digest != cert.value_digest {
            return refuse(Fault {
                check: Check::ValueMismatch,
                replica: Some(v.replica),
                index: Some(idx),
                got: 0,
                want: 0,
            });
        }
    }

    // 8. Equivocation: at most one vote per replica per view — within the
    // certificate, and against the caller-threaded log of accepted votes.
    let mut seen = [false; MAX_REPLICAS];
    for (i, v) in cert.votes().iter().enumerate() {
        let idx = i as u32;
        let prior = seen[v.replica as usize]
            || log
                .as_ref()
                .is_some_and(|l| l.collides(v.replica, cert.view));
        if prior {
            return refuse(Fault {
                check: Check::Equivocation,
                replica: Some(v.replica),
                index: Some(idx),
                got: cert.view,
                want: 0,
            });
        }
        seen[v.replica as usize] = true;
    }

    // 9. BelowQuorum: every carried vote is now valid and distinct. The
    // integer rule and the exact-rational rule must BOTH hold.
    let distinct = cert.vote_count();
    let quorum = cfg.quorum();
    if distinct < quorum || !rational_quorum(distinct, n) {
        return refuse(Fault {
            check: Check::BelowQuorum,
            replica: None,
            index: None,
            got: distinct as u64,
            want: quorum as u64,
        });
    }

    // 10. ChainLink: prev_head must equal the predecessor's head, or the
    // genesis head for the first certificate.
    let expected_prev = match ctx.predecessor {
        Some(p) => p.head,
        None => genesis_head(CERT_DOMAIN, ctx.genesis),
    };
    if cert.prev_head != expected_prev {
        return refuse(Fault::bare(Check::ChainLink));
    }

    // 11. Monotonicity: (view, round) >= predecessor (view, round).
    if let Some(p) = ctx.predecessor {
        if (cert.view, cert.round) < (p.view, p.round) {
            let (got, want) = if cert.view != p.view {
                (cert.view, p.view)
            } else {
                (cert.round, p.round)
            };
            return refuse(Fault {
                check: Check::Monotonicity,
                replica: None,
                index: None,
                got,
                want,
            });
        }
    }

    // Committed: only now does the certificate write the view log.
    if let Some(l) = log.as_mut() {
        for v in cert.votes() {
            l.record(
                v.replica,
                VoteRef {
                    view: v.view,
                    round: v.round,
                    value_digest: v.value_digest,
                },
            );
        }
    }
    Verification {
        verdict: QuorumVerdict::Committed,
        claim_mismatch: cert.claimed != crate::cert::Claim::Committed,
        head,
    }
}
