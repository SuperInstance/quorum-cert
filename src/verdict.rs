//! The three-valued verdict, the closed check vocabulary, and faults.

use crate::cert::Claim;
use honest_core::Digest;

/// The closed vocabulary of checks, in frozen verification order. The first
/// violated check is the one named in a refusal.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Check {
    /// Configuration breaks the frozen sizing rule (n == 3f+1, f >= 1,
    /// n <= MAX_REPLICAS) or the key ring does not match it.
    Config,
    /// More votes carried than there are replicas.
    Capacity,
    /// A vote names a replica id outside the configuration.
    UnknownReplica,
    /// A vote's keyed commitment does not recompute under the replica's key.
    Commitment,
    /// A vote's view differs from the certificate's view.
    WrongView,
    /// A vote's round differs from the certificate's round.
    WrongRound,
    /// A vote's value digest differs from the certificate's value digest.
    ValueMismatch,
    /// Two votes by one replica in one view (within the certificate, or
    /// against the caller-threaded ViewLog).
    Equivocation,
    /// Fewer than 2f+1 distinct valid votes.
    BelowQuorum,
    /// prev_head does not equal the predecessor's re-derived head (or the
    /// genesis head for the first certificate).
    ChainLink,
    /// (view, round) is lexicographically before the predecessor's.
    Monotonicity,
}

impl Check {
    /// The stable wire code.
    pub const fn code(self) -> &'static str {
        match self {
            Self::Config => "QC-CONFIG",
            Self::Capacity => "QC-CAPACITY",
            Self::UnknownReplica => "QC-UNKNOWN-REPLICA",
            Self::Commitment => "QC-COMMITMENT",
            Self::WrongView => "QC-WRONG-VIEW",
            Self::WrongRound => "QC-WRONG-ROUND",
            Self::ValueMismatch => "QC-VALUE-MISMATCH",
            Self::Equivocation => "QC-EQUIVOCATION",
            Self::BelowQuorum => "QC-BELOW-QUORUM",
            Self::ChainLink => "QC-CHAIN-LINK",
            Self::Monotonicity => "QC-MONOTONICITY",
        }
    }

    /// Whether a violation of this check is evidence of forgery (binding or
    /// cryptographic failure) rather than a structural shortfall.
    /// Classification is CHECK-DRIVEN: the stored claim never steers it.
    pub const fn forged(self) -> bool {
        matches!(
            self,
            Self::UnknownReplica
                | Self::Commitment
                | Self::WrongView
                | Self::WrongRound
                | Self::ValueMismatch
                | Self::Equivocation
                | Self::ChainLink
                | Self::Monotonicity
        )
    }
}

/// A violated check with its numeric evidence.
///
/// Per-check meaning of `got`/`want`:
/// - Config: got = n presented, want = 3f+1 required.
/// - Capacity: got = vote count, want = n.
/// - UnknownReplica: got = replica id, want = n (exclusive bound).
/// - WrongView / WrongRound: got = the vote's field, want = the cert's.
/// - Equivocation: got = the view already voted in, want = 0 (no prior vote).
/// - BelowQuorum: got = distinct valid votes, want = 2f+1.
/// - Monotonicity: got/want = the deciding component (view, else round).
/// - Commitment / ValueMismatch / ChainLink: digests are not numeric; the
///   receipt's payload digest binds the exact certificate bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Fault {
    /// Which check was violated.
    pub check: Check,
    /// Offending replica, when the check names one.
    pub replica: Option<u32>,
    /// Offending vote index within the certificate, when applicable.
    pub index: Option<u32>,
    /// Numeric evidence: what was presented.
    pub got: u64,
    /// Numeric evidence: what was required.
    pub want: u64,
}

impl Fault {
    /// A fault naming only the check.
    pub const fn bare(check: Check) -> Self {
        Self {
            check,
            replica: None,
            index: None,
            got: 0,
            want: 0,
        }
    }
}

/// The three-valued verdict. `Committed` means "this certificate is
/// well-formed and quorum-backed", NEVER "the network agreed".
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum QuorumVerdict {
    /// Every check passed; the certificate is quorum-backed.
    Committed,
    /// Structurally well-formed but not committing (Config, Capacity,
    /// BelowQuorum), with the exact check named.
    NotCommitted(Fault),
    /// Binding or cryptographic failure (forgery evidence), with the exact
    /// check named.
    Forged(Fault),
}

impl QuorumVerdict {
    /// Whether this is an acceptance.
    pub const fn committed(&self) -> bool {
        matches!(self, Self::Committed)
    }

    /// The fault, when refused.
    pub const fn fault(&self) -> Option<Fault> {
        match self {
            Self::Committed => None,
            Self::NotCommitted(f) | Self::Forged(f) => Some(*f),
        }
    }

    /// The stable wire code: `COMMITTED` or the violated check's code.
    pub const fn code(&self) -> &'static str {
        match self {
            Self::Committed => "COMMITTED",
            Self::NotCommitted(f) | Self::Forged(f) => f.check.code(),
        }
    }

    /// The stored-claim class this verdict corresponds to.
    pub const fn claim_class(&self) -> Claim {
        match self {
            Self::Committed => Claim::Committed,
            Self::NotCommitted(_) => Claim::NotCommitted,
            Self::Forged(_) => Claim::Forged,
        }
    }
}

/// Classify a violated check: check-driven, never claim-driven.
pub(crate) const fn classify(fault: Fault) -> QuorumVerdict {
    if fault.check.forged() {
        QuorumVerdict::Forged(fault)
    } else {
        QuorumVerdict::NotCommitted(fault)
    }
}

/// A full verification result: the re-derived verdict, whether the stored
/// claim's class disagrees with it, and the re-derived certificate head.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Verification {
    /// The re-derived verdict (the stored claim never steers it).
    pub verdict: QuorumVerdict,
    /// True when the stored claim's class differs from the re-derived one.
    pub claim_mismatch: bool,
    /// The re-derived chain head of the certificate.
    pub head: Digest,
}
