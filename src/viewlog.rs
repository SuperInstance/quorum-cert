//! Caller-threaded per-replica vote memory for cross-call equivocation.

use crate::MAX_REPLICAS;
use honest_core::Digest;

/// The last accepted vote of one replica.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct VoteRef {
    /// View of the accepted vote.
    pub view: u64,
    /// Round of the accepted vote.
    pub round: u64,
    /// Value digest of the accepted vote.
    pub value_digest: Digest,
}

/// Fixed-capacity memory of each replica's last ACCEPTED vote.
///
/// The frozen equivocation rule is "at most one vote per replica per view".
/// A certificate whose vote collides with an accepted vote of the same
/// replica in the same view is refused as Equivocation.
///
/// Only Committed certificates write the log: a refused certificate can
/// never poison it (framing defense). There is no global state — thread one
/// log through every verify call that should cross-check; separate calls
/// without a shared log do not cross-check (disclosed boundary).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ViewLog {
    last: [Option<VoteRef>; MAX_REPLICAS],
}

impl Default for ViewLog {
    fn default() -> Self {
        Self::new()
    }
}

impl ViewLog {
    /// An empty log.
    pub const fn new() -> Self {
        Self {
            last: [None; MAX_REPLICAS],
        }
    }

    /// The last accepted vote of `replica`, if any.
    pub fn last(&self, replica: u32) -> Option<VoteRef> {
        if replica < MAX_REPLICAS as u32 {
            self.last[replica as usize]
        } else {
            None
        }
    }

    /// Whether `replica` already has an accepted vote in `view`.
    pub(crate) fn collides(&self, replica: u32, view: u64) -> bool {
        match self.last(replica) {
            Some(v) => v.view == view,
            None => false,
        }
    }

    /// Record an accepted vote (crate-internal; only Committed certs write).
    pub(crate) fn record(&mut self, replica: u32, v: VoteRef) {
        if replica < MAX_REPLICAS as u32 {
            self.last[replica as usize] = Some(v);
        }
    }
}
