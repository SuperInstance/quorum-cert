//! One replica's vote and its stage-1 keyed commitment.

use crate::VOTE_DOMAIN;
use honest_core::{Digest, Sha256, Sink};

/// A vote over `(view, round, value_digest)` by one replica.
///
/// The commitment is a stage-1 KEYED COMMITMENT (MAC-like), not a signature:
/// `SHA256(VOTE_DOMAIN || key || replica u32 LE || view u64 LE ||
/// round u64 LE || value_digest)`. It binds the vote to the replica's
/// secret key; anyone holding the key can produce it (disclosed threat
/// model). The vote does NOT bind `prev_head`: votes are portable across
/// certificates for the same tuple; chain integrity is carried by the
/// certificate head, which covers every vote byte.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Vote {
    /// Voting replica (index into the configuration).
    pub replica: u32,
    /// View the vote belongs to.
    pub view: u64,
    /// Round the vote belongs to.
    pub round: u64,
    /// Digest of the value voted for.
    pub value_digest: Digest,
    /// The keyed commitment under the replica's key.
    pub commitment: Digest,
}

impl Vote {
    /// Canonical byte length of one vote row.
    pub const ENCODED_LEN: usize = 4 + 8 + 8 + 32 + 32;

    /// The zero vote (padding for unused capacity slots).
    pub const ZERO: Self = Self {
        replica: 0,
        view: 0,
        round: 0,
        value_digest: [0u8; 32],
        commitment: [0u8; 32],
    };

    /// The keyed commitment over `(replica, view, round, value_digest)`.
    pub fn commitment_for(
        replica: u32,
        view: u64,
        round: u64,
        value_digest: &Digest,
        key: &[u8; 32],
    ) -> Digest {
        Sha256::digest_parts(&[
            VOTE_DOMAIN,
            key,
            &replica.to_le_bytes(),
            &view.to_le_bytes(),
            &round.to_le_bytes(),
            value_digest,
        ])
    }

    /// Sign a vote under `key` (produce its keyed commitment).
    pub fn sign(replica: u32, view: u64, round: u64, value_digest: Digest, key: &[u8; 32]) -> Self {
        let commitment = Self::commitment_for(replica, view, round, &value_digest, key);
        Self {
            replica,
            view,
            round,
            value_digest,
            commitment,
        }
    }

    /// Whether the commitment recomputes correctly under `key`.
    pub fn attests_under(&self, key: &[u8; 32]) -> bool {
        self.commitment
            == Self::commitment_for(self.replica, self.view, self.round, &self.value_digest, key)
    }

    /// Write the canonical vote bytes (little-endian integers, no floats).
    pub fn write_bytes<S: Sink>(&self, out: &mut S) {
        out.put(&self.replica.to_le_bytes());
        out.put(&self.view.to_le_bytes());
        out.put(&self.round.to_le_bytes());
        out.put(&self.value_digest);
        out.put(&self.commitment);
    }
}
