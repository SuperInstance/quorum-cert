//! The commitment certificate and its canonical QCERT1 encoding.

use crate::{Vote, CERT_DOMAIN, MAX_VOTES};
use honest_core::{next_head, Digest, Row, Sink};
use weight_journal::record::Hlc;

/// The stored claimed verdict: inert metadata, NEVER trusted. The verifier
/// re-derives the verdict and records any class mismatch separately.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Claim {
    /// The certificate claims commit.
    Committed,
    /// The certificate claims no commit.
    NotCommitted,
    /// The certificate claims forgery.
    Forged,
}

impl Claim {
    /// The stable wire byte.
    pub const fn byte(self) -> u8 {
        match self {
            Self::Committed => 0,
            Self::NotCommitted => 1,
            Self::Forged => 2,
        }
    }

    /// Parse a wire byte.
    pub const fn from_byte(b: u8) -> Option<Self> {
        match b {
            0 => Some(Self::Committed),
            1 => Some(Self::NotCommitted),
            2 => Some(Self::Forged),
            _ => None,
        }
    }
}

/// A commitment certificate over one `(view, round, value_digest)`.
///
/// Canonical row layout (magic `QCERT1`, little-endian integers, no
/// floats — the family's certificate-row conventions):
///
/// ```text
/// "QCERT1"            6 bytes
/// view                u64 LE
/// round               u64 LE
/// value_digest        32 bytes
/// prev_head           32 bytes
/// claimed             u8 (0=Committed, 1=NotCommitted, 2=Forged)
/// ts                  u64 LE (weight-journal Hlc word)
/// vote_count          u32 LE
/// votes               vote_count entries, each Vote::ENCODED_LEN bytes
/// ```
///
/// The certificate head is `honest_core::next_head(CERT_DOMAIN, prev_head,
/// cert)`: the certificate is one row on a domain-separated SHA-256 chain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Certificate {
    /// View this certificate commits in.
    pub view: u64,
    /// Round this certificate commits in.
    pub round: u64,
    /// Digest of the value the quorum signed.
    pub value_digest: Digest,
    /// Chain head of the predecessor commit (genesis head for the first).
    pub prev_head: Digest,
    /// Stored claimed verdict — re-derived, never trusted.
    pub claimed: Claim,
    /// Logical timestamp: a weight-journal `Hlc` word.
    pub ts: Hlc,
    votes: [Vote; MAX_VOTES],
    vote_count: u32,
}

impl Certificate {
    /// An empty certificate (no votes yet).
    pub fn new(
        view: u64,
        round: u64,
        value_digest: Digest,
        prev_head: Digest,
        claimed: Claim,
        ts: Hlc,
    ) -> Self {
        Self {
            view,
            round,
            value_digest,
            prev_head,
            claimed,
            ts,
            votes: [Vote::ZERO; MAX_VOTES],
            vote_count: 0,
        }
    }

    /// A certificate carrying `votes`; `None` if over capacity.
    pub fn with_votes(
        view: u64,
        round: u64,
        value_digest: Digest,
        prev_head: Digest,
        claimed: Claim,
        ts: Hlc,
        votes: &[Vote],
    ) -> Option<Self> {
        if votes.len() > MAX_VOTES {
            return None;
        }
        let mut c = Self::new(view, round, value_digest, prev_head, claimed, ts);
        let mut i = 0;
        while i < votes.len() {
            c.votes[i] = votes[i];
            i += 1;
        }
        c.vote_count = votes.len() as u32;
        Some(c)
    }

    /// Append a vote; `false` (unchanged) at capacity.
    pub fn push_vote(&mut self, vote: Vote) -> bool {
        if self.vote_count as usize >= MAX_VOTES {
            return false;
        }
        self.votes[self.vote_count as usize] = vote;
        self.vote_count += 1;
        true
    }

    /// The carried votes, in presentation order.
    pub fn votes(&self) -> &[Vote] {
        &self.votes[..self.vote_count as usize]
    }

    /// Number of carried votes.
    pub const fn vote_count(&self) -> u32 {
        self.vote_count
    }

    /// The re-derived chain head of this certificate.
    pub fn head(&self) -> Digest {
        next_head(CERT_DOMAIN, &self.prev_head, self)
    }

    /// Canonical byte length of this certificate.
    pub fn encoded_len(&self) -> usize {
        6 + 8 + 8 + 32 + 32 + 1 + 8 + 4 + self.vote_count as usize * Vote::ENCODED_LEN
    }

    /// Write the canonical QCERT1 bytes.
    pub fn write_bytes<S: Sink>(&self, out: &mut S) {
        out.put(b"QCERT1");
        out.put(&self.view.to_le_bytes());
        out.put(&self.round.to_le_bytes());
        out.put(&self.value_digest);
        out.put(&self.prev_head);
        out.put(&[self.claimed.byte()]);
        out.put(&self.ts.0.to_le_bytes());
        out.put(&self.vote_count.to_le_bytes());
        let mut i = 0;
        while i < self.vote_count as usize {
            self.votes[i].write_bytes(out);
            i += 1;
        }
    }
}

impl Row for Certificate {
    fn encode<S: Sink>(&self, out: &mut S) {
        self.write_bytes(out);
    }
}
