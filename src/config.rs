//! Replica configuration and the stage-1 key ring.

use crate::MAX_REPLICAS;

/// A BFT configuration: `n` replicas tolerating `f` faults.
///
/// Frozen sizing rule: `n == 3f + 1` exactly, `f >= 1`,
/// `n <= MAX_REPLICAS`. The quorum threshold is `2f + 1` distinct
/// replicas with valid votes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Config {
    /// Number of replicas.
    pub n: u32,
    /// Number of tolerated Byzantine faults.
    pub f: u32,
}

impl Config {
    /// A validated configuration, or `None` if it breaks the sizing rule.
    pub const fn new(n: u32, f: u32) -> Option<Self> {
        let c = Self { n, f };
        if c.valid() {
            Some(c)
        } else {
            None
        }
    }

    /// The frozen sizing rule, computed in `u64` so it cannot overflow.
    pub const fn valid(&self) -> bool {
        self.f >= 1 && self.n <= MAX_REPLICAS as u32 && self.n as u64 == 3 * (self.f as u64) + 1
    }

    /// The quorum threshold `2f + 1`. Meaningful only for a valid config;
    /// computed in `u64` so it cannot overflow even for an invalid one.
    pub const fn quorum(&self) -> u32 {
        (2 * (self.f as u64) + 1) as u32
    }
}

/// Per-replica 32-byte secret keys: fixed capacity, no heap.
///
/// Stage-1 keyed commitments are MAC-like: anyone holding a replica's key
/// can forge its vote. This is NOT public-key cryptography (disclosed).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeyRing {
    keys: [[u8; 32]; MAX_REPLICAS],
    n: u32,
}

impl KeyRing {
    /// A key ring over `keys.len()` replicas; `None` if empty or over
    /// capacity.
    pub fn new(keys: &[[u8; 32]]) -> Option<Self> {
        if keys.is_empty() || keys.len() > MAX_REPLICAS {
            return None;
        }
        let mut ring = Self {
            keys: [[0u8; 32]; MAX_REPLICAS],
            n: keys.len() as u32,
        };
        let mut i = 0;
        while i < keys.len() {
            ring.keys[i] = keys[i];
            i += 1;
        }
        Some(ring)
    }

    /// Number of replicas this ring keys.
    pub const fn n(&self) -> u32 {
        self.n
    }

    /// The key of `replica`, or `None` if out of range.
    pub fn key(&self, replica: u32) -> Option<&[u8; 32]> {
        if replica < self.n {
            Some(&self.keys[replica as usize])
        } else {
            None
        }
    }
}
