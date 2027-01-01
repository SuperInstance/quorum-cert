#![allow(dead_code)]

use quorum_cert::{
    genesis_head, Certificate, Claim, Config, Digest, Hlc, KeyRing, PredecessorRef, Sha256,
    VerifyCtx, Vote, CERT_DOMAIN,
};

pub const GENESIS: &[u8] = b"quorum-cert/test-genesis/v1";

pub fn test_keys(n: u32) -> KeyRing {
    let mut keys = Vec::new();
    for i in 0..n {
        keys.push(Sha256::digest_parts(&[
            b"quorum-cert/test-key/v1",
            &i.to_le_bytes(),
        ]));
    }
    KeyRing::new(&keys).unwrap()
}

pub fn value(tag: &[u8]) -> Digest {
    Sha256::digest_parts(&[b"quorum-cert/test-value/v1", tag])
}

pub fn ts(ms: u64, logical: u16) -> Hlc {
    Hlc::new(ms, logical).unwrap()
}

pub fn genesis_prev() -> Digest {
    genesis_head(CERT_DOMAIN, GENESIS)
}

pub fn sign_votes(
    keys: &KeyRing,
    view: u64,
    round: u64,
    val: Digest,
    replicas: &[u32],
) -> Vec<Vote> {
    replicas
        .iter()
        .map(|&r| Vote::sign(r, view, round, val, keys.key(r).unwrap()))
        .collect()
}

pub fn cert(
    view: u64,
    round: u64,
    val: Digest,
    prev: Digest,
    claimed: Claim,
    t: Hlc,
    votes: &[Vote],
) -> Certificate {
    Certificate::with_votes(view, round, val, prev, claimed, t, votes).unwrap()
}

pub fn honest(
    keys: &KeyRing,
    view: u64,
    round: u64,
    val: Digest,
    prev: Digest,
    t: Hlc,
    replicas: &[u32],
) -> Certificate {
    let votes = sign_votes(keys, view, round, val, replicas);
    cert(view, round, val, prev, Claim::Committed, t, &votes)
}

pub fn ctx(cfg: Config, keys: &KeyRing, predecessor: Option<PredecessorRef>) -> VerifyCtx<'_> {
    VerifyCtx {
        config: cfg,
        keys,
        genesis: GENESIS,
        predecessor,
    }
}

pub fn hex(d: &Digest) -> String {
    let mut s = String::new();
    for b in d {
        s.push_str(&format!("{:02x}", b));
    }
    s
}
