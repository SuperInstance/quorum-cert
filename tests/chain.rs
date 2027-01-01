//! C6: chain verification, localization, cross-cert equivocation, ViewLog
//! boundary and poison defense.

mod common;

use common::*;
use quorum_cert::{
    verify, verify_chain, Check, Claim, Config, PredecessorRef, QuorumVerdict, ViewLog,
};

fn cfg4() -> Config {
    Config::new(4, 1).unwrap()
}

/// Three honest certificates, views 1 -> 2 -> 3, properly chained.
fn honest_chain(keys: &quorum_cert::KeyRing) -> Vec<quorum_cert::Certificate> {
    let v = value(b"golden");
    let c0 = honest(
        keys,
        1,
        1,
        v,
        genesis_prev(),
        ts(1_700_000_000_000, 0),
        &[0, 1, 2],
    );
    let c1 = honest(
        keys,
        2,
        1,
        v,
        c0.head(),
        ts(1_700_000_000_001, 0),
        &[0, 1, 2],
    );
    let c2 = honest(
        keys,
        3,
        1,
        v,
        c1.head(),
        ts(1_700_000_000_002, 0),
        &[1, 2, 3],
    );
    vec![c0, c1, c2]
}

#[test]
fn c6_honest_chain_all_committed_heads_rederived() {
    let keys = test_keys(4);
    let chain = honest_chain(&keys);
    let report = verify_chain(&chain, cfg4(), &keys, GENESIS, None);
    assert_eq!(report.verified, 3);
    assert!(report.first_bad.is_none());
    // Each link equals the predecessor's re-derived head.
    assert_eq!(chain[0].prev_head, genesis_prev());
    assert_eq!(chain[1].prev_head, chain[0].head());
    assert_eq!(chain[2].prev_head, chain[1].head());
}

#[test]
fn c6_mid_chain_prev_head_tamper_localized() {
    let keys = test_keys(4);
    let mut chain = honest_chain(&keys);
    chain[1].prev_head[0] ^= 0x01;
    let report = verify_chain(&chain, cfg4(), &keys, GENESIS, None);
    assert_eq!(report.verified, 1);
    let bad = report.first_bad.unwrap();
    assert_eq!(bad.index, 1);
    assert_eq!(bad.verdict.fault().unwrap().check, Check::ChainLink);
    assert!(matches!(bad.verdict, QuorumVerdict::Forged(_)));
}

#[test]
fn c6_view_reversal_localized() {
    let keys = test_keys(4);
    let mut chain = honest_chain(&keys);
    // cert2 steps back to view 0 (votes honestly re-signed for view 0).
    let v = value(b"golden");
    chain[2] = honest(
        &keys,
        0,
        1,
        v,
        chain[1].head(),
        ts(1_700_000_000_002, 0),
        &[1, 2, 3],
    );
    let report = verify_chain(&chain, cfg4(), &keys, GENESIS, None);
    assert_eq!(report.verified, 2);
    let bad = report.first_bad.unwrap();
    assert_eq!(bad.index, 2);
    let f = bad.verdict.fault().unwrap();
    assert_eq!(f.check, Check::Monotonicity);
    assert_eq!((f.got, f.want), (0, 2));
}

#[test]
fn c6_cross_cert_equivocation_localized() {
    let keys = test_keys(4);
    let v = value(b"golden");
    let c0 = honest(
        &keys,
        1,
        1,
        v,
        genesis_prev(),
        ts(1_700_000_000_000, 0),
        &[0, 1, 2],
    );
    // Same view 1, round advanced, same replicas: replica 0 votes twice in view 1.
    let c1 = honest(
        &keys,
        1,
        2,
        v,
        c0.head(),
        ts(1_700_000_000_001, 0),
        &[0, 1, 2],
    );
    let report = verify_chain(&[c0, c1], cfg4(), &keys, GENESIS, None);
    assert_eq!(report.verified, 1);
    let bad = report.first_bad.unwrap();
    assert_eq!(bad.index, 1);
    let f = bad.verdict.fault().unwrap();
    assert_eq!(f.check, Check::Equivocation);
    assert_eq!(f.replica, Some(0));
}

#[test]
fn viewlog_threaded_catches_cross_call_equivocation_fresh_log_does_not() {
    let keys = test_keys(4);
    let v = value(b"golden");
    let c0 = honest(
        &keys,
        1,
        1,
        v,
        genesis_prev(),
        ts(1_700_000_000_000, 0),
        &[0, 1, 2],
    );
    let c1 = honest(
        &keys,
        1,
        2,
        v,
        c0.head(),
        ts(1_700_000_000_001, 0),
        &[0, 1, 2],
    );
    let anchor = PredecessorRef {
        head: c0.head(),
        view: 1,
        round: 1,
    };

    let mut log = ViewLog::new();
    assert!(verify(&c0, &ctx(cfg4(), &keys, None), Some(&mut log))
        .verdict
        .committed());
    // Shared log: equivocation caught across calls.
    let out = verify(&c1, &ctx(cfg4(), &keys, Some(anchor)), Some(&mut log));
    assert_eq!(out.verdict.fault().unwrap().check, Check::Equivocation);
    // Fresh log / no log: disclosed boundary — no cross-check.
    let out_fresh = verify(
        &c1,
        &ctx(cfg4(), &keys, Some(anchor)),
        Some(&mut ViewLog::new()),
    );
    assert!(out_fresh.verdict.committed());
    let out_none = verify(&c1, &ctx(cfg4(), &keys, Some(anchor)), None);
    assert!(out_none.verdict.committed());
}

#[test]
fn viewlog_poison_defense_refused_cert_never_writes() {
    let keys = test_keys(4);
    let v = value(b"golden");
    let mut votes = sign_votes(&keys, 7, 2, v, &[0, 1, 2]);
    votes[1].commitment[0] ^= 0x01;
    let forged = cert(
        7,
        2,
        v,
        genesis_prev(),
        Claim::Committed,
        ts(1_700_000_000_000, 0),
        &votes,
    );
    let mut log = ViewLog::new();
    let out = verify(&forged, &ctx(cfg4(), &keys, None), Some(&mut log));
    assert!(!out.verdict.committed());
    assert!(log.last(0).is_none());
    assert!(log.last(1).is_none());
    // The honest certificate in the same view still passes: no poisoning.
    let ok = honest(
        &keys,
        7,
        2,
        v,
        genesis_prev(),
        ts(1_700_000_000_000, 0),
        &[0, 1, 2],
    );
    assert!(verify(&ok, &ctx(cfg4(), &keys, None), Some(&mut log))
        .verdict
        .committed());
    assert!(log.last(0).is_some());
}

#[test]
fn empty_chain_is_vacuously_clean() {
    let keys = test_keys(4);
    let report = verify_chain(&[], cfg4(), &keys, GENESIS, None);
    assert_eq!(report.verified, 0);
    assert!(report.first_bad.is_none());
}

#[test]
#[cfg(feature = "std")]
fn chain_receipts_one_per_cert_including_first_refusal() {
    let keys = test_keys(4);
    let mut chain = honest_chain(&keys);
    chain[1].prev_head[0] ^= 0x01;
    let mut ledger = quorum_cert::QuorumLedger::new(GENESIS);
    let report = ledger
        .verify_chain_and_record(&chain, cfg4(), &keys, GENESIS, None)
        .unwrap();
    assert_eq!(report.verified, 1);
    assert_eq!(report.first_bad.unwrap().index, 1);
    // One receipt for the accepted cert0, one for the refused cert1.
    assert_eq!(ledger.ledger().len(), 2);
    assert!(ledger.ledger().verify(Some(&ledger.anchor())).is_ok());
}
