//! C9/C10: determinism, replay, one receipt per event, tamper localization,
//! Hlc order, unanchored honesty. Receipt layer is std-only.

#![cfg(feature = "std")]

mod common;

use common::*;
use quorum_cert::{Claim, Config, Outcome, QuorumLedger, QuorumVerdict, Verdict};
use receipt_ledger::replay::{replay, replay_checked};
use receipt_ledger::{Ledger, OrderedPushError, VerifyFault};

fn cfg4() -> Config {
    Config::new(4, 1).unwrap()
}

#[test]
fn c9_verify_twice_identical() {
    let keys = test_keys(4);
    let v = value(b"golden");
    let c = honest(
        &keys,
        7,
        2,
        v,
        genesis_prev(),
        ts(1_700_000_000_000, 0),
        &[0, 1, 2],
    );
    let a = quorum_cert::verify(
        &c,
        &ctx(cfg4(), &keys, None),
        Some(&mut quorum_cert::ViewLog::new()),
    );
    let b = quorum_cert::verify(
        &c,
        &ctx(cfg4(), &keys, None),
        Some(&mut quorum_cert::ViewLog::new()),
    );
    assert_eq!(a, b);
    assert_eq!(a.verdict, QuorumVerdict::Committed);
}

#[test]
fn c9_receipt_bytes_deterministic_replayable_decodable() {
    let keys = test_keys(4);
    let v = value(b"golden");
    let ok = honest(
        &keys,
        7,
        2,
        v,
        genesis_prev(),
        ts(1_700_000_000_000, 0),
        &[0, 1, 2],
    );
    let mut bad_votes = sign_votes(&keys, 7, 2, v, &[0, 1, 2]);
    bad_votes[1].commitment[0] ^= 0x01;
    let bad = cert(
        7,
        2,
        v,
        genesis_prev(),
        Claim::Committed,
        ts(1_700_000_000_000, 1),
        &bad_votes,
    );
    let ok3 = honest(
        &keys,
        7,
        2,
        v,
        genesis_prev(),
        ts(1_700_000_000_000, 2),
        &[0, 1, 2],
    );

    let mut l1 = QuorumLedger::new(GENESIS);
    let mut l2 = QuorumLedger::new(GENESIS);
    for l in [&mut l1, &mut l2] {
        l.verify_and_record(&ok, &ctx(cfg4(), &keys, None), None)
            .unwrap();
        l.verify_and_record(&bad, &ctx(cfg4(), &keys, None), None)
            .unwrap();
        l.verify_and_record(&ok3, &ctx(cfg4(), &keys, None), None)
            .unwrap();
    }
    assert_eq!(l1.ledger().to_bytes(), l2.ledger().to_bytes());
    assert_eq!(l1.anchor(), l2.anchor());

    let events: Vec<_> = l1.ledger().iter().map(|e| e.receipt).collect();
    replay_checked(l1.ledger(), &events).unwrap();
    let replayed = replay(GENESIS, &events);
    assert_eq!(replayed.to_bytes(), l1.ledger().to_bytes());

    let decoded = Ledger::from_bytes_with_genesis(GENESIS, &l1.ledger().to_bytes()).unwrap();
    assert!(decoded.verify(Some(&l1.anchor())).is_ok());
    assert_eq!(decoded.to_bytes(), l1.ledger().to_bytes());
}

#[test]
fn c10_one_receipt_per_event_exact_labels() {
    let keys = test_keys(4);
    let v = value(b"golden");
    let ok = honest(
        &keys,
        7,
        2,
        v,
        genesis_prev(),
        ts(1_700_000_000_000, 0),
        &[0, 1, 2],
    );
    let mut bad_votes = sign_votes(&keys, 7, 2, v, &[0, 1, 2]);
    bad_votes[1].commitment[0] ^= 0x01;
    let bad = cert(
        7,
        2,
        v,
        genesis_prev(),
        Claim::Committed,
        ts(1_700_000_000_000, 1),
        &bad_votes,
    );
    let below = cert(
        7,
        2,
        v,
        genesis_prev(),
        Claim::Committed,
        ts(1_700_000_000_000, 2),
        &sign_votes(&keys, 7, 2, v, &[0, 1]),
    );
    let ok2 = honest(
        &keys,
        8,
        1,
        v,
        genesis_prev(),
        ts(1_700_000_000_000, 3),
        &[0, 1, 2],
    );
    let mut wv = sign_votes(&keys, 9, 1, v, &[0, 1, 2]);
    wv[1] = quorum_cert::Vote::sign(1, 10, 1, v, keys.key(1).unwrap());
    let wrong_view = cert(
        9,
        1,
        v,
        genesis_prev(),
        Claim::Committed,
        ts(1_700_000_000_000, 4),
        &wv,
    );

    let mut ledger = QuorumLedger::new(GENESIS);
    for c in [&ok, &bad, &below, &ok2, &wrong_view] {
        ledger
            .verify_and_record(c, &ctx(cfg4(), &keys, None), None)
            .unwrap();
    }
    assert_eq!(ledger.ledger().len(), 5);
    let kinds: Vec<&str> = ledger
        .ledger()
        .iter()
        .map(|e| e.receipt.action_kind)
        .collect();
    assert_eq!(
        kinds,
        vec![
            "qc-verify:ACCEPT",
            "qc-verify:REFUSE-INCONSISTENT:QC-COMMITMENT",
            "qc-verify:REFUSE-EVIDENCE:QC-BELOW-QUORUM",
            "qc-verify:ACCEPT",
            "qc-verify:REFUSE-INCONSISTENT:QC-WRONG-VIEW",
        ]
    );
    let verdicts: Vec<Verdict> = ledger.ledger().iter().map(|e| e.receipt.verdict).collect();
    assert_eq!(
        verdicts,
        vec![
            Verdict::Accept,
            Verdict::refuse(receipt_ledger::Refusal::Inconsistent),
            Verdict::refuse(receipt_ledger::Refusal::Evidence),
            Verdict::Accept,
            Verdict::refuse(receipt_ledger::Refusal::Inconsistent),
        ]
    );
    assert!(ledger.ledger().verify(Some(&ledger.anchor())).is_ok());
}

#[test]
fn c10_tampered_receipt_localized_to_exact_index() {
    let keys = test_keys(4);
    let v = value(b"golden");
    let ok = honest(
        &keys,
        7,
        2,
        v,
        genesis_prev(),
        ts(1_700_000_000_000, 0),
        &[0, 1, 2],
    );
    let mut bad_votes = sign_votes(&keys, 7, 2, v, &[0, 1, 2]);
    bad_votes[1].commitment[0] ^= 0x01;
    let bad = cert(
        7,
        2,
        v,
        genesis_prev(),
        Claim::Committed,
        ts(1_700_000_000_000, 1),
        &bad_votes,
    );
    let ok2 = honest(
        &keys,
        8,
        1,
        v,
        genesis_prev(),
        ts(1_700_000_000_000, 2),
        &[0, 1, 2],
    );
    let mut ledger = QuorumLedger::new(GENESIS);
    for c in [&ok, &bad, &ok2] {
        ledger
            .verify_and_record(c, &ctx(cfg4(), &keys, None), None)
            .unwrap();
    }
    let anchor = ledger.anchor();
    // Tamper the middle receipt's stored verdict.
    ledger.ledger_mut().get_mut(1).unwrap().receipt.verdict = Verdict::Accept;
    match ledger.ledger().verify(Some(&anchor)) {
        Err(VerifyFault::Record { index, .. }) => assert_eq!(index, 1),
        other => panic!("expected Record fault at 1, got {:?}", other),
    }
}

#[test]
fn hlc_order_enforced_on_receipts() {
    let keys = test_keys(4);
    let v = value(b"golden");
    let first = honest(
        &keys,
        7,
        2,
        v,
        genesis_prev(),
        ts(1_700_000_000_000, 5),
        &[0, 1, 2],
    );
    let backdated = honest(
        &keys,
        8,
        1,
        v,
        genesis_prev(),
        ts(1_700_000_000_000, 4),
        &[0, 1, 2],
    );
    let mut ledger = QuorumLedger::new(GENESIS);
    ledger
        .verify_and_record(&first, &ctx(cfg4(), &keys, None), None)
        .unwrap();
    match ledger.verify_and_record(&backdated, &ctx(cfg4(), &keys, None), None) {
        Err(OrderedPushError::HlcOrder { previous, got }) => {
            assert_eq!(previous, ts(1_700_000_000_000, 5).0);
            assert_eq!(got, ts(1_700_000_000_000, 4).0);
        }
        other => panic!("expected HlcOrder refusal, got {:?}", other),
    }
    assert_eq!(ledger.ledger().len(), 1);
}

#[test]
fn unanchored_verify_is_never_plain_ok() {
    let keys = test_keys(4);
    let v = value(b"golden");
    let ok = honest(
        &keys,
        7,
        2,
        v,
        genesis_prev(),
        ts(1_700_000_000_000, 0),
        &[0, 1, 2],
    );
    let mut ledger = QuorumLedger::new(GENESIS);
    ledger
        .verify_and_record(&ok, &ctx(cfg4(), &keys, None), None)
        .unwrap();
    match ledger.ledger().verify(None) {
        Ok(Outcome::Unanchored { records }) => assert_eq!(records, 1),
        other => panic!("expected Unanchored, got {:?}", other),
    }
}
