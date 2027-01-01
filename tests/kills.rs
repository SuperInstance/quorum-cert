//! Pre-registered kills K1/K2 and controls C1-C5, with the two-number law.
//! Frozen in PRE-REGISTRATION.md (+ ERRATUM 1) before the first test ran.

mod common;

use common::*;
use quorum_cert::{
    verify, Certificate, Check, Claim, Config, KeyRing, PredecessorRef, QuorumVerdict,
};

fn cfg4() -> Config {
    Config::new(4, 1).unwrap()
}

// ---------------------------------------------------------------- K1

#[test]
fn k1a_double_vote_same_value_refused_as_equivocation() {
    let keys = test_keys(4);
    let v = value(b"golden");
    // Replica 0 votes twice in view 7 (same value), plus 1 and 2: 4 votes.
    let votes = sign_votes(&keys, 7, 2, v, &[0, 0, 1, 2]);
    let c = cert(
        7,
        2,
        v,
        genesis_prev(),
        Claim::Committed,
        ts(1_700_000_000_000, 0),
        &votes,
    );
    let out = verify(&c, &ctx(cfg4(), &keys, None), None);
    assert!(!out.verdict.committed());
    let f = out.verdict.fault().unwrap();
    assert_eq!(f.check, Check::Equivocation);
    assert_eq!(f.replica, Some(0));
    assert_eq!(f.index, Some(1));
    assert!(matches!(out.verdict, QuorumVerdict::Forged(_)));
    assert!(out.claim_mismatch);
}

#[test]
fn k1a_prime_double_vote_different_values_refused_as_value_mismatch() {
    let keys = test_keys(4);
    let v = value(b"golden");
    let v2 = value(b"other");
    // Replica 0's second vote carries a different value, MAC valid over it.
    let mut votes = sign_votes(&keys, 7, 2, v, &[0, 1, 2]);
    votes.insert(
        1,
        quorum_cert::Vote::sign(0, 7, 2, v2, keys.key(0).unwrap()),
    );
    let c = cert(
        7,
        2,
        v,
        genesis_prev(),
        Claim::Committed,
        ts(1_700_000_000_000, 0),
        &votes,
    );
    let out = verify(&c, &ctx(cfg4(), &keys, None), None);
    assert!(!out.verdict.committed());
    let f = out.verdict.fault().unwrap();
    // Frozen check order: ValueMismatch precedes the equivocation pass.
    assert_eq!(f.check, Check::ValueMismatch);
    assert_eq!(f.replica, Some(0));
    assert!(matches!(out.verdict, QuorumVerdict::Forged(_)));
}

#[test]
fn k1b_below_threshold_refused_with_numbers() {
    let keys = test_keys(4);
    let v = value(b"golden");
    let votes = sign_votes(&keys, 7, 2, v, &[0, 1]); // 2f = 2 < q = 3
    let c = cert(
        7,
        2,
        v,
        genesis_prev(),
        Claim::Committed,
        ts(1_700_000_000_000, 0),
        &votes,
    );
    let out = verify(&c, &ctx(cfg4(), &keys, None), None);
    assert_eq!(
        out.verdict,
        QuorumVerdict::NotCommitted(quorum_cert::Fault {
            check: Check::BelowQuorum,
            replica: None,
            index: None,
            got: 2,
            want: 3,
        })
    );
    assert!(out.claim_mismatch);
}

#[test]
fn k1c_wrong_view_refused() {
    let keys = test_keys(4);
    let v = value(b"golden");
    let mut votes = sign_votes(&keys, 7, 2, v, &[0, 1, 2]);
    votes[1] = quorum_cert::Vote::sign(1, 8, 2, v, keys.key(1).unwrap());
    let c = cert(
        7,
        2,
        v,
        genesis_prev(),
        Claim::Committed,
        ts(1_700_000_000_000, 0),
        &votes,
    );
    let out = verify(&c, &ctx(cfg4(), &keys, None), None);
    let f = out.verdict.fault().unwrap();
    assert_eq!(f.check, Check::WrongView);
    assert_eq!(f.replica, Some(1));
    assert_eq!((f.got, f.want), (8, 7));
    assert!(matches!(out.verdict, QuorumVerdict::Forged(_)));
}

#[test]
fn k1d_value_not_matching_signed_digest_refused() {
    let keys = test_keys(4);
    let v = value(b"golden");
    let mut votes = sign_votes(&keys, 7, 2, v, &[0, 1, 2]);
    // MAC valid over the OTHER digest: the binding check must fire.
    votes[1] = quorum_cert::Vote::sign(1, 7, 2, value(b"other"), keys.key(1).unwrap());
    let c = cert(
        7,
        2,
        v,
        genesis_prev(),
        Claim::Committed,
        ts(1_700_000_000_000, 0),
        &votes,
    );
    let out = verify(&c, &ctx(cfg4(), &keys, None), None);
    let f = out.verdict.fault().unwrap();
    assert_eq!(f.check, Check::ValueMismatch);
    assert_eq!(f.replica, Some(1));
    assert!(matches!(out.verdict, QuorumVerdict::Forged(_)));
}

#[test]
fn k1e_tampered_commitment_refused() {
    let keys = test_keys(4);
    let v = value(b"golden");
    let mut votes = sign_votes(&keys, 7, 2, v, &[0, 1, 2]);
    votes[1].commitment[0] ^= 0x01;
    let c = cert(
        7,
        2,
        v,
        genesis_prev(),
        Claim::Committed,
        ts(1_700_000_000_000, 0),
        &votes,
    );
    let out = verify(&c, &ctx(cfg4(), &keys, None), None);
    let f = out.verdict.fault().unwrap();
    assert_eq!(f.check, Check::Commitment);
    assert_eq!(f.replica, Some(1));
    assert!(matches!(out.verdict, QuorumVerdict::Forged(_)));
}

#[test]
fn k1e_wrong_key_signature_refused() {
    let keys = test_keys(4);
    let v = value(b"golden");
    let mut votes = sign_votes(&keys, 7, 2, v, &[0, 1, 2]);
    votes[1] = quorum_cert::Vote::sign(1, 7, 2, v, keys.key(2).unwrap());
    let c = cert(
        7,
        2,
        v,
        genesis_prev(),
        Claim::Committed,
        ts(1_700_000_000_000, 0),
        &votes,
    );
    let out = verify(&c, &ctx(cfg4(), &keys, None), None);
    assert_eq!(out.verdict.fault().unwrap().check, Check::Commitment);
}

// ---------------------------------------------------------------- K2

#[test]
fn k2a_claiming_commit_without_quorum_fails_at_three_configs() {
    for (n, f) in [(4u32, 1u32), (7, 2), (64, 21)] {
        let cfg = Config::new(n, f).unwrap();
        let keys = test_keys(n);
        let v = value(b"golden");
        let q = 2 * f + 1;
        let reps: Vec<u32> = (0..q - 1).collect();
        let votes = sign_votes(&keys, 7, 2, v, &reps);
        let c = cert(
            7,
            2,
            v,
            genesis_prev(),
            Claim::Committed,
            ts(1_700_000_000_000, 0),
            &votes,
        );
        let out = verify(&c, &ctx(cfg, &keys, None), None);
        assert!(!out.verdict.committed(), "n={n}");
        let fault = out.verdict.fault().unwrap();
        assert_eq!(fault.check, Check::BelowQuorum);
        assert_eq!((fault.got, fault.want), ((q - 1) as u64, q as u64));
    }
}

#[test]
fn k2b_honest_exact_quorum_passes_at_three_configs() {
    for (n, f) in [(4u32, 1u32), (7, 2), (64, 21)] {
        let cfg = Config::new(n, f).unwrap();
        let keys = test_keys(n);
        let v = value(b"golden");
        let q = 2 * f + 1;
        let reps: Vec<u32> = (0..q).collect();
        let c = honest(
            &keys,
            7,
            2,
            v,
            genesis_prev(),
            ts(1_700_000_000_000, 0),
            &reps,
        );
        let out = verify(&c, &ctx(cfg, &keys, None), None);
        assert_eq!(out.verdict, QuorumVerdict::Committed, "n={n}");
        assert!(!out.claim_mismatch);
    }
}

// ------------------------------------------- controls C1-C5

#[test]
fn c1_empty_certificate_below_quorum() {
    let keys = test_keys(4);
    let v = value(b"golden");
    let c = cert(
        7,
        2,
        v,
        genesis_prev(),
        Claim::Committed,
        ts(1_700_000_000_000, 0),
        &[],
    );
    let out = verify(&c, &ctx(cfg4(), &keys, None), None);
    let f = out.verdict.fault().unwrap();
    assert_eq!(f.check, Check::BelowQuorum);
    assert_eq!((f.got, f.want), (0, 3));
}

#[test]
fn c2_all_votes_one_replica_equivocation() {
    let keys = test_keys(4);
    let v = value(b"golden");
    let votes = sign_votes(&keys, 7, 2, v, &[0, 0, 0]);
    let c = cert(
        7,
        2,
        v,
        genesis_prev(),
        Claim::Committed,
        ts(1_700_000_000_000, 0),
        &votes,
    );
    let out = verify(&c, &ctx(cfg4(), &keys, None), None);
    assert_eq!(out.verdict.fault().unwrap().check, Check::Equivocation);
}

#[test]
fn c3_multi_fault_names_commitment_first() {
    let keys = test_keys(4);
    let v = value(b"golden");
    // BOTH a double vote (replica 0) and a bad MAC (replica 1).
    let mut votes = sign_votes(&keys, 7, 2, v, &[0, 0, 1]);
    votes[2].commitment[3] ^= 0x80;
    let c = cert(
        7,
        2,
        v,
        genesis_prev(),
        Claim::Committed,
        ts(1_700_000_000_000, 0),
        &votes,
    );
    let out = verify(&c, &ctx(cfg4(), &keys, None), None);
    let f = out.verdict.fault().unwrap();
    assert_eq!(f.check, Check::Commitment);
    assert_eq!(f.replica, Some(1));
}

#[test]
fn c4_garbage_vote_cannot_frame_honest_replica() {
    let keys = test_keys(4);
    let v = value(b"golden");
    // Garbage vote naming honest replica 1: wrong view AND bad MAC.
    let mut votes = sign_votes(&keys, 7, 2, v, &[0, 1, 2]);
    let mut garbage = quorum_cert::Vote::sign(1, 99, 2, v, keys.key(1).unwrap());
    garbage.commitment = [0xAB; 32];
    votes.push(garbage);
    let c = cert(
        7,
        2,
        v,
        genesis_prev(),
        Claim::Committed,
        ts(1_700_000_000_000, 0),
        &votes,
    );
    let out = verify(&c, &ctx(cfg4(), &keys, None), None);
    let f = out.verdict.fault().unwrap();
    // MAC first: replica 1 is NOT framed for WrongView/Equivocation.
    assert_eq!(f.check, Check::Commitment);
    assert_eq!(f.replica, Some(1));
}

#[test]
fn c5_claim_never_trusted_both_directions() {
    let keys = test_keys(4);
    let v = value(b"golden");
    let votes = sign_votes(&keys, 7, 2, v, &[0, 1, 2]);
    // Honest certificate lying that it is Forged: still Committed.
    let honest_liar = cert(
        7,
        2,
        v,
        genesis_prev(),
        Claim::Forged,
        ts(1_700_000_000_000, 0),
        &votes,
    );
    let out = verify(&honest_liar, &ctx(cfg4(), &keys, None), None);
    assert_eq!(out.verdict, QuorumVerdict::Committed);
    assert!(out.claim_mismatch);
    // Forgery lying that it is NotCommitted: still Forged, exact check named.
    let mut bad = votes.clone();
    bad[1].commitment[0] ^= 0x01;
    let forged_liar = cert(
        7,
        2,
        v,
        genesis_prev(),
        Claim::NotCommitted,
        ts(1_700_000_000_000, 0),
        &bad,
    );
    let out2 = verify(&forged_liar, &ctx(cfg4(), &keys, None), None);
    assert!(matches!(out2.verdict, QuorumVerdict::Forged(_)));
    assert_eq!(out2.verdict.fault().unwrap().check, Check::Commitment);
    assert!(out2.claim_mismatch);
}

// ------------------------------------------- two-number battery

struct ForgedCase {
    name: &'static str,
    cert: Certificate,
    cfg: Config,
    keys: KeyRing,
    pred: Option<PredecessorRef>,
    expected: Check,
}

struct HonestCase {
    name: &'static str,
    cert: Certificate,
    cfg: Config,
    keys: KeyRing,
    pred: Option<PredecessorRef>,
}

fn forged_battery() -> Vec<ForgedCase> {
    let k4 = test_keys(4);
    let k7 = test_keys(7);
    let k64 = test_keys(64);
    let c4 = cfg4();
    let c7 = Config::new(7, 2).unwrap();
    let c64 = Config::new(64, 21).unwrap();
    let v = value(b"golden");
    let g = genesis_prev();
    let t = ts(1_700_000_000_000, 0);
    let mk = |votes: Vec<quorum_cert::Vote>, claimed: Claim| cert(7, 2, v, g, claimed, t, &votes);
    let mut cases = Vec::new();
    let mut add = |name: &'static str,
                   cert: Certificate,
                   cfg: Config,
                   keys: KeyRing,
                   pred: Option<PredecessorRef>,
                   expected: Check| {
        cases.push(ForgedCase {
            name,
            cert,
            cfg,
            keys,
            pred,
            expected,
        });
    };

    add(
        "k1a_double_vote_same_value",
        mk(sign_votes(&k4, 7, 2, v, &[0, 0, 1, 2]), Claim::Committed),
        c4,
        k4,
        None,
        Check::Equivocation,
    );
    let mut dv = sign_votes(&k4, 7, 2, v, &[0, 1, 2]);
    dv.insert(
        1,
        quorum_cert::Vote::sign(0, 7, 2, value(b"other"), k4.key(0).unwrap()),
    );
    add(
        "k1a_prime_double_vote_diff_value",
        mk(dv, Claim::Committed),
        c4,
        k4,
        None,
        Check::ValueMismatch,
    );
    add(
        "k1b_below_threshold_n4",
        mk(sign_votes(&k4, 7, 2, v, &[0, 1]), Claim::Committed),
        c4,
        k4,
        None,
        Check::BelowQuorum,
    );
    let mut wv = sign_votes(&k4, 7, 2, v, &[0, 1, 2]);
    wv[1] = quorum_cert::Vote::sign(1, 8, 2, v, k4.key(1).unwrap());
    add(
        "k1c_wrong_view",
        mk(wv, Claim::Committed),
        c4,
        k4,
        None,
        Check::WrongView,
    );
    let mut vm = sign_votes(&k4, 7, 2, v, &[0, 1, 2]);
    vm[1] = quorum_cert::Vote::sign(1, 7, 2, value(b"other"), k4.key(1).unwrap());
    add(
        "k1d_value_mismatch",
        mk(vm, Claim::Committed),
        c4,
        k4,
        None,
        Check::ValueMismatch,
    );
    let mut tc = sign_votes(&k4, 7, 2, v, &[0, 1, 2]);
    tc[1].commitment[0] ^= 0x01;
    add(
        "k1e_tampered_commitment",
        mk(tc, Claim::Committed),
        c4,
        k4,
        None,
        Check::Commitment,
    );
    let mut wk = sign_votes(&k4, 7, 2, v, &[0, 1, 2]);
    wk[1] = quorum_cert::Vote::sign(1, 7, 2, v, k4.key(2).unwrap());
    add(
        "k1e_wrong_key",
        mk(wk, Claim::Committed),
        c4,
        k4,
        None,
        Check::Commitment,
    );
    add(
        "c1_empty",
        mk(Vec::new(), Claim::Committed),
        c4,
        k4,
        None,
        Check::BelowQuorum,
    );
    add(
        "c2_all_one_replica",
        mk(sign_votes(&k4, 7, 2, v, &[0, 0, 0]), Claim::Committed),
        c4,
        k4,
        None,
        Check::Equivocation,
    );
    let mut mf = sign_votes(&k4, 7, 2, v, &[0, 0, 1]);
    mf[2].commitment[3] ^= 0x80;
    add(
        "c3_multi_fault",
        mk(mf, Claim::Committed),
        c4,
        k4,
        None,
        Check::Commitment,
    );
    let mut fr = sign_votes(&k4, 7, 2, v, &[0, 1, 2]);
    let mut garbage = quorum_cert::Vote::sign(1, 99, 2, v, k4.key(1).unwrap());
    garbage.commitment = [0xAB; 32];
    fr.push(garbage);
    add(
        "c4_framing",
        mk(fr, Claim::Committed),
        c4,
        k4,
        None,
        Check::Commitment,
    );
    let mut fc = sign_votes(&k4, 7, 2, v, &[0, 1, 2]);
    fc[1].commitment[0] ^= 0x01;
    add(
        "c5_forged_claim_notcommitted",
        mk(fc, Claim::NotCommitted),
        c4,
        k4,
        None,
        Check::Commitment,
    );
    let mut ur = sign_votes(&k4, 7, 2, v, &[0, 1]);
    // Replica 4 does not exist in the 4-replica ring; the id check fires
    // before any key lookup, so the commitment bytes are irrelevant.
    ur.push(quorum_cert::Vote::sign(4, 7, 2, v, k4.key(0).unwrap()));
    add(
        "unknown_replica",
        mk(ur, Claim::Committed),
        c4,
        k4,
        None,
        Check::UnknownReplica,
    );
    let mut wr = sign_votes(&k4, 7, 2, v, &[0, 1, 2]);
    wr[1] = quorum_cert::Vote::sign(1, 7, 3, v, k4.key(1).unwrap());
    add(
        "wrong_round",
        mk(wr, Claim::Committed),
        c4,
        k4,
        None,
        Check::WrongRound,
    );
    let reps7: Vec<u32> = (0..4).collect();
    add(
        "k2a_below_threshold_n7",
        cert(
            7,
            2,
            v,
            g,
            Claim::Committed,
            t,
            &sign_votes(&k7, 7, 2, v, &reps7),
        ),
        c7,
        k7,
        None,
        Check::BelowQuorum,
    );
    let reps64: Vec<u32> = (0..42).collect();
    add(
        "k2a_below_threshold_n64",
        cert(
            7,
            2,
            v,
            g,
            Claim::Committed,
            t,
            &sign_votes(&k64, 7, 2, v, &reps64),
        ),
        c64,
        k64,
        None,
        Check::BelowQuorum,
    );
    let mut bad_prev = g;
    bad_prev[0] ^= 0x01;
    add(
        "chain_link_tampered",
        cert(
            7,
            2,
            v,
            bad_prev,
            Claim::Committed,
            t,
            &sign_votes(&k4, 7, 2, v, &[0, 1, 2]),
        ),
        c4,
        k4,
        None,
        Check::ChainLink,
    );
    let anchor = PredecessorRef {
        head: g,
        view: 9,
        round: 0,
    };
    add(
        "monotonicity_reversal",
        mk(sign_votes(&k4, 7, 2, v, &[0, 1, 2]), Claim::Committed),
        c4,
        k4,
        Some(anchor),
        Check::Monotonicity,
    );
    add(
        "capacity_over_n",
        mk(sign_votes(&k4, 7, 2, v, &[0, 1, 2, 3, 0]), Claim::Committed),
        c4,
        k4,
        None,
        Check::Capacity,
    );
    add(
        "config_bad_sizing",
        mk(sign_votes(&k4, 7, 2, v, &[0, 1, 2]), Claim::Committed),
        Config { n: 5, f: 1 },
        k4,
        None,
        Check::Config,
    );
    cases
}

fn honest_battery() -> Vec<HonestCase> {
    let k4 = test_keys(4);
    let k7 = test_keys(7);
    let k64 = test_keys(64);
    let c4 = cfg4();
    let c7 = Config::new(7, 2).unwrap();
    let c64 = Config::new(64, 21).unwrap();
    let v = value(b"golden");
    let g = genesis_prev();
    let t = ts(1_700_000_000_000, 0);
    let mut cases = Vec::new();
    let mut add = |name: &'static str,
                   cert: Certificate,
                   cfg: Config,
                   keys: KeyRing,
                   pred: Option<PredecessorRef>| {
        cases.push(HonestCase {
            name,
            cert,
            cfg,
            keys,
            pred,
        });
    };
    add(
        "k2b_exact_quorum_n4",
        honest(&k4, 7, 2, v, g, t, &[0, 1, 2]),
        c4,
        k4,
        None,
    );
    let r7: Vec<u32> = (0..5).collect();
    add(
        "k2b_exact_quorum_n7",
        honest(&k7, 7, 2, v, g, t, &r7),
        c7,
        k7,
        None,
    );
    let r64: Vec<u32> = (0..43).collect();
    add(
        "k2b_exact_quorum_n64",
        honest(&k64, 7, 2, v, g, t, &r64),
        c64,
        k64,
        None,
    );
    add(
        "n4_all_replicas",
        honest(&k4, 7, 2, v, g, t, &[0, 1, 2, 3]),
        c4,
        k4,
        None,
    );
    let votes = sign_votes(&k4, 7, 2, v, &[0, 1, 2]);
    add(
        "c5_honest_claim_forged",
        cert(7, 2, v, g, Claim::Forged, t, &votes),
        c4,
        k4,
        None,
    );
    add(
        "honest_claim_notcommitted",
        cert(7, 2, v, g, Claim::NotCommitted, t, &votes),
        c4,
        k4,
        None,
    );
    add(
        "genesis_view0_round0",
        honest(&k4, 0, 0, v, g, t, &[0, 1, 2]),
        c4,
        k4,
        None,
    );
    let anchor = PredecessorRef {
        head: g,
        view: 7,
        round: 2,
    };
    add(
        "successor_view_advance",
        honest(&k4, 8, 1, v, g, t, &[0, 1, 2]),
        c4,
        k4,
        Some(anchor),
    );
    let r7all: Vec<u32> = (0..7).collect();
    add(
        "n7_all_replicas",
        honest(&k7, 9, 9, v, g, t, &r7all),
        c7,
        k7,
        None,
    );
    cases
}

#[test]
fn two_number_law_kill_battery() {
    let forged = forged_battery();
    let honest = honest_battery();
    let mut forged_rejected = 0usize;
    for case in &forged {
        let out = verify(&case.cert, &ctx(case.cfg, &case.keys, case.pred), None);
        assert!(
            !out.verdict.committed(),
            "{}: FORGED CERT ACCEPTED",
            case.name
        );
        let f = out.verdict.fault().unwrap();
        assert_eq!(f.check, case.expected, "{}: wrong check named", case.name);
        let want_class = if case.expected.forged() {
            QuorumVerdict::Forged(f)
        } else {
            QuorumVerdict::NotCommitted(f)
        };
        assert_eq!(out.verdict, want_class, "{}: wrong class", case.name);
        forged_rejected += 1;
    }
    let mut honest_accepted = 0usize;
    for case in &honest {
        let out = verify(&case.cert, &ctx(case.cfg, &case.keys, case.pred), None);
        assert_eq!(
            out.verdict,
            QuorumVerdict::Committed,
            "{}: honest cert refused",
            case.name
        );
        honest_accepted += 1;
    }
    println!(
        "forged_rejected/forged_presented = {}/{}",
        forged_rejected,
        forged.len()
    );
    println!(
        "honest_accepted/honest_presented = {}/{}",
        honest_accepted,
        honest.len()
    );
    assert_eq!(forged_rejected, forged.len());
    assert_eq!(honest_accepted, honest.len());
    assert_eq!(forged.len(), 20);
    assert_eq!(honest.len(), 9);
}
