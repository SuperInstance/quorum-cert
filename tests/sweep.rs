//! C7: exact-threshold sweep (integer rule == exact-rational rule).
//! C8: configuration and key-ring refusals.

mod common;

use camel_exact::Rat;
use common::*;
use quorum_cert::{verify, Check, Config, QuorumVerdict};

#[test]
// The frozen threshold rule is literally `count >= 2f+1` (PRE-REGISTRATION
// §4/§5); keep that form instead of clippy's `> 2f` rewrite.
#[allow(clippy::int_plus_one)]
fn c7_threshold_sweep_integer_and_rational_agree() {
    let mut instances = 0usize;
    let mut configs = 0usize;
    let v = value(b"golden");
    for f in 1..=21u32 {
        let n = 3 * f + 1;
        let cfg = Config::new(n, f).unwrap();
        let keys = test_keys(n);
        configs += 1;
        for d in 0..=n {
            let reps: Vec<u32> = (0..d).collect();
            let c = honest(
                &keys,
                1,
                1,
                v,
                genesis_prev(),
                ts(1_700_000_000_000, 0),
                &reps,
            );
            let out = verify(&c, &ctx(cfg, &keys, None), None);
            let integer_rule = d >= 2 * f + 1;
            let rational_rule = Rat::new(d as i128, n as i128).unwrap() > Rat::new(2, 3).unwrap();
            assert_eq!(integer_rule, rational_rule, "f={f} d={d}: rules disagree");
            assert_eq!(out.verdict.committed(), integer_rule, "f={f} d={d}");
            if !integer_rule {
                let fault = out.verdict.fault().unwrap();
                assert_eq!(fault.check, Check::BelowQuorum);
                assert_eq!((fault.got, fault.want), (d as u64, (2 * f + 1) as u64));
            }
            instances += 1;
        }
    }
    println!("threshold_sweep: {instances} instances over {configs} configs (f=1..=21, d=0..=n)");
    assert_eq!(configs, 21);
    assert_eq!(instances, 735);
}

#[test]
fn c8_config_and_keyring_refusals() {
    let keys4 = test_keys(4);
    let v = value(b"golden");
    let c = honest(
        &keys4,
        7,
        2,
        v,
        genesis_prev(),
        ts(1_700_000_000_000, 0),
        &[0, 1, 2],
    );
    let bad_configs = [
        Config { n: 5, f: 1 },   // n != 3f+1
        Config { n: 1, f: 0 },   // f = 0 degenerate
        Config { n: 67, f: 22 }, // over capacity
        Config { n: 4, f: 0 },   // f = 0
        Config { n: 7, f: 3 },   // n != 3f+1
    ];
    for bad in bad_configs {
        let out = verify(&c, &ctx(bad, &keys4, None), None);
        let f = out.verdict.fault().unwrap();
        assert_eq!(f.check, Check::Config, "config {:?}", bad);
        assert!(matches!(out.verdict, QuorumVerdict::NotCommitted(_)));
    }
    // Key ring does not match the configuration.
    let out = verify(&c, &ctx(Config::new(7, 2).unwrap(), &keys4, None), None);
    assert_eq!(out.verdict.fault().unwrap().check, Check::Config);
    // Valid controls.
    assert!(Config::new(4, 1).unwrap().valid());
    assert!(Config::new(7, 2).unwrap().valid());
    assert!(Config::new(64, 21).unwrap().valid());
    assert!(Config::new(5, 1).is_none());
    assert!(Config::new(1, 0).is_none());
}
