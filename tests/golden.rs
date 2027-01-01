//! Golden vectors computed INDEPENDENTLY of the Rust implementation: a
//! Python script implementing the frozen QCERT1 layout and the honest-core
//! chain formulas (evidence/golden_oracle.py). Pins encoding, MACs, heads.

mod common;

use common::*;
use quorum_cert::{verify, Check, Claim, Config, QuorumVerdict};

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

const KEY0: &str = "174ed32494f3e0a26ce048412d88bc146900a748d189c1c3b9e79b468fd865e4";
const VALUE: &str = "1810428e66e796f8289f03ec09b385602a10c483f77afbb6e99929761ac4e866";
const GENESIS_HEAD: &str = "91a39a05bbbad03c20bd3a4cb25ea95864e3349896386082627c2e3fa52e323d";
const MAC0: &str = "b42d23d622578404fbb609cf7f1f1b0200fb876a65d5c9ae39293e9ad7260f91";
const MAC1: &str = "686df665f251e5075422c16ec424de4b458fe1ff755e1fc1cb8b1468cca79a39";
const MAC2: &str = "bba039f27dd06b926f080a8270b08be36bcdb2b52dd761fc2c0a56e55d401f66";
const HEAD: &str = "da50e32dd72fc40e934b921e979fb1c8f4cddafd508c76ff1a732719b50ba1c8";
const CERT_HEX: &str = "514345525431070000000000000002000000000000001810428e66e796f8289f03ec09b385602a10c483f77afbb6e99929761ac4e86691a39a05bbbad03c20bd3a4cb25ea95864e3349896386082627c2e3fa52e323d0000000068e5cf8b010300000000000000070000000000000002000000000000001810428e66e796f8289f03ec09b385602a10c483f77afbb6e99929761ac4e866b42d23d622578404fbb609cf7f1f1b0200fb876a65d5c9ae39293e9ad7260f9101000000070000000000000002000000000000001810428e66e796f8289f03ec09b385602a10c483f77afbb6e99929761ac4e866686df665f251e5075422c16ec424de4b458fe1ff755e1fc1cb8b1468cca79a3902000000070000000000000002000000000000001810428e66e796f8289f03ec09b385602a10c483f77afbb6e99929761ac4e866bba039f27dd06b926f080a8270b08be36bcdb2b52dd761fc2c0a56e55d401f66";

#[test]
#[cfg(feature = "std")]
fn golden_encoding_macs_and_head() {
    use quorum_cert::receipts::canonical_bytes;
    let keys = test_keys(4);
    assert_eq!(keys.key(0).unwrap().to_vec(), unhex(KEY0));
    let v = value(b"golden");
    assert_eq!(v.to_vec(), unhex(VALUE));
    assert_eq!(genesis_prev().to_vec(), unhex(GENESIS_HEAD));

    let c = honest(
        &keys,
        7,
        2,
        v,
        genesis_prev(),
        ts(1_700_000_000_000, 0),
        &[0, 1, 2],
    );
    assert_eq!(c.votes()[0].commitment.to_vec(), unhex(MAC0));
    assert_eq!(c.votes()[1].commitment.to_vec(), unhex(MAC1));
    assert_eq!(c.votes()[2].commitment.to_vec(), unhex(MAC2));

    let bytes = canonical_bytes(&c);
    assert_eq!(bytes.len(), 351);
    assert_eq!(c.encoded_len(), 351);
    assert_eq!(bytes, unhex(CERT_HEX));
    assert_eq!(c.head().to_vec(), unhex(HEAD));

    let out = verify(&c, &ctx(Config::new(4, 1).unwrap(), &keys, None), None);
    assert_eq!(out.verdict, QuorumVerdict::Committed);
    assert_eq!(out.head.to_vec(), unhex(HEAD));
}

#[test]
fn wire_codes_frozen() {
    assert_eq!(Check::Config.code(), "QC-CONFIG");
    assert_eq!(Check::Capacity.code(), "QC-CAPACITY");
    assert_eq!(Check::UnknownReplica.code(), "QC-UNKNOWN-REPLICA");
    assert_eq!(Check::Commitment.code(), "QC-COMMITMENT");
    assert_eq!(Check::WrongView.code(), "QC-WRONG-VIEW");
    assert_eq!(Check::WrongRound.code(), "QC-WRONG-ROUND");
    assert_eq!(Check::ValueMismatch.code(), "QC-VALUE-MISMATCH");
    assert_eq!(Check::Equivocation.code(), "QC-EQUIVOCATION");
    assert_eq!(Check::BelowQuorum.code(), "QC-BELOW-QUORUM");
    assert_eq!(Check::ChainLink.code(), "QC-CHAIN-LINK");
    assert_eq!(Check::Monotonicity.code(), "QC-MONOTONICITY");
    assert_eq!(QuorumVerdict::Committed.code(), "COMMITTED");
    assert_eq!(Claim::Committed.byte(), 0);
    assert_eq!(Claim::NotCommitted.byte(), 1);
    assert_eq!(Claim::Forged.byte(), 2);
    assert_eq!(Claim::from_byte(3), None);
}
