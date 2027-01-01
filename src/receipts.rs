//! One receipt per verification event (std feature).
//!
//! receipt-ledger is std-only, so the receipt layer lives behind the default
//! `std` feature; the `no_std` kernel verifies without receipts.

use crate::cert::Certificate;
use crate::chain::{BadCert, ChainReport};
use crate::config::{Config, KeyRing};
use crate::verdict::{Check, QuorumVerdict, Verification};
use crate::verify::{verify, PredecessorRef, VerifyCtx};
use crate::viewlog::ViewLog;
use crate::CERT_DOMAIN;
use honest_core::{genesis_head, Refusal, Sink, Verdict};
use receipt_ledger::{payload_sha256, Anchor, Ledger, OrderedPushError, Receipt};

struct VecSink(Vec<u8>);

impl Sink for VecSink {
    fn put(&mut self, bytes: &[u8]) {
        self.0.extend_from_slice(bytes);
    }
}

/// The canonical QCERT1 bytes of a certificate (the receipt payload).
pub fn canonical_bytes(cert: &Certificate) -> Vec<u8> {
    let mut sink = VecSink(Vec::with_capacity(cert.encoded_len()));
    cert.write_bytes(&mut sink);
    sink.0
}

/// The family verdict a quorum verdict maps onto.
const fn family_verdict(v: &QuorumVerdict) -> Verdict {
    match v {
        QuorumVerdict::Committed => Verdict::Accept,
        QuorumVerdict::NotCommitted(_) => Verdict::refuse(Refusal::Evidence),
        QuorumVerdict::Forged(_) => Verdict::refuse(Refusal::Inconsistent),
    }
}

/// Static action label carrying the exact check code.
const fn action_kind(v: &QuorumVerdict) -> &'static str {
    match v {
        QuorumVerdict::Committed => "qc-verify:ACCEPT",
        QuorumVerdict::NotCommitted(f) => match f.check {
            Check::Config => "qc-verify:REFUSE-EVIDENCE:QC-CONFIG",
            Check::Capacity => "qc-verify:REFUSE-EVIDENCE:QC-CAPACITY",
            Check::BelowQuorum => "qc-verify:REFUSE-EVIDENCE:QC-BELOW-QUORUM",
            _ => "qc-verify:REFUSE-EVIDENCE:QC-OTHER",
        },
        QuorumVerdict::Forged(f) => match f.check {
            Check::UnknownReplica => "qc-verify:REFUSE-INCONSISTENT:QC-UNKNOWN-REPLICA",
            Check::Commitment => "qc-verify:REFUSE-INCONSISTENT:QC-COMMITMENT",
            Check::WrongView => "qc-verify:REFUSE-INCONSISTENT:QC-WRONG-VIEW",
            Check::WrongRound => "qc-verify:REFUSE-INCONSISTENT:QC-WRONG-ROUND",
            Check::ValueMismatch => "qc-verify:REFUSE-INCONSISTENT:QC-VALUE-MISMATCH",
            Check::Equivocation => "qc-verify:REFUSE-INCONSISTENT:QC-EQUIVOCATION",
            Check::ChainLink => "qc-verify:REFUSE-INCONSISTENT:QC-CHAIN-LINK",
            Check::Monotonicity => "qc-verify:REFUSE-INCONSISTENT:QC-MONOTONICITY",
            _ => "qc-verify:REFUSE-INCONSISTENT:QC-OTHER",
        },
    }
}

fn receipt_for(cert: &Certificate, verdict: &QuorumVerdict) -> Receipt {
    Receipt::new(
        "quorum-cert",
        action_kind(verdict),
        payload_sha256(&canonical_bytes(cert)),
        family_verdict(verdict),
        cert.ts.0,
        None,
    )
}

/// A receipt ledger for certificate verifications: ONE receipt per
/// verification event, accepted or refused, hash-chained and Hlc-ordered.
pub struct QuorumLedger {
    ledger: Ledger,
}

impl QuorumLedger {
    /// A ledger over caller-declared genesis bytes, Hlc order check ON.
    pub fn new(genesis: &[u8]) -> Self {
        let mut ledger = Ledger::with_genesis(genesis);
        ledger.set_hlc_order_check(true);
        Self { ledger }
    }

    /// Verify one certificate and record its receipt. `Err` means the
    /// ledger refused the receipt (Hlc order or push law) and nothing was
    /// recorded; the verdict itself is available from [`verify`].
    pub fn verify_and_record(
        &mut self,
        cert: &Certificate,
        ctx: &VerifyCtx<'_>,
        log: Option<&mut ViewLog>,
    ) -> Result<Verification, OrderedPushError> {
        let v = verify(cert, ctx, log);
        self.ledger.push_with_order(receipt_for(cert, &v.verdict))?;
        Ok(v)
    }

    /// Verify a chain from genesis, recording one receipt per certificate
    /// up to and including the first refusal. Mirrors [`crate::verify_chain`]
    /// with receipts; stops at the first non-Committed certificate.
    pub fn verify_chain_and_record(
        &mut self,
        certs: &[Certificate],
        config: Config,
        keys: &KeyRing,
        genesis: &[u8],
        mut log: Option<&mut ViewLog>,
    ) -> Result<ChainReport, OrderedPushError> {
        let mut own_log = ViewLog::new();
        let mut prev_head = genesis_head(CERT_DOMAIN, genesis);
        let mut prev_view_round: Option<(u64, u64)> = None;
        let mut verified = 0u32;
        for (i, cert) in certs.iter().enumerate() {
            let predecessor = prev_view_round.map(|(view, round)| PredecessorRef {
                head: prev_head,
                view,
                round,
            });
            let ctx = VerifyCtx {
                config,
                keys,
                genesis,
                predecessor,
            };
            let v = match log.as_mut() {
                Some(l) => verify(cert, &ctx, Some(l)),
                None => verify(cert, &ctx, Some(&mut own_log)),
            };
            self.ledger.push_with_order(receipt_for(cert, &v.verdict))?;
            if !v.verdict.committed() {
                return Ok(ChainReport {
                    verified,
                    first_bad: Some(BadCert {
                        index: i as u32,
                        verdict: v.verdict,
                    }),
                });
            }
            prev_head = v.head;
            prev_view_round = Some((cert.view, cert.round));
            verified += 1;
        }
        Ok(ChainReport {
            verified,
            first_bad: None,
        })
    }

    /// The underlying receipt ledger.
    pub fn ledger(&self) -> &Ledger {
        &self.ledger
    }

    /// Mutable access to the underlying ledger. Mutating a stored receipt
    /// breaks the chain by design; [`Ledger::verify`] then names the exact
    /// bad record index (the tamper-localization demonstration).
    pub fn ledger_mut(&mut self) -> &mut Ledger {
        &mut self.ledger
    }

    /// The ledger's anchor, to be read out of band.
    pub fn anchor(&self) -> Anchor {
        self.ledger.anchor()
    }
}
