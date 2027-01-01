# PRE-REGISTRATION — quorum-cert 0.1.0

Frozen: 2027-01-01T05:55:00Z (approx; exact freeze time recorded by the sha256
sidecar's mtime), BEFORE the first `cargo test` of this crate ran, and before
the verifier implementation was written. This file is never re-tuned after the
first measurement. If a frozen kill cannot be met, the deliverable reports
NOT-READY with the exact conflict; it does not edit this file.

Two-number law: every rate prints its denominator. Negatives are deliverables.

## 1. What this crate is

A no_std, zero-heap, zero-third-party-dependency verifier for BFT quorum /
commitment certificates. Given a certificate carrying votes over
(view, round, value_digest), it RE-DERIVES:

(a) quorum threshold met: >= 2f+1 distinct replicas with valid votes, exact
    integer arithmetic, cross-checked by exact i128 rational comparison
    votes/n > 2/3 (camel-exact), never floating point;
(b) no equivocation: at most one vote per replica per view (literal rule,
    stricter than protocols that re-vote across rounds within a view —
    disclosed);
(c) view/round monotonicity: (view, round) >= predecessor (view, round),
    lexicographic;
(d) the committed value is exactly the one the quorum signed: every vote's
    value_digest equals the certificate's value_digest;
(e) the certificate chains to its predecessor commit: prev_head equals the
    predecessor's re-derived chain head (or the genesis head for the first
    certificate), on a domain-separated SHA-256 chain (honest-core).

Three-valued verdict: Committed / NotCommitted(fault) / Forged(fault).
The stored claimed verdict is NEVER trusted; the re-derived verdict always
wins; a class mismatch is recorded as claim_mismatch metadata.
One receipt per verification event (accept or refuse) under the std feature.

## 2. Honest boundary (frozen claims)

- Verifies certificate arithmetic + equivocation + chaining. NOT liveness,
  NOT network delivery, NOT the consensus protocol, NOT a BFT engine.
- Stage-1 KEYED COMMITMENTS (MAC-like SHA-256 under per-replica 32-byte secret
  keys), NOT real signatures. Anyone holding a replica's key can forge its
  vote; there is no public-key verifiability. Real Ed25519 is stage-2.
- A Committed verdict means "this certificate is well-formed and
  quorum-backed", NEVER "the network agreed".
- Equivocation detection scope: within one certificate, and across
  certificates sharing a presented chain or a caller-threaded ViewLog.
  Separate verify calls without a shared ViewLog do not cross-check.
  Cross-chain fork detection beyond that is out of scope (Rank-7 organ's lane).
- Single-certificate verify trusts its predecessor anchor out of band, like a
  genesis anchor; the anchor must come from a trusted channel separate from
  the certificate stream. verify_chain from genesis re-derives every head.
- Votes are portable across certificates for the SAME (view, round, value):
  the vote MAC binds (replica, view, round, value_digest), not prev_head.
  Chain integrity is carried by the certificate head, which covers every vote
  byte. Replaying a vote for the same tuple commits the same value (harmless);
  a different value in the same view is equivocation and is caught.
- Strictness: ONE bad vote refuses the whole certificate. There is no
  "ignore bad votes" mode.

## 3. Composed organs (registry versions, verified on crates.io before pinning)

| crate | pinned | brief listed | note |
|---|---|---|---|
| receipt-ledger | =0.2.3 | 0.2.3 | std-only; optional, behind default std feature |
| honest-core | =0.1.2 | 0.1.4 | FORCED by receipt-ledger 0.2.3's exact pin =0.1.2 |
| weight-journal | =0.1.2 | 0.2.0 | FORCED by receipt-ledger 0.2.3's exact pin =0.1.2 |
| camel-exact | =0.3.0 | 0.3.0 | default-features off in no_std core |

Registry conflict disclosure: receipt-ledger 0.2.3 exact-pins honest-core
=0.1.2 and weight-journal =0.1.2; cargo cannot unify those with =0.1.4/=0.2.0
(fetch error preserved in evidence/). Functional delta of the forced downgrades
verified from published sources: honest-core 0.1.3 adds Admission (unused
here), 0.1.4 is prose/metadata-only (its CHANGELOG); weight-journal 0.2.0 adds
std-only GrowableJournal/NameTable — the no_std core including Hlc is
byte-identical between 0.1.2 and 0.2.0 (src diff). No capability used by this
crate is lost. All four organs declare MSRV 1.70; this crate inherits 1.70.

Zero third-party dependencies at the leaf: the only dependencies are the four
estate organs above (receipt-ledger's own transitive pins are the same
honest-core/weight-journal versions; its optional sig feature is NOT enabled).

## 4. Frozen construction rules

- MAX_REPLICAS = MAX_VOTES = 64. Fixed-capacity arrays; no heap in the core.
- Config: n == 3f+1 EXACTLY, f >= 1, n <= 64. Anything else: NotCommitted(Config).
- Vote MAC: SHA256(VOTE_DOMAIN || key[32] || replica u32 LE || view u64 LE ||
  round u64 LE || value_digest[32]), VOTE_DOMAIN = b"quorum-cert/vote/v1",
  via honest_core::Sha256::digest_parts.
- Certificate canonical row (QCERT1): magic "QCERT1"; view u64 LE; round u64 LE;
  value_digest[32]; prev_head[32]; claimed u8 (0=Committed, 1=NotCommitted,
  2=Forged); ts u64 LE (Hlc word); vote_count u32 LE; then vote_count votes,
  each: replica u32 LE, view u64 LE, round u64 LE, value_digest[32],
  commitment[32]. Integers little-endian, no floats (family convention).
- Certificate head: honest_core next_head(CERT_DOMAIN, prev_head, cert),
  CERT_DOMAIN = b"quorum-cert/cert/v1". Genesis head:
  genesis_head(CERT_DOMAIN, genesis).
- ViewLog: per-replica last ACCEPTED vote (view, round, value_digest).
  Records votes only from Committed certificates; refused certificates never
  write it. A vote whose replica already has an accepted vote in the SAME view
  is Equivocation, regardless of round/value.
- Check order (first violation named): Config -> Capacity (vote_count > n) ->
  UnknownReplica (id >= n) -> Commitment (MAC recompute) -> WrongView ->
  WrongRound -> ValueMismatch -> Equivocation (within-cert duplicate replica,
  or ViewLog same-view collision) -> BelowQuorum (distinct valid < 2f+1) ->
  ChainLink (prev_head != expected) -> Monotonicity ((view,round) < predecessor).
  A vote counts toward quorum only after its MAC and semantic checks pass.
- Classification (check-driven; consult change #1):
  Forged = {UnknownReplica, Commitment, WrongView, WrongRound, ValueMismatch,
  Equivocation, ChainLink, Monotonicity};
  NotCommitted = {Config, Capacity, BelowQuorum};
  all checks pass = Committed, whatever the stored claim says.
- Check wire codes: QC-CONFIG, QC-CAPACITY, QC-UNKNOWN-REPLICA, QC-COMMITMENT,
  QC-WRONG-VIEW, QC-WRONG-ROUND, QC-VALUE-MISMATCH, QC-EQUIVOCATION,
  QC-BELOW-QUORUM, QC-CHAIN-LINK, QC-MONOTONICITY.
- verify_chain: folds from genesis, re-derives every head, threads one ViewLog,
  stops at the FIRST non-Committed certificate and names its index.
- Receipts (std): one per verification event. Verdict mapping:
  Committed -> honest_core Verdict::Accept; NotCommitted -> Refuse(Evidence);
  Forged -> Refuse(Inconsistent). action_kind is a static label carrying the
  exact check code. Receipt payload digest = SHA-256 of the certificate's
  canonical QCERT1 bytes. Receipt ts = certificate ts (Hlc word); the ledger
  enforces Hlc order on push.

## 5. PRE-REGISTERED KILLS (never re-tuned)

REFUSED means: verdict is NotCommitted(fault) or Forged(fault) — never
Committed — and the exact violated check is named (wire code + offending
replica/index where applicable).

**K1 — forged quorum refused, exact check named.** Each forged certificate
below claims Committed (stored claim 0) and is otherwise honestly constructed
for config n=4, f=1 (q=3) unless stated:
- K1a double-vote: replica 0 votes twice (same view, different values), plus
  enough other votes to reach q. Expected: Forged(QC-EQUIVOCATION), replica 0.
- K1b below-threshold: only 2f = 2 distinct valid votes, claim Committed.
  Expected: NotCommitted(QC-BELOW-QUORUM), got=2 want=3, claim_mismatch=true.
- K1c wrong view: one vote carries view = cert.view + 1.
  Expected: Forged(QC-WRONG-VIEW), that replica named.
- K1d value mismatch: one vote's value_digest != cert.value_digest (its MAC
  recomputed correctly over ITS OWN digest, so the MAC passes and the binding
  check fires). Expected: Forged(QC-VALUE-MISMATCH).
- K1e tampered commitment: one vote's commitment bytes flipped (or re-signed
  under a wrong key). Expected: Forged(QC-COMMITMENT).

**K2 — quorum necessity + anti-vacuity.**
- K2a: certificate claiming Committed with fewer than 2f+1 distinct replicas
  fails (K1b is the n=4 instance; also run at n=7, f=2 and n=64, f=21).
- K2b: an honest certificate with exactly 2f+1 distinct valid votes passes:
  Committed, at n=4 (q=3), n=7 (q=5), n=64 (q=43). Exactly-threshold must pass;
  threshold-minus-one must fail. This is the anti-vacuity control: a verifier
  that refuses everything fails K2b.

**Controls (consult-added, frozen with the kills):**
- C1 empty certificate (0 votes), claim Committed: NotCommitted(QC-BELOW-QUORUM)
  got=0 want=q.
- C2 all votes from one replica: Forged(QC-EQUIVOCATION).
- C3 multi-fault priority: one cert with BOTH a bad MAC and a double-vote:
  Forged(QC-COMMITMENT) — MAC check precedes equivocation (framing defense).
- C4 framing defense: a garbage unauthenticated vote naming honest replica X
  with a wrong view: Forged(QC-COMMITMENT), NOT QC-WRONG-VIEW/QC-EQUIVOCATION
  (X cannot be framed without its key).
- C5 claim never trusted, both directions: honest cert with stored claim
  Forged -> Committed (claim_mismatch=true); K1e-style forgery with stored
  claim NotCommitted -> Forged(QC-COMMITMENT) (claim_mismatch=true).
- C6 chain: honest 3-cert chain (views/rounds advancing) all Committed, heads
  re-derived; mid-chain prev_head tamper -> Forged(QC-CHAIN-LINK) at the exact
  index; view/round reversal -> Forged(QC-MONOTONICITY) at the exact index;
  cross-cert equivocation (replica votes in view v in cert i and again in
  view v in cert j) -> Forged(QC-EQUIVOCATION) at cert j's index.
- C7 threshold sweep: for every f in 1..=21 (n=3f+1) and every distinct count
  0..=n, the integer rule (count >= 2f+1) and the exact-rational rule
  (count/n > 2/3) agree; boundary exact at 2f+1.
- C8 config refusals: n != 3f+1, f = 0, n > 64 -> NotCommitted(QC-CONFIG);
  vote_count > n -> NotCommitted(QC-CAPACITY).
- C9 determinism: same certificate verified twice -> identical verdict, head,
  and receipt bytes; ledger replay re-derives byte-identical image.
- C10 receipts: one receipt per verification event (accept AND refuse);
  ledger.verify(Some(anchor)) passes; a tampered receipt is localized to its
  exact index by the ledger verifier.

## 6. Two-number law (denominators frozen)

The kill battery presents a FIXED, enumerated set of forged and honest
certificates (counted in RESULTS.md, not estimated):
- forged_rejected / forged_presented — every K1/C3/C4/C5-forged/C6-forged
  certificate presented must be refused with its exact check named.
- honest_accepted / honest_presented — every K2b/C6-honest/C5-honest
  certificate presented must be Committed.
Both ratios must be 1.0 with their denominators printed; any miss is a
NOT-READY, not a re-tune.

## 7. House gates (all run, exact counts reported)

1. cargo test --locked (stable)
2. cargo +1.70.0 test --locked
3. cargo +1.101.0 clippy --all-targets -- -D warnings
4. cargo fmt --check
5. v3 Cargo.lock generated by cargo +1.70.0 generate-lockfile (MSRV < 1.78)
6. no_std proof: cargo +1.70.0 test --locked --no-default-features (core only)
TMPDIR=/home/proart/tmp for all cargo invocations.

## 8. Consult record

Model-diversity consult ran BEFORE this freeze: claude-haiku-4-5 and
gemini-3.5-flash (evidence/consult-claude.txt, consult-gemini.txt). Adopted
changes: check-driven classification; MAC-first check order; f>=1;
caller-threaded ViewLog; controls C1–C5; anchor-provenance docs. Rejected with
reason: prev_head inside vote MACs; global equivocation state; dropping the
stored claim field. Full record: evidence/CONSULT-RECORD.md.
