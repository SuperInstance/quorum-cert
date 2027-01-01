# quorum-cert

Someone hands you a certificate. It says: "a quorum of replicas committed
value X in view 7, round 2 — here are their votes, here is the link to the
previous commit, and here is our verdict: Committed."

You did not see the network. You do not know these replicas. You have no
reason to trust the verdict printed on the certificate — a forger can print
anything. What you *can* do is re-derive it. That is this crate: a small
`no_std` verifier that takes the certificate apart and checks, with exact
integer arithmetic and keyed commitments, whether the claim is backed.

```rust
use quorum_cert::{
    genesis_head, verify, Certificate, Claim, Config, KeyRing, QuorumLedger,
    QuorumVerdict, VerifyCtx, ViewLog, Vote, CERT_DOMAIN, Hlc, Sha256,
};

// Four replicas, one Byzantine fault tolerated: n = 3f+1 = 4, quorum = 2f+1 = 3.
let keys = KeyRing::new(&[[0x11; 32], [0x22; 32], [0x33; 32], [0x44; 32]]).unwrap();
let config = Config::new(4, 1).unwrap();
let genesis = b"outsider-demo";
let value = Sha256::digest_parts(&[b"pay-alice-100"]);

// Three distinct replicas sign the same (view, round, value).
let votes: Vec<Vote> = (0..3)
    .map(|r| Vote::sign(r, 7, 2, value, keys.key(r).unwrap()))
    .collect();
let cert = Certificate::with_votes(
    7, 2, value, genesis_head(CERT_DOMAIN, genesis),
    Claim::Committed, Hlc::new(1_700_000_000_000, 0).unwrap(), &votes,
).unwrap();

let ctx = VerifyCtx { config, keys: &keys, genesis, predecessor: None };
let mut log = ViewLog::new();
let v = verify(&cert, &ctx, Some(&mut log));
assert_eq!(v.verdict, QuorumVerdict::Committed);
assert!(!v.claim_mismatch);

// Now flip one byte of a vote's commitment. The keyed commitment no longer
// recomputes under that replica's key, and the exact check is named.
let mut bad_votes = votes.clone();
bad_votes[1].commitment[0] ^= 0x01;
let forged = Certificate::with_votes(
    7, 2, value, genesis_head(CERT_DOMAIN, genesis),
    Claim::Committed, Hlc::new(1_700_000_000_000, 1).unwrap(), &bad_votes,
).unwrap();
let v2 = verify(&forged, &ctx, None);
assert!(matches!(v2.verdict, QuorumVerdict::Forged(_)));
assert_eq!(v2.verdict.code(), "QC-COMMITMENT");

// Every verification event — accept or refuse — gets one hash-chained receipt.
let mut ledger = QuorumLedger::new(genesis);
ledger.verify_and_record(&cert, &ctx, None).unwrap();
ledger.verify_and_record(&forged, &ctx, None).unwrap();
assert_eq!(ledger.ledger().len(), 2);
assert!(ledger.ledger().verify(Some(&ledger.anchor())).is_ok());
```

## What it re-derives

1. **Quorum threshold.** At least `2f+1` distinct replicas with valid votes,
   where `n = 3f+1` exactly. The integer rule is cross-checked by an exact
   i128 rational comparison `votes/n > 2/3` (camel-exact). No floats anywhere.
2. **No equivocation.** At most one vote per replica per view — within the
   certificate, across a presented chain, and across calls that share a
   `ViewLog`. A second vote by the same replica in the same view is refused
   even if it repeats the same value: that is the frozen rule, stricter than
   protocols that re-vote across rounds within a view.
3. **View/round monotonicity.** `(view, round)` never steps backwards against
   the predecessor commit.
4. **Value binding.** Every vote's value digest equals the certificate's
   value digest: the committed value is exactly the one the quorum signed.
5. **Chaining.** `prev_head` equals the predecessor commit's re-derived head
   on a domain-separated SHA-256 chain (honest-core). `verify_chain`
   re-derives every head from genesis and names the first bad certificate by
   index.

The verdict is three-valued: `Committed`, `NotCommitted(fault)` for a
structural shortfall (bad config, over-capacity, below quorum), and
`Forged(fault)` for a binding or cryptographic failure (bad commitment,
equivocation, wrong view/round/value, unknown replica, broken link, backwards
step). Every refusal names the exact violated check. The stored claim on the
certificate is inert metadata: it never steers the verdict, and a mismatch is
reported as `claim_mismatch`.

## What it does NOT do (read this before trusting it)

- It verifies a certificate's **arithmetic + equivocation + chaining**. It is
  not liveness, not network delivery, not the consensus protocol, not a BFT
  engine. `Committed` means "this certificate is well-formed and
  quorum-backed" — never "the network agreed".
- Votes carry **stage-1 keyed commitments** (MAC-like SHA-256 under
  per-replica secret keys), not real signatures. Anyone holding a replica's
  key can forge its vote; there is no public-key verifiability. Real
  Ed25519 is stage-2.
- Equivocation detection covers the presented certificate/chain and any
  caller-threaded `ViewLog`. Separate verify calls without a shared log do
  not cross-check; global cross-chain fork detection is out of scope.
- Single-certificate `verify` trusts its predecessor anchor out of band, like
  a genesis anchor. Get that anchor from a trusted channel separate from the
  certificate stream, or use `verify_chain`, which re-derives every head.
- Votes are portable across certificates for the *same* (view, round, value):
  the vote MAC binds that tuple, not `prev_head`. Chain integrity is carried
  by the certificate head, which covers every vote byte. A different value in
  the same view is equivocation and is caught.
- Strict: one bad vote refuses the whole certificate. There is no
  "ignore bad votes" mode.

## Composition

Estate organs only, pinned by registry version; zero third-party dependencies:

| organ | pinned | supplies |
|---|---|---|
| honest-core | =0.1.2 | SHA-256, digests, domain-separated chain heads, Verdict/Refusal vocabulary |
| receipt-ledger | =0.2.3 | one hash-chained receipt per verification event (std feature) |
| camel-exact | =0.3.0 | exact i128 rational threshold cross-check |
| weight-journal | =0.1.2 | Hlc logical timestamp word |

honest-core and weight-journal pin to 0.1.2 because receipt-ledger 0.2.3
exact-pins those versions (cargo cannot unify `=0.1.2` with `=0.1.4`). The
deltas are additive or metadata-only for everything used here; the conflict
and its resolution are disclosed in `PRE-REGISTRATION.md` §3.

## Features and MSRV

- `std` (default): adds the receipt layer (`QuorumLedger`); receipt-ledger is
  std-only.
- `--no-default-features`: the same `no_std`, heap-free verification kernel,
  without receipts.
- MSRV 1.70 (all composed organs declare 1.70). `#![forbid(unsafe_code)]`.

The pre-registered kills (frozen before the first test, never re-tuned) live
in `PRE-REGISTRATION.md`; measured results with denominators in `RESULTS.md`.
