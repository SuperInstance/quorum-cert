# PRE-REGISTRATION ERRATUM 1 — quorum-cert 0.1.0 (PRE-MEASUREMENT)

Status: issued BEFORE the first cargo test of this crate ran. No measurement
of any kind had been taken when this erratum was written. The original
PRE-REGISTRATION.md and its sha256 sidecar are UNTOUCHED
(sha256 3b8b94cf954ddf00ec4670b20d76a73a82fe178faf9851527078a4b81e24dc4d).
This is a drafting-error correction, not a post-measurement re-tune; after the
first test, neither file may be edited.

## The drafting error

Original K1a froze: "replica 0 votes twice (same view, different values) ...
Expected: Forged(QC-EQUIVOCATION)". The same document freezes the check order
... -> WrongView -> WrongRound -> ValueMismatch -> Equivocation -> ...
A second vote carrying a DIFFERENT value digest (with a valid MAC over its own
digest) violates ValueMismatch BEFORE the equivocation pass runs, so the named
check would be QC-VALUE-MISMATCH, not QC-EQUIVOCATION. The two frozen clauses
are mutually unsatisfiable as drafted.

## The correction (frozen with the battery, before first test)

- K1a (corrected construction): replica 0 votes twice in the same view with
  the SAME value digest (both MACs valid, both matching the certificate's
  value), plus enough other votes to reach quorum. Both per-vote passes
  succeed; the equivocation pass fires. Expected: Forged(QC-EQUIVOCATION),
  replica 0 named. This is the brief's K1 "double-vote by one replica".
- K1a-prime (added, covers the different-values construction): replica 0
  votes twice in the same view with DIFFERENT value digests, each MAC valid
  over its own digest. Expected: Forged(QC-VALUE-MISMATCH) — the first
  violated check in the frozen order. Still REFUSED with the exact check
  named, as brief K1 requires.

Nothing else changes: the check order, the classification, the threshold
rule, and every other kill/control stand exactly as frozen. Both K1a
constructions are refused; neither can be Committed.
