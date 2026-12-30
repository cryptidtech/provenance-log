# Run Semantics

This document describes the semantics of one verification run of the
9.0.0 design of the `provenance-log` crate. A run is the execution of
one lock's rules over one entry: the verifier folds the entry under
the labels the lock's binding carries, squeezes the challenge, and
evaluates the lock's checks in the order the lock lists them. The
`multi-proof` crate's `SECURITY.md` is the authority for the
container rules, the static stack-shape check, and the
verifier-chosen-transcript rule; this document adds only the
run-completion and grant rules that the log's replay enforces.

## The checks of one run, and no pass over their sum

The log reads no agreement over the sum of a run's checks. Each check
of the run evaluates alone, and its verdict decides the run by the
kind of the check:

- A plain check (`Check*`) ends the run at its first passing check,
  and the run continues over a failed plain check.
- A verify form (`Check*Verify`) records no pass of the run, either
  way. A failed verify form stops the run, and a passed verify form
  leaves the run to continue without a pass.

`CheckEqVerify` is the equality verify form: its operands are the
bytes the schedule carries, its equivalence is a fact the log reads
directly, and it is a verify form and not a pass carrier. No chain of
verify forms carries a pass: the passed equality of a verify form that
follows a failed plain check names the failed position of the run, and
never the pass the rule wants.

The pass the replay reads is the pass a plain check records: a
signature check, a threshold check, or a possession check whose
verdict the verifier can hold against the entry or the chain. The
grant rule of the locks reads the verifier transcript for those
checks, and nothing else carries a grant.

## The run that completes without a pass

When every check of a run evaluates to the end of the lock's list
while no plain check has passed, the run completes, and the completed
run carries no pass. The replay reads the completed run as the
rejection of the entry it serves: the entry that needed the run's
authorization rejects with
`the entry-authorization run ended without a success`
for its own authorization, and with
`the binding run <name> ended without a success`
for the run a binding change carries.

A call that reads the run's own completion as a success fails open.
The log does not: the run ends, its verdict stands, and the entry
rejects.

## The runs of one entry, and the genesis

One entry carries up to three kinds of run:

- Its own entry-authorization run, over the committed `/entry` lock.
- One leaf run per key publication the entry stages.
- The binding runs its lock changes carry, whose schedule the
  binding's own lock executes.

The binding change at a path carries the run of the binding the change
installs, except the change at the root: the root path carries no
required run, so the lock a root swap installs rides the
authorization run of the entry that follows it. Genesis authorization
is always `RunAuthority::Genesis`, whose ephemeral handle the resolve
carries: the genesis entry's authorization never reads the binding
the genesis itself installs.

## The VLAD slot of an entry

The slot an entry carries marks its place on the log line:

- The genesis entry carries the full VLAD whose combined commit proof
  the entry stages, and the resolve checks that commit against the
  VLAD the decode rebuilt.
- Every later entry carries the CID of the log VLAD under the
  entry-address digest rule: a CIDv1 over the vlad sigil whose digest
  rides the build's digest codec, the 64-octet `BLAKE3-512` output in
  the default build and the `SHA2-512` digest under `fips`.

The slot decode reads the leading codec of the slot frame and
branches on it: a `Codec::Vlad` lead decodes through the VLAD path —
the full-VLAD form the genesis slot carries — and reports the VLAD
decode rejection on failure, and every other lead decodes through the
CID path and reports the CID decode rejection on failure. The
accepted set does not change, because a CID cannot start with the
VLAD sigil: the slot decode no longer falls back from the VLAD path
to the CID path and drops the VLAD rejection it saw, so a corrupted
genesis slot reports the VLAD rejection.

The resolve recomputes the rule CID of the log VLAD for every later
entry and rejects a mismatch with the structured
`LogError::VladCidCodec`, so a later entry whose slot names another
identifying form, or whose digest codec is not the rule codec, never
joins. The verify walk and the fork candidate validation carry the
expected CID of the log VLAD in the `Option` form of `log_vlad_cid`:
the null VLAD names no CID and its expectation is `None`, and a
`None` expectation never equals an entry CID, so the append fast path
does not run for a null VLAD and the full path rejects the entry. A
log whose store holds the null VLAD rejects closed at its first
validation, and no later entry joins it. The readable log decode
rejects the null VLAD with a serde error: the readable form of the
VLAD itself rejects the null sentinel first, and the log's own
deserialize guards the same rule behind it. `LogError::MissingVlad`
is the rejection of the log builder, which refuses a missing or a
null VLAD. The `/vlad`
reference of a run resolves to the rule CID bytes the later slot
carries, and the readable serde form carries the `vlad` field at the
genesis entry and the `vlad_cid` field at every later entry.

## Where the log reads the rules

The facts of this document stand at:

- `src/context.rs`: the arms of `flow_check` and `flow_verify`, and
  the `evaluate` that decides a run from one verdict.
- `src/entry.rs`: the entry-address digest rule whose CID the later
  slots carry.
- `src/lock.rs`: the grant rule, whose scan reads the verifier
  transcript for the checks that carry a pass.
- `src/log.rs`: the authorization rejection of the replay, whose
  message names the run that ended without a success.
- `tests/security_audit.rs`: the two pins of the rules, whose probes
  install a root lock under the standing governance and ride the
  follow-up entry the lock authorizes.
