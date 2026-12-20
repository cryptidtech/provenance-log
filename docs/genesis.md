# The Genesis Ceremony

The canonical genesis ceremony is the trust root of a provenance log.
One call to `provenance_log::genesis::run` mints the standing keys, the
ephemeral binding pair, the genesis lock, the VLAD, the recovery shares,
and the genesis entry, and returns the published set only after the
assembled log passed its own replay.

The construction is one unit. Every key, lock, and entry builds in
memory before the call returns anything, so an aborted ceremony
publishes nothing: the caller keeps the error alone, and the minted
secrets drop out of scope with the call. The returned set publishes as
one unit a site adopts — the log, the VLAD, the genesis entry, the
advanced primary key, and the t-of-n recovery shares.

## The ceremony steps

The ceremony runs the construction's steps over the caller's entropy
source. The suite of every ceremony key is
`lamport-merkle-blake3-256-v1`, the constant the crate re-exports as
`GENESIS_SUITE`:

1. Mint the standing keys: the depth-1 two-leaf stateful primary pair
   and the depth-1 two-leaf stateful recovery pair, both of the
   ceremony suite.
2. Mint the ephemeral depth-1 two-leaf pair of the genesis binding. It
   signs exactly two signatures.
3. Seal the genesis lock: the canonical genesis lock
   (`transcripts::genesis_lock`) whose bytes value carries the
   ephemeral public key.
4. Mint the VLAD: leaf 0 of the binding pair signs the genesis lock's
   canonical bytes combined, so the combined signature embeds the lock
   it carries. The VLAD is that byte form, and the genesis lock's bytes
   are `vlad.message()`. The advanced leaf-1 state stays for the
   genesis proof.
5. Compose the ops the ceremony fixes: the lock-only `/entry` create
   op bound to the standing entry-authorization lock, the `/keys`
   folder bound to the standing entry-authorization lock, and the two
   key files `/keys/primary` and `/keys/recovery`, whose values are the
   published public key wire forms and whose locks bind the standing
   key-publication lock.
6. Stage the ops over an empty committed state, so the entry's build
   provers resolve every path over the state the ops create.
7. Build the entry through the build order. Each of the two
   `Publication`s carries its key path plus the key-publication lock
   and its prover, so the build stores each publication proof at the
   `/proofs/<path>` name of its path — `/proofs/keys/primary` and
   `/proofs/keys/recovery` for the standing keys. Each publication
   proof consumes its key's leaf 0. The build then runs the
   genesis prover over the entry value that carries the publication
   proofs, whose sign is the ephemeral leaf 1, and stores the proof at
   the `/proofs/entry` name.
8. Drop the ephemeral material. The advanced ephemeral state and the
   whole producing provider drop with the ceremony scope, and nothing
   the binding pair owns is ever persisted.
9. Take the leaf-1 successor states the publication proofs left out of
   the producer's persister. The primary's successor serves the log's
   next primary signature. The recovery's successor splits into its
   t-of-n secret-key shares.
10. Assemble the log and validate it: a fresh replay walks the log and
    runs the genesis lock over the genesis entry with a key-less
    verifier provider, and the ceremony rejects on the first failure.
11. Seed the site's opening ledger: the replay's consumed one-time
    record exports into the log's committed record, so every leaf the
    published proofs spent rejects a replay at the first append.

## The leaf budget

Every stateful key of the construction holds a two-leaf budget. Each
published key pays for its own key-publication proof: the primary
spends leaf 0 on its publication proof and leaf 1 on the log's next
primary signature. A rotation entry publishes the successor key and the
proof of the successor key, so the published chain never runs ahead of
an unpublished proof.

Inside the ceremony the budget spends as follows. The ephemeral pair
spends both leaves inside the ceremony: leaf 0 on the VLAD's combined
identity commit, leaf 1 on the genesis proof, and the advanced state
drops after the second signature. The primary pair and the recovery
pair each spend leaf 0 on their publication proof before their split or
return, so the primary's next signature is its leaf 1, and every
recovery share signs at leaf 1. A further signature of the tier comes
from a rotation of the budget, not from a second spend of the same
leaf.

## The two-role verification model

The genesis entry evaluates through the two roles of the container
model. The genesis lock is the entry-authorization lock of the first
entry, and its run evaluates as a verifier over an empty stack with a
fresh sponge and a check count of zero. The run resolves the `/entry`
reference over the replay state, checks the VLAD's embedded combined
signature first, then the detached genesis proof at `/proofs/entry`
against the same traced challenge, and the run reports its check count
when both checks pass. Each key-publication proof then runs its own
leaf run: the key-publication lock resolves the key content at the
file the publication op creates, and the proof binds the key to that
path under the entry's authorization.

Every later entry evaluates through the same two roles over the locks
the entry before it presents: the entry-authorization lock resolves
from the `/entry` node of the committed state, and the
key-publication locks resolve from the leaf nodes each publication op
creates. The entry carries exactly the locks it evaluates, and a
carried lock the entry does not evaluate rejects.

## The site ledger

The log's committed ledger (`Log::consumed_one_time`) is the record of
the one-time leaves the entries consumed. The ceremony seeds it with
the leaves the published proofs spent: the two leaf-0 publication
consumptions and the binding pair's leaf-1 genesis consumption. A later
append seeds its runs from that record, so a replayed leaf rejects
fail-closed before any run starts.

A verify pass grows a working record of its own from an empty ledger,
and each entry's runs merge the positions they consumed into the
pass's cumulative record, so a one-time position one entry consumed
rejects every later reuse of the same pass. The next pass seeds again
from the log's committed record, which only an accepted append grows,
so the genesis binding's leaves re-verify fresh in every replay.

The record is what a competing genesis rejects on. A proposed entry
that replays the adopted genesis's signed material carries proofs whose
leaves the adopted record already holds, and the positions reject the
entry fail-closed before any run starts.

## The recovery tier

The recovery tier is the threshold set the `/keys/recovery` anchor
backs. The ceremony takes the tier's threshold `t` and share count `n`
and splits the advanced two-leaf state into its t-of-n secret-key
shares, which return as part of the published set. The threshold floor
is two shares, and the share count is at least the threshold: a set
below either bound rejects with `ThresholdTooLow` or
`ShareCountBelowThreshold`.

The shares are real material in the holders' possession, the ceremony
holds no full-state copy of the split beyond the call, and each holder
keeps its share's own state. A share that signs does so at the leaf the
split carried, and the sign call returns the share's state untouched:
the holder alone decides when the share's state moves on.

A recovery signature combines `t` shares over the same challenge:

1. Each holder signs the challenge with its share.
2. The holder records the consumed leaf through
   `record_recovery_share(&mut SignStateGuard, recovery_public, share_material)`, which
   reads the share's identifier and leaf index off the signature
   share's wire form and records the pair over the recovery key it
   comes from. The holder persists the
   guard's export across the signatures it backs.
3. The `t` shares combine into the full threshold codec through the
   accumulator the signing view builds, and the combined signature
   verifies under the published `/keys/recovery` root.

A share whose leaf position the holder's record already holds is a
share replay, and the record rejects the leaf fail-closed with
`ShareLeafReuse { identifier, leaf }`.

## Errors

`GenesisError` reports the construction's own rejections:
`ThresholdTooLow` for a threshold below the two-share floor,
`ShareCountBelowThreshold` for a share count below the threshold,
`CeremonyFailed` with the failed step's name and the underlying error
for every other rejection, and `ShareLeafReuse` for a replayed share
leaf. An aborted ceremony publishes nothing and keeps no key material:
rerun the ceremony to mint fresh keys.

## Where to look

- `provenance_log::genesis` — the ceremony module. `run` is the entry
  point, `Genesis` is the published set, and `record_recovery_share`
  records a consumed share leaf. The tests live in the module.
- `provenance_log::GENESIS_SUITE` — the ceremony suite constant.
- `examples/genesis.rs` — one end-to-end ceremony plus replay walk:
  `cargo run --example genesis`.
- The specification document's "The Canonical Genesis Construction"
  section carries the normative text of the construction.
