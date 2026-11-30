# The Genesis Ceremony

The canonical genesis ceremony is the construction behind the log-foot
genesis: one call to `provenance_log::genesis::run` mints the standing
keys, the ephemeral binding pair, the genesis container, the VLAD, the
recovery shares, and the genesis entry, and returns the published set
only after the assembled entry passed its own structural gate and its
first-lock pairing run.

The construction is one unit. Every key, container, and entry builds in
memory before the call returns anything, so an aborted ceremony publishes
nothing: the caller keeps the error alone, and the minted secrets drop
out of scope with the call. The returned set publishes as one unit a
site adopts — the log, the VLAD, the first lock, the genesis entry, the
advanced primary key, and the t-of-n recovery shares.

## The ceremony steps

The ceremony runs the construction's steps over the caller's entropy
source. The suite of every ceremony signature is
`lamport-merkle-blake3-256-v1`, the constant the crate re-exports as
`GENESIS_SUITE`:

1. Mint the standing keys: the depth-1 two-leaf stateful primary pair
   and the depth-1 two-leaf stateful recovery pair, both of the
   ceremony suite.
2. Mint the ephemeral depth-1 two-leaf pair of the genesis binding. Its
   two leaves are leaf 0 and leaf 1 of the construction, and it signs
   exactly two signatures.
3. Compose the entry ops the ceremony fixes: one `update` op per
   standing key path, which installs the `/keys/recovery` value and the
   `/keys/primary` value into the log state.
4. Seal the canonical genesis verifier container over a throwaway
   genesis position. The container is the future VLAD's identity
   message, so the seal runs before the VLAD exists: the throwaway
   record shares its position values with the real record, because the
   record's content rule frames the ops region alone.
5. Mint the VLAD: leaf 0 signs the container's canonical
   verifier-container bytes combined, so the combined signature embeds
   the message bytes. Leaf 0 is the combined identity commit, the VLAD
   is its byte form, and the container bytes are `vlad.message()` — the
   log's first lock. The signing call leaves the pair's advanced
   leaf-1 state for the second signature.
6. Stage the real genesis entry over the real VLAD and compose its
   position record.
7. Prove possession of each standing key: one key-publication proof
   per standing key path, over the record the path names. Each proof
   consumes its key's leaf 0 and leaves the advanced leaf-1 state.
8. Split the recovery tier into its t-of-n secret-key shares right
   after its possession proof, over the advanced state the proof left,
   so every share's next signature is the leaf the split carried —
   leaf 1.
9. Seal the standing root lock the genesis entry presents, over the
   real record: the canonical standing program whose block pins the
   genesis entry's own position set and the `/keys/recovery` and
   `/keys/primary` anchor keys.
10. Mint the leaf-1 detached genesis authorization: the producer
    builder traces the container's absorb list over the producing
    mirror of the genesis pairing, squeezes the `genesis` challenge,
    and leaf 1 signs the traced message detached. The pair's advanced
    state drops right after this second and last signature, and no
    ephemeral material enters storage or outlives the call.
11. Assemble the genesis entry: the ops, the standing root lock, the
    genesis unlock, and the proofs map over the two key-publication
    proofs and the detached genesis authorization at the
    `/proofs/entry/` name.
12. Validate the assembled entry through the structural gate and the
    first-lock pairing run, and return the set.

## The leaf budget

Every stateful key of the construction holds a two-leaf budget, and the
leaf budget of the log is the rotation cadence of the consumption that
budget starts: two-leaf pools rotate per entry. Each published key pays
its own possession proof, and each rotation entry publishes its
successor key and its successor's possession proof, so the published
chain never runs ahead of an unpublished proof.

Inside the ceremony the budget spends as follows. The ephemeral pair
spends both leaves inside the ceremony: leaf 0 on the VLAD's combined
identity commit, leaf 1 on the detached genesis authorization, and the
advanced state drops after the second signature. The primary pair
spends leaf 0 on its publication proof, and the returned primary state
carries leaf 1 as the leaf of the log's next primary signature. The
recovery pair spends leaf 0 on its publication proof before the split,
so every recovery share signs at leaf 1, and the tier's first threshold
signature spends that leaf once; a further signature of the tier comes
from a rotation of the budget, not from a second spend of the same
leaf.

## The pairing model

Each entry's unlock container pairs with a governing lock container in
a two-stage run. The first entry pairs over the log's first lock: the
canonical genesis verifier container the VLAD signed, whose bytes the
log seeds from `vlad.message()`. The first-lock pairing checks leaf 0
first — the VLAD's combined identity commit, whose embedded message is
the container's own verifier-container bytes — and leaf 1 second, the
detached genesis authorization over the traced squeeze, and the closing
`and` reports the verdict only when both checks pass.

Every later entry pairs over the lock set the entry before it presents:
entry N's unlock pairs over entry N-1's lock set. The standing root
lock the genesis entry presents is that set for the second entry, and
the lock containers re-seal per authorized entry over the position
block, so the framed program bytes stay stable across the entries while
the block values carry the authorized entry's own position set. When a
governing set carries more than one container, the first verifying
pairing wins.

## The acceptance record

The log's site-side acceptance record opens with the publication
evidence's consumed leaves and nothing else: the gate export pins the
leaves the two key-publication proofs consumed at the ceremony, and the
returned log carries the seeded record.

A verify pass grows a working record of its own. The winning pairing's
export merges the positions its run consumed into the pass's cumulative
record, so a one-time position one entry consumed rejects every later
entry's pairing of the same pass. The next pass seeds again from the
log's persisted record, which only the gate's adoption commit grows, so
the genesis binding's leaves re-verify fresh in every replay.

The record is what a competing genesis rejects on. A proposed entry
that replays the adopted genesis's signed material carries publication
evidence whose leaves the adopted record already holds, and the record's
positions reject the entry fail-closed before any pairing runs.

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
   `record_recovery_share(&mut SignStateGuard, share_material)`, which
   reads the share's identifier and leaf index off the signature
   share's wire form and records the pair. The holder persists the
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
