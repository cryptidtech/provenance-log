# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/).
This project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

The next release is 13.0.0.

### Added

- **The `/kem/` KEM key tree.** A log publishes its encryption keys
  under the reserved `/kem/` prefix: an update under `/kem/` carries one
  public `Multikey` whose codec sits in the KEM list of the build, the
  same list the provider's encapsulation gate seals to, so the pure
  post-quantum KEM rows publish in every build and the X25519 hybrid
  rows publish outside the `pqc` profile alone. The write rides the
  bindings that cover its path like any op and owes no possession run.
  A private key, a signing key, a plain X25519 key, a non-`Multikey`
  value, or a KEM codec the active profile leaves out rejects at the
  gate and at the typed ingest of the wire, with the new
  `ProposalError::KemPathNotMultikey`, `KemPathPrivateKey`, and
  `KemPathNotKemKey` variants. A delete under `/kem/` passes the rule,
  so a log retires an encryption key; no possession proof binds the
  tree, which is why the `/keys/` delete rule does not carry over. The
  key-return rule reads both trees: a KEM key a past entry replaced or
  deleted at any `/kem/` path cannot return at any `/keys/` or `/kem/`
  path (`LogError::KeyReturned`), so a leaked old encryption key is
  never reinstated. The retired set keys on the key material (codec and
  key-data attribute), not the full `Multikey` wire, so a retired key
  republished under another comment is still the same key and rejects;
  this tightens the `/keys/` rule of 10.0.0 the same way. The `/keys/` rules are unchanged, and the wire
  version stays at 9: the tree adds no wire form, and no log a 12.0.0
  verifier accepted carried a `Multikey` under `/kem/`.
- **Cross-profile readability of `/kem/`.** The KEM list differs per
  profile, and the ingest runs the rule at the decode, so an entry that
  publishes an X25519 hybrid key from a classic build does not decode
  under a `pqc` verifier, the default build: it rejects with
  `KemPathNotKemKey`. Build every writer and verifier of one log over
  the same profile, as the `pqc` default already asks.
- **HQC public keys pass the encapsulation gate.** `KEM_CODECS` carries
  `Hqc128Pub` 0x124a, `Hqc192Pub` 0x124b, and `Hqc256Pub` 0x124c after
  the sntrup rows in every build, the `pqc` profile included, since HQC
  is post-quantum: 20 codecs in the standard build and 16 under `pqc`.
  `encapsulate` seals to an HQC recipient through the multi-key HQC
  view, and `is_kem_codec` reports them as KEM codecs. HQC keys are
  bound to `hqc-kem =0.1.0-rc.3` through multi-key, the FIPS 207 initial
  public draft: a later hqc-kem release may change the key layout, and
  stored HQC private keys may need migration once FIPS 207 is final.
- **Three gate-pending HQC suites.** The scheme-suite registry carries
  `hqc-128-vg-v1`, `hqc-192-vg-v1`, and `hqc-256-vg-v1` after the sntrup
  rows, so every `KEM_CODECS` entry still pairs with a registered KEM
  suite in registry row order. Like the sntrup rows they carry no proof
  system and fail closed (`CAP_UNSET`). `SCHEME_SUITES` grows from 58 to
  61 rows.
- **`entry::vlad_cid`.** The public rule CID of a bare VLAD: the slot
  every entry above the genesis carries and `Entry::vlad_cid` returns,
  so an embedder that holds a VLAD alone names its log under the same
  digest rule the verify walk applies.

### Changed

- **`/kem/` is reserved.** 12.0.0 and every release before it accepted
  any non-`Multikey` value under `/kem/`, because the prefix carried no
  rule. A 12.0.0 log that used `/kem/` for plain data (a string, a
  nil, or bytes that decode to no `Multikey`) no longer decodes: the
  typed ingest rejects it with `KemPathNotMultikey`. The prefix is
  reserved from this release on, and the break ships as a minor because
  12.0.0 released on 2026-12-30 with no known log under the prefix.
- **The outside-tree rejection.** `ProposalError::MultikeyOutsideKeysPath`
  now names both reserved trees in its message: a `Multikey` value
  outside `/keys/` and `/kem/` rejects as before.
- **One value rule.** The keys rule of the gate and the typed ingest of
  the wire run one shared value rule over the staged operations, where
  the ingest mirrored the rule by hand.
- multi-key builds with its `hqc` feature, which multi-key 6.1.0 added and
  7.0.0 carries, so the HQC view backs the gate in every build.

### Tests

- An HQC-128/192/256 encapsulate round trip through the provider: the
  sealed output opens to the plaintext under the held key and fails
  against a foreign plaintext.
- `KEM_CODECS` admits the three HQC codecs in every build and follows
  the gate-pending KEM rows of the registry in order.
- The `scheme_suite` known-answer pins of the KEM list move to the
  20-codec list (regenerated with `PLOG_KAT_REGEN=1`), and the KEM
  counts move to 20 and 16.
- The `mixed_algorithms` suite: a stateless ML-DSA primary beside a
  merkle-Lamport recovery, in the `pqc` and the classic builds.
### Fixed

- **A mixed-algorithm standing set verifies.** The standing
  entry-authorization lock probes `/keys/recovery` before
  `/keys/primary`, and the provider aborted the run when the
  signature's algorithm did not pair with the probed key, so a log
  whose primary is stateless (ML-DSA, FN-DSA) and whose recovery is
  merkle-Lamport could never verify a primary-signed entry. The
  signature checks now report the pairing mismatch as a failed check
  (the new `ProviderError::AlgorithmMismatch { signature, key }` names
  the pair for callers of `signature::pair`), so the lock falls through
  to its next key: a primary-signed update and a recovery-signed
  rotation both verify over the mixed set, a signature that matches
  neither key fails every check and rejects the entry, a malformed
  signature or an unregistered codec still errors as before, and the
  precedence of the checks is unchanged (a recovery pass still beats a
  primary pass in fork choice). The `mixed_algorithms` suite pins the
  behaviour in the `pqc` and the classic builds.

## [12.0.0] - 2026-12-30

The audit-fix release. provenance-log moves to the new family majors —
multi-cid 0.9.0 (CID-07/CID-08), multi-key 7.0.0, multi-sig 6.0.0, and
multi-vlad 0.13.0 — and corrects the audit findings PL-20 through
PL-24 together with X3. The wire stays at version 9: a 12.0.0 reader
decodes the logs an 11.0.0 writer mints, and the pinned KAT vectors
are byte-identical.

### Security

- **PL-20.** The slot of an entry decodes by its leading codec: a
  `Codec::Vlad` lead takes the VLAD path and reports the VLAD
  rejection (`Error::Multivlad`), every other lead takes the CID
  path, and the accepted set does not change because a CID cannot
  start with the VLAD sigil. The old fallthrough masked the VLAD
  rejection of a VLAD-led slot as `MultiCid(Multihash(UnsupportedHash))`,
  and the entry-slot decode of the null sentinel rejects the same way.
- **PL-21.** The expected VLAD-CID of the verify walk and of
  `validate_fork_candidate` carries the `Option` form, and the private
  `log_vlad_cid_or_null` is gone: the six callers read
  `log_vlad_cid(..).ok()`. The `None` side never equals an entry CID.
- **X3.** The append fast path runs only when the expected slot is
  `Some` and matches: a null VLAD of the log closes the fast path and
  the full walk rejects the entry. The old code appended onto a
  null-VLAD log.
- **PL-22.** The readable proofs map holds one entry per name: a
  repeated proof name rejects with `EntryError::DuplicateProof`, the
  visitor stops at `MAX_PROOFS_PER_ENTRY`, every entry field and log
  field rejects a second occurrence with `duplicate_field`, and that
  closes the repeated-`proofs`-key route around the map guard. The
  tests decode from the string form, whose duplicates stay pairs.
- **PL-23.** `EntryError::InvalidVersion` and
  `LogError::InvalidVersion` carry the rejected version as `u64`, and
  the six cast sites drop their `as usize` truncation.
- **PL-24.** The probes pin the bytes after the genesis commit, the
  oversized VLAD message of a log frame (rejected as `InputTooLarge`
  before any allocation), and the wrong-codec CID of the verify walk.
  Probes 2 and 3 redden with their gate removed in a scratch copy, and
  probe 1 records the three-layer defense (trailing-byte rejection,
  transcript binding, commit-tail gate) its gate sits over.
- The shared changes land with the release: X4 (the pinned msrv and
  fuzz toolchains), XC-16 (the licenses gate with BSD-2-Clause and
  Unlicense), XC-11 (the CI trust model), XC-13 (the supported table
  names 12.0.x), and the postcard dev-dependency's default-feature
  chain gone from the lock (heapless 0.9.4 rides only the
  elliptic-curve-tools path).

provenance-log 12.0.0 is source-incompatible with 11.0.0 through the
family pin raise and the `InvalidVersion` payloads: update multi-cid,
multi-key, multi-sig, multi-vlad, and provenance-log together.

## [11.0.0] - 2026-12-28

The compact VLAD release. The VLAD is a multi-vlad 0.12 compact
identifier whose canonical wire no longer embeds the one-time key
material, the entry wire reads version 9, and the VLAD slot of an
entry carries the full VLAD at the genesis entry and the rule CID of
the log VLAD at every later entry.

**Migration note:** logs of 10.x do not decode under this release and
11.0.0 logs do not decode under a 10.x reader, because the VLAD bytes,
the entry bytes, and the CIDs change. Mint the site over this release
to carry the new wire, or keep a 10.x reader for 10.x logs.

### Added

- `Entry::vlad_cid` reads the rule CID of a later entry's slot, and
  the readable serde form carries the `vlad` field at the genesis
  entry and the `vlad_cid` field at every later entry.
- The keyed builder constructors stage the slot: `with_vlad` holds the
  genesis slot and `with_vlad_cid` holds the later slot, and each
  rejects the shape the other sequence position requires.

### Changed

- **Breaking:** the entry wire reads version 9. The VLAD slot holds
  the full VLAD at the genesis entry and the CID of the log VLAD at
  every later entry: a genesis entry with a CID slot and a later
  entry with a full slot reject, the multiformats frame checks the
  sigil against the sequence position, and the resolver recomputes
  the rule CID of the log VLAD under the entry-address digest rule
  and rejects a mismatch with the structured
  `LogError::VladCidCodec`. The genesis ceremony mints the VLAD
  through the advanced build, names its commit proof `vlad`, and the
  resolver checks the genesis commit against the decoded proof.
- **Breaking:** the VLAD is compact. Its canonical wire is a
  218-octet identifier instead of the 98,534-octet frame with the
  embedded one-time key, and the one-time key material of the
  genesis ceremony rides the proofs of the genesis entry.
- **Size:** the canonical frame of a later entry is 3,771 octets
  under the 10.0.0 fixture shape, down from 102,236 (−98,465 octets);
  the genesis entry is 208,076 (+224, the one-time material rides its
  proofs over the compact slot), and the whole four-entry log is
  220,025, down from 613,512.
- The `/vlad` context reference resolves the rule CID the entry's
  slot carries.

### Fixed

- The 1.101 clippy `FromStr` lint on the str parse impls (#22).

### Dependencies

- multi-vlad 0.11 → 0.12, whose compact VLAD form carries the
  compact identifiers and the advanced genesis build.
- multi-key 6 → 6.1 and multi-sig 5 → 5.0.1.
- CI: actions/checkout 4.4.0 → 7.0.1 (#20) and the
  dtolnay/rust-toolchain action pin update (#21).

## [10.0.0] - 2026-12-27

The hardening release. The MPC-in-the-head proof family is removed,
the fork resolution treats a reused one-time leaf as equivocation and
freezes the log at the contested position, the log decode takes the
canonical strict forms, and the shared run seed carries the one-time
record so the verify pass stops re-copying it for every run.

### Security

- **The MPCitH removal.** The `mpcith` feature, the `multi-mpcith`
  dependency, the proof family, the engine arms, the provider
  implementation, and the mpcith wire identifier are gone. A lock and
  a run whose check instructions carry the MPC-in-the-head pair
  reject at the decode in every build, the possession path of the
  one-time key encryption stays fail-closed, and the trait-required
  `check_mpcith` pair resolves to a structured rejection.
- **The fork equivocation rule.** The resolution collects the
  consumed key and leaf pairs of every candidate and of the incumbent
  at the position: a pair held by two of them makes the position
  contested. Every candidate drops, the incumbent and the later
  entries stay readable as read-only history, and `Log::verify`
  returns the structured `Contested { position, pairs }` while
  `verify_until` keeps the trusted state before the position. While
  the log is contested, one entry alone may land at the contested
  sequence number: the recovery-signed entry, which replaces the
  position, truncates the frozen history, and owes fresh
  `/keys/primary` and `/keys/recovery` keys. The resolution of the
  candidates does not depend on their order, and no rung compares a
  content identifier.
- **The strict decode.** Entries, logs, and keys reject trailing
  bytes and require `encode(decode(x)) == x`; the log decode requires
  the ascending link order; the lock frame rejects bytes after the
  multiproof; the `.` and `..` segments reject; a name segment
  rejects control characters.
- **The strict multikey publication.** The decode of a multikey
  publication takes the canonical re-encoding alone: it rejects an
  extension of a canonical key, and the one-time ledger keys itself
  on the canonical bytes.
- **The chain anchors.** Verification requires `foot` to be the
  genesis address and `head` to be the address of the highest
  sequence number; `try_append` rejects an existing link, requires
  `prev` to be the head, and requires the next sequence number; a
  fork candidate above the lipmaa range rejects, checked arithmetic
  guards the lipmaa walk, a candidate at the first position requires
  the genesis, and `try_append` enforces the entry count of the log.
- **The one-time rules.** A leaf is recorded only after a
  verification passed, under the key that matched. The fork and
  replace candidates validate against the site record minus the
  consumption of the incumbent. A run whose consumed pair is not in
  its seed rejects with the structured `StaleLeafSpent` error.
- **The grant rule.** Every binding is a grant, and every grant check
  carries its detail.
- **The rotation rules.** A key that a past entry replaced or retired
  at any `/keys/*` path cannot return at any `/keys/*` path; a key
  that stays unchanged at its path is not a return; a primary key
  outside the ceremony suite owes its rotation.
- **The signature rules.** The XMSS leaf index is read from the
  signature bytes and the `SigIndex` attribute must equal it; a
  combined signature over a foreign message rejects before a leaf
  records; a run with no pass rejects; and a verify form after a
  plain check cannot authorize.
- **The genesis leaf rule.** The VLAD signature of the genesis
  ceremony sits at leaf 0, the ceremony seeds the one-time ledger
  with the ephemeral leaf 0 pair, and the genesis pass uses leaf 1.

### Added

- `resolve_fork_with` and `try_replace_with` take the caller's
  provider factory.
- `Log::one_time_record` and `Log::restore_one_time_record` carry the
  site record of consumed pairs and contested positions. The decode
  rebuilds the record from the log's own entries, and the restore is
  add-only: an old record cannot un-spend a leaf the log shows.
- `PlogProvider::with_carry` and `PlogProvider::consumed_additions`
  carry the run seed and read the run's own additions.
- The `SEMANTICS.md` document carries the run-completion and grant
  rules of the run layer.
- The fuzz crate carries the targets of the entry decode, the log
  decode, and the log decode plus the bounded verify walk.
- The CI adds the `compat` test job and the scheduled audit and fuzz
  workflows, the committed `deny.toml` policy of the advisory and
  source gates, the SHA-pinned action references, the fork-PR guard
  of every self-hosted job, the `github-actions` scans of Dependabot,
  and the tracked corpus of the fuzz smoke.

### Changed

- **Breaking:** `ProviderFactory::for_run` now takes the shared
  one-time record as `Arc<OneTimePairs>` plus the run's carry, and
  `ProviderFactory::consumed` reports the run's own additions.
  `PlogProvider::with_seed` shares the seed by reference count.
- **Performance:** the replay shares the one-time record of a run
  instead of re-copying it for every run. A 10k-entry chain now
  verifies in about six seconds, and the 1k to 10k growth is linear
  (10.7x). The replay keeps no per-entry undo
  history, indexes the entries by sequence number, and appends
  against a cached verified state.
- The `Cargo.lock` is tracked, and the `.gitignore` no longer
  excludes it.

### Removed

- The `mpcith` feature and the `multi-mpcith` dependency.
- The `lipmaa` binary target and the `src/bin` tree.

## [9.0.0] - 2026-12-23

The verifier-only genesis release. The log reads wire version 8
alone, the genesis lock carries the verifier-only container, and the
combined commit of the VLAD checks against the ephemeral key of the
canonical container through the native VLAD check. The gate rules
evaluate in verification as well as in append, the `/keys/` path
binds the signing-key, delete, and MPC-in-the-head decode rules, the
rotation of the primary key joins the recovery rule, the ingest
types every proof and key it decodes, the `pqc` profile rides the
default build of this crate, and the multi-key split takes the
caller's RNG.

### Added

- **The verifier-only VLAD.** The genesis lock builds the
  verifier-only container of the genesis ceremony: its values are the
  ephemeral public key, the `/proofs/entry` and `/entry` references,
  the entry, and the sign message, and its table holds no prover
  value. The prover twin of the ceremony stays crate-private, and the
  published lock carries the verifier transcript alone.
- **The native VLAD check.** The log verification reads the container
  bytes out of the VLAD and checks the combined commit against the
  ephemeral public key of the canonical container: every build
  verifies the genesis VLAD over the public codec view the published
  log carries.
- **The standing root lock.** The genesis model loses its own root
  container rule: the genesis lock container carries no root of its
  own, and the root lock of the genesis entry is the standing
  entry-authorization lock whose check the genesis proof carries.
- **Wire version 8.** `Version::CURRENT` is 8, and 9.0.0 reads wire
  version 8 alone.
- **The gate rules in verification.** The key, binding-list, and
  collection-grant rules that `append` checked evaluate at every
  verification pass: the validate, the append replay, and the fork
  candidates run their gate rules ahead of the container runs.
- **The `/keys/` signing-key rule.** A `/keys/` publication whose
  value decodes to a codec outside the signing-key set rejects, and
  the rule runs ahead of the publication check, so the standing key
  path never carries a non-signing key.
- **The `/keys/` delete rule.** A `Delete` op whose path sits under
  `/keys/` rejects: the standing key publications of a log never
  delete.
- **The MPC-in-the-head decode rule.** A `/keys/` lock whose value
  carries the MPC-in-the-head check instructions fails the decode
  outside the `mpcith` feature: a log never decodes a check key its
  build cannot serve.
- **The primary rotation rule.** A primary-authorized entry owes the
  rotation it carries. When the committed `/keys/primary` is the
  ceremony-suite key the entry replaces, the entry must publish its
  successor under `/keys/primary`; a primary of another tier owes no
  publication, and the genesis entry, whose authorization predates
  the committed key, owes nothing.
- **The typed ingest.** The ingest types every value its rules bind:
  the op-following proof of the Multisig family carries its candidate
  keys typed, the `/keys/` publication decodes its value as a
  `Multikey`, the `LockAddress` rides the `Multihash` form, and a
  fork `Candidate` carries its declared key typed.

### Changed

- **Breaking — the `pqc` default.** The default build of this crate
  carries the post-quantum profile: the default `cargo test` and the
  crates.io default build the `pqc` codec views over the 64-octet
  digest forms. The `compat` feature has no effect while the profile
  is on, and the classic build (`--no-default-features --features
  std,serde,multiformats`) keeps the classic rows. A log built over
  one profile never verifies the proofs of a log built over the
  other: build every append-side and verify-side component over the
  same set.
- **The caller RNG of the split.** The threshold split runs
  `split_with_rng` over the RNG the caller hands it, and the genesis
  ceremony threads its randomness the same way, so a seeding call
  site reproduces the bytes of its ceremony.

### Removed

- **The read of wire version 7.** 9.0.0 reads only wire version 8,
  and the version-7 encode and decode paths leave. A version-7 log
  does not verify in 9.0.0, and it needs a new genesis: recreate the
  log from a fresh genesis ceremony, because no migration ships.

## [8.0.0] - 2026-12-23

The post-quantum hardening release. The log reads wire version 7
alone, the genesis lock mints over the one-time merkle `Lamport²`
keys of the `BLAKE3-512` family, the recovery path runs the threshold
lock, and a rotation publishes a fresh recovery key and a fresh
primary key. The provider seam opens to custom crypto providers, the
entry schedule replays root to leaf, and the possession channel runs
through the standing binding at `/keys`.

### Added

- **The generic provider seam.** `ProviderFactory` and its default
  construction `PlogProviders` are the seam the caller plugs its own
  `CryptoProvider` into. Every run of a build or a replay constructs
  its provider through the factory, over the run's purpose, and the
  factory returns the consumed provider state when the run collects
  its one-time leaves back into the ledger. The replay fixes the shape
  of the run — the order of the runs, the purposes, and the providers'
  calls — and the factory names only what the run builds.
- **The root-to-leaf schedule.** The entry's runs replay root to leaf
  over a fixed schedule: the binding at `/` runs one time per entry
  over the whole body with the `entry` proof, and each other binding
  runs one time per target in op order with its
  `op/<i>/lock/<j>`, `bind/<k>/lock/<j>`, or `unbind/<k>/lock/<j>`
  proof, root first and then in binding order. The first failed run
  stops the entry. A re-declared binding whose path and lock match one
  standing binding carries no run of its own.
- **The `/keys` possession lock.** The standing key-publication lock
  at `/keys` runs the possession proof of every key an entry
  publishes, under the name `op/<i>/lock/<j>`, and the possession
  verification runs under the verifier-chosen
  `CheckPossessionVerify` context. The possession challenge derives
  from the entry body, the op index, and the published key, and the
  two squeezes of one entry's two publications differ per op index.
  No integration flow replaces or removes the standing binding yet.
- **The proof cap of 256.** `MAX_PROOFS_PER_ENTRY` rises from 16 to
  256, and `TooManyProofs(count, 256)` reports the cap at every site:
  the builder checks before it signs, the binary decoder checks the
  proof count before it deserializes the proofs map, the readable
  decoder checks after the full proof map deserializes, and the
  verifier checks before it schedules the runs.

### Changed

- **Breaking — the dependency family.** The crate rides the published
  family with their default features off: `multi-codec` 4.2,
  `multi-hash` 5.1, `multi-key` 5.0, `multi-sig` 4.1, `multi-sponge`
  0.7, `multi-vlad` 0.10, `multi-mpcith` 0.6, `multi-cid` 0.7, and
  `multi-proof` 0.9.1.
- **The genesis keys.** The genesis ceremony mints its lock over the
  one-time merkle `Lamport²` keys of the `BLAKE3-512` family at depth
  one. The genesis lock and the combined commit of its VLAD carry the
  same bytes in every non-`pqc` build, and the `pqc` build's VLAD gate
  admits only the merkle rows. The same-suite rule of the key
  hierarchy narrows for the logs out of the ceremony: a standing key
  of a non-ceremony log needs one multikey decode, and never a
  downgrade, while a ceremony log holds its recovered keys to the full
  same-suite rule.
- **The threshold recovery.** The recovery path runs the threshold
  lock, and the tier rule of the key hierarchy holds the recoveries
  fail-closed: a rotation detail or a decode error fails the path.
- **The rotation rule.** A recovery entry publishes a fresh
  `/keys/recovery` key and a fresh `/keys/primary` key, and the entry's
  possession runs prove both. A partial rotation, a spent share, and a
  cryptographic-threshold miss reject.
- **The `pqc` profile.** `pqc` is a build-wide profile: the
  MPC-in-the-head proofs and the `hash_data` digests carry 64 octets,
  and a `pqc` build and a non-`pqc` build never verify the proofs of
  each other. The known-answer pins hold the plain and `fips` builds'
  bytes, and the transcript pin tests gate off the profile.
- **The possession proof names.** The possession proof of a published
  key carries the lock-run name `op/<i>/lock/<j>` in place of
  `op/<i>/possession`, and `possession_challenge` leaves the provider
  API: the possession contract is the `/keys` lock run the entry
  schedule orders.

### Removed

- **The read of wire version 6.** 8.0.0 reads only wire version 7, and
  the version-6 encode and decode paths leave. A 7.0.0 log does not
  verify in 8.0.0, and it needs a new genesis entry, because no
  migration ships.

## [7.0.0] - 2026-12-21

The hardening release, and the first crates.io release of the crate.
The version numbering follows the internal history of the branch, and
crates.io never carried the versions of the earlier sections. The
crate holds names and values, binds its locks to name paths, and
evaluates every entry root to leaf through the possession and
authorization runs. The crate carries one wire form: the multiformats
wire. The entry links, the entry address, and the log range ends are
CIDs.

### Added

- **The name-value store.** `Kvp` is the `BTreeMap<Key, Value>` store
  that holds only names and values, with the undo stack of its applied
  ops. A folder is a key prefix. The keys rule keeps a public
  `Multikey` under `/keys/`, and it rejects a non-key value there. The
  node kinds and the virtual `/entry` node leave the store.
- **The lock bindings.** The locks become the name-path-scoped binding
  list `LockBinding { path, lock }` of one sorted collection, and the
  proofs map keys over the indexed `ProofName` forms in place of
  paths. One canonical constructor sorts a binding list by path and
  rejects a duplicate path. The decoder rejects an unsorted list, a
  binding on a reserved path, and an unknown or out-of-range proof
  name.
- **The root-to-leaf evaluation.** The evaluation runs root to leaf
  over the binding list. The governing bindings are the locks list of
  the previous entry, so a binding cannot approve its own
  installation. The binding at `/` runs one time per entry over the
  whole body with the `entry` proof. Each other binding of a
  collection runs one time per target with the `op/<i>/lock/<j>`,
  `bind/<k>/lock/<j>`, or `unbind/<k>/lock/<j>` proof, and a
  collection rejects when one run fails. The binding at `/` must
  grant the `EventAuthorization` purpose, the exact-proofs rule holds
  the required names only, and the removal of the binding at `/`
  rejects.
- **The possession proofs.** The possession channel replaces the
  key-publication channel: an op that publishes a key carries the
  `op/<i>/possession` proof over the challenge that the entry body
  and the op index derive. A signature key proves possession through
  its ring, and an ML-KEM key proves possession through the KKW18 run
  under the `mpcith` feature.
- **The KEM possession limit.** A closed deviation stays: the
  possession proof of a KEM key rides the `multi-mpcith` 0.5 KKW18
  engine, and the engine caps what it verifies until the algorithm
  supports more. A KEM publication without the `mpcith` feature
  rejects with `PossessionUnsupported`.
- **The CID links.** The entry links `prev` and `lipmaa`, the entry
  address, and the `foot` and `head` of a `Log` are `multi_cid::Cid`
  values. The entry address is a CID version 1 over the
  `provenance-log-entry` target codec `0x1209` and the entry digest.
  The `Entries` map keys on the CID of each entry. The `check_link`
  gate passes the null link of a genesis entry, and it rejects a link
  of another version, target codec, or digest length. The
  `LockAddress` of the node state stays a framed multihash.

### Changed

- **Breaking — the dependency family.** The crate rides the published
  family with their default features off: `multi-codec` 4.1,
  `multi-util` 3.0, `multi-hash` 5.0, `multi-sig` 4.0, `multi-key`
  4.0, `multi-sponge` 0.6, `multi-transcript` 0.6, `multi-vlad` 0.9,
  `multi-mpcith` 0.5, and the new `multi-cid` 0.6. The `multi-proof`
  dependency moves from a path dependency to the published crate
  0.9.1. The test suite rides `postcard` 1.0.
- **Breaking — the sole multiformats wire form.** The crate carries
  one wire form: the multiformats frame. Entries and logs carry wire
  version 6, and the wires of versions 5 and earlier stop decoding.
  No compatibility path ships.
- **Breaking — the readable link shape.** The readable serde form of
  the links follows the CID form: the `prev`, `lipmaa`, `foot`,
  `head`, and address values carry the `cid` struct of the version
  codec, the encoding, and the hash.

### Removed

- **The VBARE wire form.** The crate loses the VBARE form end to end.
  The `vbare` feature with its `deprecated`, `legacy_chacha20_fallback`,
  and `wasm` aliases leaves the crate, with the `src/serde/vbare`
  frame code, the `schemas/vbare` messages, the `build.rs` file and
  its `vbare` and `vbare-compiler` build dependencies, and the
  `anyhow` dependency. The `WireForm` dispatch, its
  `DEFAULT_WIRE_FORM` plumbing, and the form fields of `Entry`,
  `Log`, and the node and provider states leave too. The
  `serde_vbare`, `vbare_tests`, and `cross_form_tests` test targets
  go. The multiformats frame is the sole remaining wire form.

## [6.0.0] - 2026-12-19

The lock-instruction-set and fork-resolution release, on edition 2024.
The crate rides the `multi-proof` 0.7.0 container model of container
version 66, whose canonical locks merge the prover and verifier
transcripts inside one container whose public value 0 names the
transcript hash, whose wire no longer carries a role value, and whose
decoder rejects container version 65. The runs evaluate the
`multi-transcript` 0.4.0 instruction sets: the lock instruction set
carries the tags 0 to 20 and 26 to 27, the full instruction set adds
the tags 21 to 25 and 28 to 30, and a lock that carries an instruction
outside its set rejects at decode. Entries move to entry version 4,
and the entries and logs of the 5.0.0 wire stop decoding. No
compatibility path ships.

### Added

- **The lock instruction set and the engine.** The `engine` module
  carries `PlogEngine` and `LockInstruction`, the instruction tables
  the two sets give, and the decode rule that rejects an instruction
  outside the set of its transcript. The conformance suite
  (`tests/conformance.rs`) proves the 56 vector table: the vectors
  inside the lock set, the prover vectors, and the out-of-set vectors
  both at build and at decode.
- **The pass detail and the pass.** `PassDetail` carries the key
  bytes, the scheme class of the proof codec, and the optional
  one-time leaf position of a passed signature check, and
  `PassDetailled` binds an interpreter run to the detail. The provider
  `Check` carries the optional detail for a signature check and stops
  being `Copy`. A pass of `CheckThreshold` sets the class to
  `Threshold` and its key to the lowest key that verified, with the
  leaf of that key. `Pass { count, detail }` rides
  `EvalOutcome::Verified`, and the verification of an entry rejects an
  authorization run that passes with no check detail
  (`AuthorizationDetailMissing`).
- **The fork resolution.** `Log::resolve_fork(candidates)` verifies
  the competing entries against the committed state before their
  sequence number, drops every candidate that fails its entry
  verification or its leaf rule, and reports the index of the winner
  the ladder selects. `Log::try_replace(entry)` replaces the entry at
  the sequence number of a competing entry when the competing entry
  wins the ladder, discards every later entry, keeps the leaves of
  each discarded entry in the site record, and rejects the genesis
  sequence number. The lipmaa rule rejects a lipmaa link that is not
  null at a position that is not a lipmaa position
  (`UnexpectedLipmaaLink`).
- **`ReportedEntry` carries the `Pass`** of the authorization run
  beside the count, and a reported entry converts into a ladder
  `Candidate` through `From`.

### Changed

- **Breaking — the merged container.** The container carries version
  66, holds no role value, and carries the merged prover transcript
  beside the verifier transcript. The multi-sponge span table of the
  known-answer tests moves to the merged-container challenge order;
  the KAT vector constants settle at the 6.0.0 release.
- **Breaking — the run API.** `EvalOutcome::Verified` holds an
  `Option<Pass>` instead of an `Option<CheckCount>`, `verify_lock`,
  `verify_genesis_lock`, and `prove` carry the `PassDetailled` bound of
  their provider check type, and `entry::Builder::try_build` carries it
  too. A provider whose check verdict carries no `PassDetailled` impl
  stops compiling, and a log whose run passes on a detail-less verdict
  stops verifying.
- **Breaking — the versions and the dependency graph.** The crate is
  6.0.0 on edition 2024, and rides `multi-proof` 0.7.0,
  `multi-transcript` 0.4.0, `multi-sponge` 0.5.0, and
  `multi-vlad` 0.7.0. Entries carry entry version 4, and a version-3
  entry and log reject at decode.

## [5.0.0] - 2026-12-15

The two-role stack release. The crate rides the `multi-proof` 0.6.0
two-role container core and the `multi-transcript` 0.3.0 command stacks:
every entry evaluates through exactly one entry-authorization run and
one leaf run per published key, the run layer executes the canonical
standing lock pairs, and the site ledger persists the one-time leaves
the runs consumed. The 4.0.0 container-era surface — the unlock
containers, the paired container model, the deposit-table handoff, the
pairing runs, and the position contexts — retires whole. Entries and
logs of the 4.0.0 wire stop decoding. No compatibility path ships.

### Added

- **The two-role evaluation layer.** The `proof` module carries the
  crate's container types (`Multiproof`, `Purpose` with the
  `EventAuthorization` and `KeyPublication` purposes, `Family` with the
  `Signature` and `Mpcith` families). The `context` module is the run
  interpreter over the two roles, with the caps, the role rules, the
  static stack-shape check, the committed-state resolution rule, the
  squeeze-only `sign` rule, the two-check rule, and the fail-closed
  wildcard arm.
- **The canonical standing pairs and the runners.** The `transcripts`
  module carries the standing entry-authorization lock and the standing
  key-publication lock, the genesis verifier and prover pair, the
  prover builders per purpose, and the runners `prove`,
  `verify_lock`, and `verify_genesis_lock` whose outcomes evaluate to
  `CheckCount`.
- **The provider.** `provider::PlogProvider` is the purpose-scoped
  `CryptoProvider` for the runs: `new(purpose, keys)` plus
  `persist_with` for the stateful-key advance, `with_seed` for the
  declared one-time pairs, and `consumed_snapshot` for the export. The
  provider enforces the purpose allowlist (which key codecs each
  purpose authorizes) and the one-time leaf rules through the
  `SignStateGuard` guard and its `LeafViolation` rejections. The
  classic-signature authorization and the XEdDSA codecs ride the
  `compat` feature.
- **The node namespace and the winner ladder.** The `node` module
  carries the node model (`Node`, `NodeKind`, `NodeUpdate`, and the
  `LockAddress` digests) the ops apply over, and the `ladder` module
  carries the winner rules that order two competing entries at the same
  sequence number (the lowest check count, the threshold class over the
  single-signer class, the canonically lower declared key, and the
  later one-time position, with the call order breaking a full tie).
- **The site ledger API.** `OneTimePairs` carries the canonical
  ledger record (`parse`, `export`, `insert`, `merge`, `positions`,
  `latest`), and `ReportedEntry { count, entry, state, consumed }`
  reports each verified entry with the positions its runs consumed.
  `Log::consumed_one_time` carries the committed record that
  `try_append` seeds from.

### Changed

- **Breaking — the wire moves to entry and log version 3.** An entry
  carries exactly the evaluated container locks (the
  entry-authorization lock and the leaf lock of each key publication)
  and the proofs map named after the reserved nodes the proofs serve
  (`/proofs/entry`, `/proofs/<path>`), and its content address is the
  canonical multihash of the entry frames. The container-era address
  forms and the `entry_cid_compat` surface retire, and a version-2
  entry or log rejects at decode. No re-encoder exists.
- **Breaking — the container-era API retires.** The `container`
  module and `proposal_position`, the `PositionContext`,
  `SuppliedValues`, and `ScriptContext` run-state surfaces,
  `entry::Builder::with_unlock`, `log::Builder::with_first_lock`,
  `run_two_stage` with the deposit-table namespaces, and the unlock-mint
  producer-builder flow all leave the crate. The examples
  `unlock_run` and `log_foot` go with them.
- **Breaking — the ops and the namespace rules.** `Op::Noop` retires.
  `Op::Update` carries a `NodeUpdate` (the optional kind, value, and
  lock fields) over the node namespace, whose create, update, delete,
  kind-change, and lock rules the reserved nodes (`/entry`, `/keys`,
  the `/ctx` names, the reserved node list) bound. An update that binds
  a lock names a lock address, and the entry-authorization lock of the
  next entry resolves from the `/entry` node of the committed state.
- **Breaking — the acceptance gate.** The `proposal::gate` structural
  duties reject an entry whose locks do not form the exact set its
  evaluation resolves, whose publication op binds a foreign lock, or
  whose publication op updates a node the committed lock already
  serves, fail-closed before any run starts.
- **The genesis ceremony and the ledger.** The ceremony construction
  stays canonical (the standing pairs, the ephemeral binding, the VLAD,
  the genesis entry, the recovery shares), and it now seeds the
  returned log's committed ledger with the one-time leaves its own
  validation walk consumed, so an adopted log appends through
  `try_append` directly and a replayed leaf rejects at once.
  `record_recovery_share(&mut SignStateGuard, share_material)` records
  each consumed share leaf, and `GenesisError` carries the
  `ShareLeafReuse`, `ThresholdTooLow`, `ShareCountBelowThreshold`, and
  `CeremonyFailed` arms.
- **The feature surface.** `fips` swaps the sponge duplex to the
  Shake256 duplex and the lock-address digest to the SHA2-512 multihash
  (the challenge values differ between the modes, so a proof verifies
  only in the mode that built it), `compat` authorizes six classic
  signature codecs for both purposes alongside the XEdDSA codecs, the
  new `mpcith` feature carries the MPC-in-the-head check through the
  `multi-mpcith` engine, and `slow-tests` opts the XMSS suites into the
  test runs.
- **Dependencies**: `multi-proof` 0.6, `multi-transcript` 0.3,
  `multi-vlad` 0.6, `multi-mpcith` 0.4 (behind `mpcith`),
  `multi-sponge` 0.4, `multi-hash` 4.0, `multi-key` 3.0,
  `multi-sig` 3.0, `multi-trait` 1.1, `multi-util` 2.0, and
  `thiserror` 2.0. The `once_cell` dependency is gone.

## [4.0.0] - 2026-11-29

The genesis ceremony and deposit handoff release. This release moves
the log's `multi-proof` integration surface to the container release:
the 0.5.0 container release of `multi-proof` replaces the statement
-container release integration surface of the log — locks, unlocks,
and proofs run over the public-input wire and the check zoo, the
two-stage pairing rides the deposit-table handoff, and the unlock
mint runs through the producer builder. Logs of the 3.0.0-era pairing
state stop verifying; no compatibility path ships.

### Added

- **The canonical genesis ceremony** (`genesis` module): `genesis::run`
  mints the whole genesis set as one construction — the two-leaf
  primary pair and recovery pair, the ephemeral two-leaf genesis
  binding pair, the genesis verifier container (the VLAD's message),
  the VLAD identity commit, the genesis entry, and the log the set
  publishes — and `Genesis` carries the assembled result as one unit:
  the log, the Vlad, the first `Multiproof` lock, the genesis entry,
  the advanced primary `Multikey`, and the split recovery shares. An
  aborted ceremony publishes nothing and drops the minted secrets with
  the call. The suite is `lamport-merkle-blake3-256-v1`
  (exported as `GENESIS_SUITE`), every ceremony signature is a one-time
  leaf over its own key, and
  the leaf budget of each construction pair is two leaves with the
  spend order the ceremony pins. `record_recovery_share` merges one
  published share into the caller's recovery view. The ceremony binds
  freshness to the genesis entry's own position block and the lock
  program's absorb list, and rejects a re-publication: a genesis
  re-publication fails cold at the freshness binding, a non-genesis
  re-publication at `GenesisError`'s reused-position
  `ReusedOneTimePosition` arm.
- `GenesisError` variants: the errors of the ceremony and its
  re-publication rules, distinct from the log and proposal errors.

### Changed

- **The deposit-table handoff.** `run_two_stage` and the unlock
  pairing retire the seal/open checkpoint state: the prover run
  deposits its pushed authorization material under `RUN_NAMESPACE`,
  and the verifier run's `Open` loads the deposit table as its first
  step and fails closed when no table is recorded or the table is
  malformed. The pairing carries the one-time leaves it consumed in
  the merged record the acceptance gate seeds, and the persisted
  `consumed_one_time` record is the log's own acceptance memory: the
  gate consumes a record once, and a replay re-verifies the binding's
  leaves fresh over an empty run state.
- **The unlock mint.** The unlock containers mint through the
  `multi-proof` producer builder over the canonical genesis programs;
  the derivation API the log's 3.0.0-era flows reached for is retired
  upstream, and the builder's producing trace replaces it.
- **Dependencies**: the crate follows the `multi-proof` 0.5.0
  container release and its members — `multi-sponge` 0.4 and
  `multi-transcript` 0.2 — and the `multi-vlad` 0.5 ceremony release
  (`try_build_genesis_ceremony` mints the genesis binding's
  ephemeral signature work). The executor rejection wording follows
  the deposit-table failure classes.

## [3.0.0] - 2026-11-26

### Summary

The multiproof-container release. Entry authorization stops being WASM
script execution: a lock is a verifier multiproof container of the
`multi-proof` 0.4.0 statement protocol, an unlock is an explicit prover
multiproof container, and the log runs every authorization through the
`multi-proof` executor over a two-stage prover/verifier pairing. The
entry links move to plain blake3-256 multihashes over the canonical
entry bytes, the serialization becomes multiformats-only, `wacc` and
`wasmtime` leave the dependency tree, and the crate relicenses to
`Apache-2.0`. Logs, entries, stored locks and unlocks, and VLADs
carrying the 2.4.0-era WASM message forms stop loading; no
compatibility path ships.

### Added

- The `container` module: the multiproof carriers of the entry's lock
  and unlock fields. Locks hold verifier multiproof containers and the
  unlock holds an explicit prover multiproof container, both
  `Multiproof` values of the multi-proof statement protocol.
  `container::first_lock(suite, position, message)` seals the genesis
  first lock over the crate's canonical verifier program, with the log
  identity's message as the lock comment; `seal_lock` stamps the log's
  VLAD canonical bytes as the lock's subject attribute; `build_unlock`
  seals the unlock container the author signs; `path_authorization_pop`
  seals the path-attributed authorization evidence of one affected key
  path. `run_two_stage` runs one lock-unlock pairing to completion in a
  fresh `ScriptContext`: the derived prover run seals its run state
  under `RUN_NAMESPACE` (`"provenance-log/unlock"`) and the verifier run
  opens the sealed state before it re-derives the absorb history, and
  the pairing reports through `RunOutcome`.
- The executor-backed log verification. `Log::verify()` runs each
  entry's unlock against the governing lock containers — the previous
  entry's, or the first lock while the log has no entries — through the
  pairing, records the one-time state positions the proofs consumed, and
  reports the run count per entry. `Log::try_append` runs the structural
  acceptance gate: a version-differing entry rejects before the gate, and
  the gate reports the merged one-time-state record only after the replay
  succeeds.
- The program-container examples replace the retired guest scripts:
  `examples/log_foot.rs` (log-foot genesis over a verifier container,
  seeded from a VLAD message), `examples/unlock_run.rs` (an unlock
  container preparing the run state before the verifier executes), and
  `examples/update_flow.rs` (stage an entry, append it through the gate,
  replay the log).
- Entry version 2 carries the new container semantics unchanged: `Version::CURRENT` stays 2, and
  the version gate keeps its rule — only the current version decodes.

### Changed

- **Multihash links**: the prev, lipmaa, and genesis links and the
  genesis first-entry reference are plain `Multihash` values of the
  multi-hash crate; codec objects no longer ride the links. The entry's
  self-address is the blake3-256 multihash over the entry's canonical
  bytes (`canonical_address`), which replaces the Cidv1/DagCbor content
  address of the earlier releases, and the null link is
  `Multihash::default()`. The `Entries` store keys on the canonical link
  bytes, and the foot and head become link-typed. The alleged-address
  recompute, the prev-link check, the lipmaa check, the foot/head walk,
  and the forking references keep their logic over the new link type.
- **Multiformats-only serialization**: the `dag_cbor` feature, the
  `multi-cbor` optional and dev dependencies, the `multi-cid`
  dependency, the `serde` bridge module (`src/serde`), and the bridge's
  CBOR round-trip tests left the crate. The default feature set is now
  empty, and the wire form is the multiformats codec surface only: no
  CBOR round-trip of entries or logs exists.
- **Dependencies**: the crate now depends on the `multi-proof` statement
  protocol (0.4.0, path dependency) and moves with it to the
  next-generation sibling graph: `multi-codec` 1.6 → 2.0, `multi-hash`
  2.0 → 4.0, `multi-key` 2.2 → 3.0, `multi-sig` 1.6 → 3.0, `multi-util`
  1.2 → 2.0, `multi-vlad` 0.3 → 0.4, plus the new `multi-sponge` 0.3 and
  `multi-transcript` 0.1 members of the `multi-proof` workspace.
- **Relicensing**: the crate relicensed from `FSL-1.1-Apache-2.0` to
  `Apache-2.0`: the canonical Apache License 2.0 text replaces
  `LICENSE-FSL`, every remaining FSL source header now declares
  `Apache-2.0`, and the README names the new license. The change joins
  the 3.0.0 breaking release.

### Removed

- The WASM script runtime. `Script` and its `Bin`, `Code`, and `Cid`
  payloads, the wacc VM execution over entries, the `wacc` and
  `wasmtime` dependencies and their `[patch.crates-io]` entries, the
  component guest-script example crates under
  `examples/provenance-log/scripts`, and the legacy `.wast` fixtures
  under `examples/provenance-log/wast` left the crate. The
  `ScriptKindMismatch` gates of the 2.3.0 release went with them.

### CI

- Added a macOS build job covering aarch64-apple-darwin and x86_64-apple-darwin on the self-hosted macOS runner pool.

## [2.4.0] - 2026-10-08

### Changed

- Migrated the crate to multi-hash 2.0. Requirement `multi-hash` 1.1 → 2.0 and `multi-cid` 0.2 → 0.3. All 30 `Builder::new_from_bytes` call sites moved to the streaming builder shape (`Builder::new` plus `update` and `try_build`). The two Blake3 sites, the cached `Entry::cid()` path and the `bogus_cid` test helper, pin `.output_len(32)`, the digest length multi-hash 1.1 produced, so the Cid bytes of stored entries stay byte for byte identical; the fixed-output SHA2-256, SHA3-256, and SHA3-512 sites keep their digests unchanged besides the new call shape.
- The crate requires multi-hash 2.0, which declares rust-version = "1.99".
- The dependency graph carries two multi-hash majors for now: 2.0.1 from this crate and multi-cid 0.3.0, and 1.1.2 through the published multi-key 2.1.0 the crate keeps requiring. The code never exchanges multi-hash types with multi-key, so the split major stays harmless until a multi-key release moves to multi-hash 2.0. No public API changes.
- Added the `stored_entry_cid_byte_compatibility` regression test, which asserts that the cached `Entry::cid()` path still produces the exact Cid bytes captured under multi-hash 1.1 for a deterministic entry.

## [2.3.2] - 2026-10-07

### Changed

- Migrated the test helpers and integration tests from `multi_key::Views` to `multi_key::ViewBuilder`. Requirements `multi-key` 2.0 → 2.1 and `multi-sig` 1.4 → 1.5. Production code does not use views. No public API changes.

## [2.3.1] - 2026-10-06

### Fixed

- `Log::verify()` now rejects any entry stored under a Cid that its content does not hash to (`LogError::EntryCidMismatch`), which closes the second half of issue #4. A decoded forged log also fails `Log::try_append` with the same error wrapped in `LogError::VerifyFailed`.

## [2.3.0] - 2026-10-06

### Added

- Entry version 2 with component lock and unlock scripts. `Version::CURRENT` is now 2, the legacy core-module version stays available as `Version::LEGACY` (1), and `Entry::Builder::with_version` pins an entry's version with `is_supported()` validation (`EntryError::InvalidVersion` otherwise). Version-2 entries run their scripts as WASM components on wacc 2.2's component path; version-1 entries keep core-module execution.
- Entry-carried script-kind gates: a version-2 entry's unlock and lock scripts must be WASM components and a version-1 entry's must be core modules. The builder rejects violations with `EntryError::WrongScriptKind { expected, actual }`; log verification rejects them per entry with `LogError::ScriptKindMismatch { seqno, expected, found }`, including the seqno-0 first-lock check. Undetectable payloads (empty scripts, `Script::Cid`) pass the gates and fail at compile time, as before.
- Component example scripts under `examples/provenance-log/scripts/`: three wit-bindgen `no_std` guest crates (`unlock`, `lock`, `first`) with a workspace `Cargo.toml`, vendored WIT copies pinned to the wacc 2.2.0 interface, and a Makefile fixture pipeline; the legacy `.wast` examples stay for the core-module path. `tests/component_scripts.rs` verifies component and mixed-version logs end to end.

### Changed

- New entries default to version 2, so builders of core-module entries must pin version 1 with `Builder::with_version(Version::LEGACY)`. Migration to version 2 is explicit: an entry chains in its predecessor's lock scripts and must replace inherited module locks through `with_locks` with component scripts. Mixed-version logs verify under the carried-script rule.
- Requirement `wacc = "2.1"` → `"2.2"`.
- The script verification limiter allows eight WASM instances per execution store (component guests instantiate three core modules, which the prior cap of two rejected).

### Notes

- A `[patch.crates-io]` block pins `wacc` to the local checkout while wacc 2.2.0 is unpublished; the block goes away once wacc 2.2.0 publishes.

## [2.2.0] - 2026-09-01

### Added

- Merkle-tree Lamport `lamport-merkle-blake3-256` at depth 1 is the default ephemeral signing key in the documented first-event flow: leaf 0 signs the vlad and leaf 1 signs the first entry, exactly consuming the two-leaf tree. `test_builder` in `src/log.rs` now demonstrates the full flow — `vlad::Builder::try_build_advance` for the stateful vlad signature, the advanced key's public half published at `/vlad/key`, and `SignView::sign_advance` in the proofs closure with tree-exhaustion assertions.
- `test_merkle_leaf_reuse_rejected_in_plog`: a depth-1 merkle key signs one entry at leaf 0; a second entry re-signing from stale state at leaf 0 must fail `log.verify()` with a leaf-reuse/rollback error from wacc's merkle enforcement.

### Changed

- Updated dependencies: `multi-codec` 1.2 → 1.3, `multi-key` 1.1 → 1.2, `multi-sig` 1.2 → 1.3, `multi-vlad` 0.1 → 0.2, `wacc` 2.0 → 2.1.
- Raised `rust-version` from 1.95 to 1.96 (required by `multi-key` 1.2 / `lamport_signature_plus` 0.5.0) and updated the CI MSRV job to 1.96.

### Notes

- Merkle-tree Lamport keys are stateful: each signature consumes a one-time leaf carried inside the signature wire data. Signers must persist the advanced key returned by `SignView::sign_advance` after every signature. Verification-side reuse is enforced by wacc 2.1 (strictly-increasing leaf indices per public key across a verification pass).

## [2.1.0] - 2026-08-18

### Summary

Updated all `multi-*` dependencies from git and `bs-*` workspace path dependencies to their published crates.io versions. Upgraded `wasmtime` from 41.0 to 47.0. Raised the MSRV from 1.85 to 1.95. Added a `slow-tests` feature to exclude long-running XMSS tests from the default `cargo test` run. Fixed three compile errors in the `EncodeIntoBuffer` implementations for `Entry`, `Log`, and `Script` that were introduced by the 2.0.0 refactor. No public API changes.

### Added

- `slow-tests` feature. When disabled (the default), the `test_xmss_index_reuse_rejected_in_plog` test is excluded from `cargo test`. Run with `cargo test --features slow-tests` to include it.

### Changed

- **Dependencies**: repointed all `multi-*` dependencies from `bs-*` workspace path deps and git deps to crates.io versions. `multi-base 1.0`, `multi-cbor 0.1`, `multi-cid 0.2`, `multi-codec 1.2`, `multi-hash 1.1`, `multi-key 1.1`, `multi-sig 1.2`, `multi-trait 1.0`, `multi-util 1.1`, `multi-vlad 0.1`, `wacc 2.0`.
- **`wasmtime`**: upgraded from 41.0 to 47.0.
- **`proptest`** (dev): upgraded from 1.4 to 1.11.
- **MSRV**: raised from 1.85 to 1.95.
- **`rand`**: removed as a regular dependency. Test code now uses the `rand_010` dev-dependency alias (`rand 0.10`).

### Fixed

- `EncodeIntoBuffer` implementations for `Entry` (`src/entry.rs:211`), `Log` (`src/log.rs:192`), and `Script` (`src/script.rs:276`) used `SIGIL.encode_into_buffer(...)`, but `multi_codec::Codec` does not implement `EncodeIntoBuffer`. Replaced with `u64::from(SIGIL).encode_into_buffer(...)`, which goes through the `From<Codec> for u64` conversion and then the `u64` `EncodeIntoBuffer` impl. The encoded output is identical to what `From<Codec> for Vec<u8>` produces.

## [2.0.0] - 2026-08-13

### Summary

Synced from the BetterSign workspace `bs-provenance-log 0.7.0` crate. This is a breaking release: the `bs-multicid` dependency was split into `multi-cid` (for `Cid`) and `multi-vlad` (for `Vlad`), the `bs-wacc` dependency was repointed to the standalone `wacc` crate, the `wasmtime` dependency was upgraded to 41.0, the `thiserror` dependency was upgraded to 2.0, the `serde_cbor` dependency was replaced with `multi-cbor`, and all `bs-*` imports were renamed to `multi-*`. The public API surface is substantially different from 1.0.23.

### Added

- `MultiVlad` error variant in the `Error` enum, since `Vlad` now lives in the standalone `multi-vlad` crate (was previously in `bs-multicid`).
- `EncodeIntoBuffer` impl for `Cid` in `multi-cid` and `Vlad` in `multi-vlad` (added to support the `provenance-log` encoding path).
- `dag_cbor` feature now enables `multi-cbor/tags`, `multi-cid/dag_cbor`, and `multi-vlad/dag_cbor`.
- MSRV declared as 1.85.
- `[lints.clippy]` config with `pedantic`, `nursery`, and `cargo` groups.
- Comprehensive test suite: concurrency, delegation, kvp_operations, log_creation, security, serialization, verification, property tests.

### Changed

- **Crate name**: renamed from `bs-provenance-log` to `provenance-log`. All `use bs_provenance_log::...` references now use `use provenance_log::...`.
- **`bs-multicid` split**: `use bs_multicid::{Cid, Vlad}` is now `use multi_cid::Cid` + `use multi_vlad::Vlad`. Imports split at every call site. This is a breaking change for all downstream consumers.
- **`bs-wacc` → `wacc`**: all `use bs_wacc::...` references now use `use wacc::...`. The `wacc` dependency was repointed from a git dep to the standalone crate. This is a breaking change.
- **`serde_cbor` → `multi-cbor`**: all `serde_cbor::` references now use `multi_cbor::`. The `dag_cbor` feature uses `multi-cbor/tags`. This is a breaking change.
- **`wasmtime`**: upgraded from `19.0` to `41.0`. This is a major breaking change for all callers of the VM verification API.
- **`thiserror`**: upgraded from `1.0` to `2.0`. This is a breaking change for error type consumers.
- **Dependencies**: repointed all `bs-*` workspace deps to standalone crates. `multi-cid`, `multi-vlad`, and `wacc` use path deps on the local standalone crates. `multi-codec`, `multi-hash`, `multi-key`, `multi-sig`, `multi-trait`, and `multi-util` use `package` rename to `bs-*` workspace path deps until Phases 7-9 publish Lamport/XMSS support.
- **`rand`**: kept at 0.8 (workspace version).
- **Test example file paths**: updated from `../../examples/provenance-log/wast` (workspace-relative) to `examples/provenance-log/wast` (crate-root-relative).
- **CI**: updated to run `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo doc`, and an MSRV check job.

### Removed

- Old FSL license files (`LICENSE-APACHE.txt`, `LICENSE.md`, `pandoc.css`).
- Old standalone examples (`basic_log.rs`, `delegation_example.rs`, `signature_auth.rs`). These relied on workspace-level imports and need re-pointing for the standalone crate.

### Notes

- The `multi-codec`, `multi-hash`, `multi-key`, `multi-sig`, `multi-trait`, and `multi-util` dependencies currently point at the `bs-*` workspace path deps in `bettersign/crates/` via `package` rename. When Phases 7-9 of the crate extraction plan publish the Lamport and XMSS support to crates.io, the path deps will switch to the crates.io versions.

## [1.0.23] - 2024-08-27

### Fixed

- Fixed `check_signature` and updated codec handling.

## [1.0.22] - 2024-07-29

### Fixed

- Fixed stack debug output.

## [1.0.21] - 2024-07-29

### Added

- `test-log` debugging support in tests.

## [1.0.20] - 2024-07-29

### Fixed

- Cleaned up stack debugging.

## [1.0.19] - 2024-07-26

### Changed

- Updated to the new `wacc` API.

## [1.0.18] - 2024-07-23

### Fixed

- Improved debugging output.

## [1.0.17] - 2024-06-14

### Added

- `EncodedScript` type.
- Codec field on `Script`.
- `as_str` method on `Key`.
- Iterator over key-value pairs.

## [1.0.16] - 2024-06-13

### Added

- Iterator over key-value pairs.

## [1.0.15] - 2024-06-10

### Added

- `try_append` method on `Log`.

## [1.0.14] - 2024-06-10

### Added

- `from` method on `entry::Builder`.

## [1.0.13] - 2024-06-10

### Added

- `AsRef<str>` impl for `Key`.

## [1.0.12] - 2024-06-10

### Added

- `push` method on `Key`.

## [1.0.11] - 2024-06-10

### Added

- `PartialEq` impl for `Log`.

## [1.0.10] - 2024-06-10

### Added

- `Display` impl for key-value pairs.

## [1.0.9] - 2024-06-09

### Changed

- Simplified `SignFailed` error.

## [1.0.8] - 2024-06-09

### Fixed

- Fixed entry sign callback.

## [1.0.7] - 2024-06-09

### Added

- `SignError` type.

## [1.0.6] - 2024-05-10

### Changed

- Updated `multibase` dependency.

## [1.0.5] - 2024-04-24

### Added

- `pandoc.css` for rendering the README to HTML.

## [1.0.4] - 2024-04-17

### Changed

- Force lockfile refresh whenever locks change.

## [1.0.3] - 2024-04-16

### Changed

- Cleanup.

## [1.0.2] - 2024-04-15

### Added

- Next step in building the set of lock scripts in the correct order.

## [1.0.1] - 2024-04-15

### Added

- Paths to scripts.

## [0.1.15] - 2024-04-10

### Fixed

- Fixed small debug print issue.

## [0.1.14] - 2024-04-07

### Added

- Context key-path to event validation.

## [0.1.13] - 2024-04-07

### Added

- Key-path to no-op operations.

## [0.1.12] - 2024-04-07

### Changed

- Updated `wacc` dependency.

## [0.1.11] - 2024-04-06

### Added

- Updated README information.

## [1.0.0] - 2024-04-05

### Notes

- Initial 1.0 release. Lots of cleanup in preparation for delegation support.

## [0.1.9] - 2024-03-18

### Notes

- First approximation. Initial implementation of programmable cryptographic provenance logs.

[2.4.0]: https://github.com/cryptidtech/provenance-log/compare/v2.3.2...v2.4.0
[2.3.2]: https://github.com/cryptidtech/provenance-log/compare/v2.3.1...v2.3.2
[2.3.0]: https://github.com/cryptidtech/provenance-log/compare/v2.2.0...v2.3.0
[2.2.0]: https://github.com/cryptidtech/provenance-log/compare/v2.1.0...v2.2.0
[2.1.0]: https://github.com/cryptidtech/provenance-log/releases/tag/v2.1.0
[2.0.0]: https://github.com/cryptidtech/provenance-log/releases/tag/v2.0.0
[1.0.23]: https://github.com/cryptidtech/provenance-log/releases/tag/v1.0.23
[1.0.22]: https://github.com/cryptidtech/provenance-log/releases/tag/v1.0.22
[1.0.21]: https://github.com/cryptidtech/provenance-log/releases/tag/v1.0.21
[1.0.20]: https://github.com/cryptidtech/provenance-log/releases/tag/v1.0.20
[1.0.19]: https://github.com/cryptidtech/provenance-log/releases/tag/v1.0.19
[1.0.18]: https://github.com/cryptidtech/provenance-log/releases/tag/v1.0.18
[1.0.17]: https://github.com/cryptidtech/provenance-log/releases/tag/v1.0.17
[1.0.16]: https://github.com/cryptidtech/provenance-log/releases/tag/v1.0.16
[1.0.15]: https://github.com/cryptidtech/provenance-log/releases/tag/v1.0.15
[1.0.14]: https://github.com/cryptidtech/provenance-log/releases/tag/v1.0.14
[1.0.13]: https://github.com/cryptidtech/provenance-log/releases/tag/v1.0.13
[1.0.12]: https://github.com/cryptidtech/provenance-log/releases/tag/v1.0.12
[1.0.11]: https://github.com/cryptidtech/provenance-log/releases/tag/v1.0.11
[1.0.10]: https://github.com/cryptidtech/provenance-log/releases/tag/v1.0.10
[1.0.9]: https://github.com/cryptidtech/provenance-log/releases/tag/v1.0.9
[1.0.8]: https://github.com/cryptidtech/provenance-log/releases/tag/v1.0.8
[1.0.7]: https://github.com/cryptidtech/provenance-log/releases/tag/v1.0.7
[1.0.6]: https://github.com/cryptidtech/provenance-log/releases/tag/v1.0.6
[1.0.5]: https://github.com/cryptidtech/provenance-log/releases/tag/v1.0.5
[1.0.4]: https://github.com/cryptidtech/provenance-log/releases/tag/v1.0.4
[1.0.3]: https://github.com/cryptidtech/provenance-log/releases/tag/v1.0.3
[1.0.2]: https://github.com/cryptidtech/provenance-log/releases/tag/v1.0.2
[1.0.1]: https://github.com/cryptidtech/provenance-log/releases/tag/v1.0.1
[1.0.0]: https://github.com/cryptidtech/provenance-log/releases/tag/v1.0.0
[0.1.15]: https://github.com/cryptidtech/provenance-log/releases/tag/v0.1.15
[0.1.14]: https://github.com/cryptidtech/provenance-log/releases/tag/v0.1.14
[0.1.13]: https://github.com/cryptidtech/provenance-log/releases/tag/v0.1.13
[0.1.12]: https://github.com/cryptidtech/provenance-log/releases/tag/v0.1.12
[0.1.11]: https://github.com/cryptidtech/provenance-log/releases/tag/v0.1.11
[0.1.9]: https://github.com/cryptidtech/provenance-log/releases/tag/v0.1.9