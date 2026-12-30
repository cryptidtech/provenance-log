# Security Policy

## Supported Versions

| Version | Supported |
| ------- | --------- |
| 12.0.x  | :white_check_mark: |
| < 12.0  | :x: |

## Reporting a Vulnerability

Report vulnerabilities by email to dwg@linuxprogrammer.org. Do not file public issues in this repo.

## Scope of This Document

This document describes the security model of the 12.0.0 design of the
`provenance-log` crate. 12.0.0 reads wire version 9 alone: the
verifier-only genesis model binds the root lock to the standing
entry-authorization lock, the combined commit of the VLAD verifies
against the ephemeral key of the canonical container, the VLAD is the
compact identifier whose wire carries no key material, and the VLAD
slot of an entry carries the full VLAD at the genesis entry and the
CID of the log VLAD at every later entry. A 10.x log does not verify
in 12.0.0 — its VLAD bytes, its entry bytes, and its CIDs ride the
withdrawn wire version 8 — so a version-8 log needs a new genesis:
recreate the log from a fresh genesis ceremony, because no migration
ships. The 12.0.0 rules fail closed at the decode and the walk: the
slot of an entry decodes by its leading codec, so a VLAD-led slot
reports the rejection of the VLAD decode, and the null sentinel of
the slot rejects as `Error::Multivlad`; the null VLAD of a log
closes the append fast path, and the full walk holds every entry to
the identity the store keeps; a repeated proof name and a repeated
readable field reject the decode.

The genesis lock mints over the one-time merkle `Lamport²` keys of the
`BLAKE3-512` family at depth one, the recovery path runs the
threshold lock, and a rotation publishes a fresh `/keys/recovery` key
and a fresh `/keys/primary` key, whose possession the entry proves.
The `pqc` profile is a build-wide profile and the default of this
crate: the `hash_data` digests carry 64 octets and the profile serves
its own provider rows, and a `pqc` build and a non-`pqc` build never
verify the entries of each other. The feature flags change the accepted set of
providers and codecs, and the flags are consensus-critical: `pqc`,
`fips`, and `compat` each change the set an entry verifies under,
while every set verifies the same wire 9. A log whose entries one
node verifies under one feature set of this crate verifies under that
one set alone, and a verifier of one log keeps one feature set for
the life of the log line. The feature sets one release line fixes
are `pqc`, `fips`, and `compat`, and a build of one set is a
consensus domain of its own. A log evaluates
every entry through the
container model: the entry-authorization run over the
committed `/entry` lock, one leaf run per key publication, and the
fail-closed gate ahead of the runs. The container rules, the decode
caps, the run-role rules of the merged container, the static
stack-shape check, and the verifier-chosen transcript rule are the
rules of the `multi-proof`
`SECURITY.md`, and the run layer of this crate enforces them on every
log wire it accepts. The run-completion and grant rules of the runs
it executes ride the crate's `SEMANTICS.md`.

The crate owns the one-time leaf rules of its stateful keys: a leaf
signs once over its declared pair, the provider rejects a repeated
leaf position, and the site's record of the consumed leaves stays
site-local: the record lives in the site object's memory, the genesis
ceremony exports it, the log's append path seeds its runs from it,
and the crate writes it to no file, no wire, and no store. The
operator owns the record's persistence: export the record of a site
and restore it with `restore_one_time_record` before the next use of
the site. The fork paths of the log consult the site record for their
candidates: a fork candidate validates against the record minus the
leaves the incumbent at the position consumed, so a leaf a foreign
candidate spends when the record holds its consumption cannot come
back at a fork. The
genesis ceremony seeds the ledger of the log it returns, so
an adopted log rejects a replayed leaf at the first append.

The run layer holds every signature to the message the run itself
consumed: the combined check of the provider holds the message the
signature embeds to the message the caller expected, and a signature
over a foreign message rejects before any leaf records, so the run's
one-time consumption stands exactly where its challenge came from.
The same-run squeeze rule of the `multi-proof` crate (`multi-proof`
`SECURITY.md`) is the challenge rule the run layer enforces.

The crate gives no evaluation semantics of its own above the run layer,
and no wire form of this crate holds secret key material.

The fork resolution carries its own rules:

- The recovery key of a provenance log is a threshold key held by a secret cohort.
- A fork candidate is verified against the key state of the entry before the fork.
- A recovery key that the owner replaced stays valid for a fork below that replacement. The owner accepts this risk.
- The recovery key is a threshold key, and a cohort member destroys the share when the cohort changes.
- The authorization run of an entry must pass on a signature check or a threshold check. A pass with no check detail fails the verification of the entry.

## CI Trust Model

The CI runs on self-hosted runners. Those runners execute code from
branches of this same repository, so a pushed branch builds on them
with repository-scoped permissions. The `if:` guards exclude forked
pull requests: a fork pull request never runs on the self-hosted pool.
The maintainers accept the remaining same-repository trust risk
(this records the accepted risk of audit finding XC-11).
