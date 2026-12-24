# Security Policy

## Supported Versions

| Version | Supported |
| ------- | --------- |
| 9.0.x   | :white_check_mark: |
| < 9.0   | :x: |

## Reporting a Vulnerability

Report vulnerabilities by email to dwg@linuxprogrammer.org. Do not file public issues in this repo.

## Scope of This Document

This document describes the security model of the 9.0.0 design of the
`provenance-log` crate. 9.0.0 reads wire version 8 alone: the
verifier-only genesis model binds the root lock to the standing
entry-authorization lock, and the combined commit of the VLAD
verifies against the ephemeral key of the canonical container. An
8.0.0 log does not verify in 9.0.0 — its genesis rides the withdrawn
wire version 7 — so a version-7 log needs a new genesis: recreate the
log from a fresh genesis ceremony, because no migration ships. The
genesis lock mints over the one-time merkle `Lamport²` keys of the
`BLAKE3-512` family at depth one, the recovery path runs the
threshold lock, and a rotation publishes a fresh `/keys/recovery` key
and a fresh `/keys/primary` key, whose possession the entry proves.
The `pqc` profile is a build-wide profile and the default of this
crate: the MPC-in-the-head proofs and the `hash_data` digests carry
64 octets, and a `pqc` build and a non-`pqc` build never verify the
proofs of each other. A log evaluates
every entry through the
container model: the entry-authorization run over the
committed `/entry` lock, one leaf run per key publication, and the
fail-closed gate ahead of the runs. The container rules, the decode
caps, the run-role rules of the merged container, the static
stack-shape check, and the verifier-chosen transcript rule are the
rules of the `multi-proof`
`SECURITY.md`, and the run layer of this crate enforces them on every
log wire it accepts.

The crate owns the one-time leaf rules of its stateful keys: a leaf
signs once over its declared pair, the provider rejects a repeated
leaf position, and the site ledger persists the record of the consumed
leaves. The genesis ceremony seeds the ledger of the log it returns, so
an adopted log rejects a replayed leaf at the first append.

The crate gives no evaluation semantics of its own above the run layer,
and no wire form of this crate holds secret key material.

The fork resolution carries its own rules:

- No step of this plan changes the fork rule.
- The recovery key of a provenance log is a threshold key held by a secret cohort.
- A fork candidate is verified against the key state of the entry before the fork.
- A recovery key that the owner replaced stays valid for a fork below that replacement. The owner accepts this risk.
- The recovery key is a threshold key, and a cohort member destroys the share when the cohort changes.
- The authorization run of an entry must pass on a signature check or a threshold check. A pass with no check detail fails the verification of the entry.
