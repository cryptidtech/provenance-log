# Security Policy

## Supported Versions

| Version | Supported |
| ------- | --------- |
| 7.0.x   | :white_check_mark: |
| < 7.0   | :x: |

## Reporting a Vulnerability

Report vulnerabilities by email to dwg@linuxprogrammer.org. Do not file public issues in this repo.

## Scope of This Document

This document describes the security model of the 7.0.0 design of the
`provenance-log` crate. A log evaluates every entry through the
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
