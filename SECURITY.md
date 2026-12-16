# Security Policy

## Supported Versions

| Version | Supported |
| ------- | --------- |
| 5.0.x   | :white_check_mark: |
| < 5.0   | :x: |

## Reporting a Vulnerability

Report vulnerabilities by email to dwg@linuxprogrammer.org. Do not file public issues in this repo.

## Scope of This Document

This document describes the security model of the 5.0.0 design of the
`provenance-log` crate. A log evaluates every entry through the
two-role container model: the entry-authorization run over the
committed `/entry` lock, one leaf run per key publication, and the
fail-closed gate ahead of the runs. The container rules, the decode
caps, the role rules, the static stack-shape check, and the
verifier-chosen transcript rule are the rules of the `multi-proof`
`SECURITY.md`, and the run layer of this crate enforces them on every
log wire it accepts.

The crate owns the one-time leaf rules of its stateful keys: a leaf
signs once over its declared pair, the provider rejects a repeated
leaf position, and the site ledger persists the record of the consumed
leaves. The genesis ceremony seeds the ledger of the log it returns, so
an adopted log rejects a replayed leaf at the first append.

The crate gives no evaluation semantics of its own above the run layer,
and no wire form of this crate holds secret key material.
