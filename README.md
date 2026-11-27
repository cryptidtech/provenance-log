[![](https://img.shields.io/badge/made%20by-Cryptid%20Technologies-gold.svg?style=flat-square)](https://cryptid.tech/)
[![](https://img.shields.io/badge/project-provenance-purple.svg?style=flat-square)](https://github.com/cryptidtech/provenance-specifications/)

[![Build Status](https://github.com/cryptidtech/provenance-log/actions/workflows/rust.yml/badge.svg)](https://github.com/cryptidtech/provenance-log/actions)
[![License](https://img.shields.io/crates/l/provenance-log?style=flat-square)](LICENSE-FSL)
[![Crates.io](https://img.shields.io/crates/v/provenance-log?style=flat-square)](https://crates.io/crates/provenance-log)
[![Documentation](https://docs.rs/provenance-log/badge.svg?style=flat-square)](https://docs.rs/provenance-log)

# provenance-log

Programmable cryptographic provenance logs. A tamper-evident, cryptographically verifiable log system for tracking state changes over time.

Each entry in the log represents a state transition whose authorization the log's containers prove: the entry carries verifier lock containers that frame the acceptance checks, a prover unlock container that carries the author's signature evidence, and links to its predecessor and its lipmaa ancestors as plain multihashes. Lipmaa links provide O(log n) random access to historical entries.

## Features

- Cryptographic verification: each entry is linked via a content-addressed plain multihash, and the replay checks every entry's unlock container against a governing lock container.
- Programmable authorization: lock containers frame verifier programs through the multi-proof container model.
- Efficient traversal: Lipmaa links provide O(log n) random access.
- Virtual key-value store: entries contain operations that modify a virtual namespace.
- Delegation support: fine-grained authority delegation via hierarchical key paths.
- Forking support: multiple logs can share history via VLAD identifiers.

## Install

```toml
[dependencies]
provenance-log = "2.0"
```

MSRV: Rust 1.99.

## License

Licensed under the Functional Source License, Version 1.1, Apache 2.0 Future License (`FSL-1.1-Apache-2.0`). See [`LICENSE-FSL`](LICENSE-FSL) for the full text.