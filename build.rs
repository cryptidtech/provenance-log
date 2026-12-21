// SPDX-License-Identifier: Apache-2.0

//! The build script of `provenance-log`
//!
//! Compiles the BARE schemas of the crate's `schemas/vbare` directory
//! into Rust modules in `OUT_DIR`, one module per schema folder and
//! version. The module of `entry/v1.bare` is `entry_v1`. The
//! `vbare-compiler` prints its own `cargo:rerun-if-changed` line for the
//! schema directory.
//!
//! The schema folder `lock_binding` carries the schema the plan names
//! `lock-binding`: vbare-gen 0.2.0 rejects dash folder names, so the
//! folder writes the underscore and the plan's lock-binding name applies
//! to the same schema.
//!
//! The build runs with the `vbare` feature only: the dep block of the
//! feature activates the optional `vbare-compiler` build dependency, and
//! every other build runs the empty script.

use std::path::Path;

fn main() {
    #[cfg(feature = "vbare")]
    {
        let schemas = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("schemas")
            .join("vbare");
        if let Err(why) = vbare_compiler::process_schemas(&schemas) {
            panic!("the BARE schema compile fails: {why}");
        }
    }
    #[cfg(not(feature = "vbare"))]
    {
        let _ = Path::new(env!("CARGO_MANIFEST_DIR"));
    }
}
