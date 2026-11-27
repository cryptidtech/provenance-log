// SPDX-License-Identifier: Apache-2.0
//! Property-based tests for provenance-log
//!
//! This module contains property-based tests for the crate's structural
//! invariants.

#![allow(
    clippy::needless_collect,
    clippy::unnecessary_wraps,
    clippy::too_many_lines,
    clippy::match_same_arms
)]

mod key_props;

mod log_props;
