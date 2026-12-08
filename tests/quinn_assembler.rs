// Run the vendored assembler and pacer's own regressions under the main
// project's normal `cargo test --all-targets`, including on release CI targets.
#![allow(dead_code)]

use std::time::{Duration, Instant};

// Preserve upstream's Rust 2021 formatting and nested-if style verbatim.
#[rustfmt::skip]
#[allow(clippy::collapsible_if)]
#[path = "../vendor/quinn-proto/src/range_set/btree_range_set.rs"]
mod btree_range_set;
mod range_set {
    pub(crate) use super::btree_range_set::RangeSet;
}

#[rustfmt::skip]
#[path = "../vendor/quinn-proto/src/connection/assembler.rs"]
mod assembler;

#[rustfmt::skip]
#[allow(clippy::collapsible_if)]
#[path = "../vendor/quinn-proto/src/connection/pacing.rs"]
mod pacing;
