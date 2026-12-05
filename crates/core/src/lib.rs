// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Isonomic Audit core: the data model and the store every stage shares.
//!
//! The on-disk format is R1's, identical at the JSON level
//! (docs/reference.md). Records are additive: scans merge candidates,
//! investigations append history and findings, revalidation only tags.

pub mod atomic;
pub mod chains;
pub mod clock;
pub mod config;
pub mod finding_id;
pub mod isolate;
pub mod lock;
pub mod merge;
pub mod num;
pub mod paths;
pub mod profiles;
pub mod registry;
pub mod run;
pub mod sc_label;
pub mod schema;
pub mod shutdown;
pub mod store;
pub mod types;

pub use num::Num;
pub use store::{Store, StoreError};
pub use types::*;
