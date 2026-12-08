// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Isonomic Audit pipeline: the stages that run the investigator over the
//! record store (port of R1's processor).

pub mod batch;
pub mod budget;
pub mod enrich;
pub mod files;
pub mod maturity;
pub mod process;
pub mod revalidate;
pub mod select;
pub mod triage;

mod join;

pub use batch::batch_candidates;
pub use budget::file::{BudgetFile, BudgetFileError};
pub use budget::{BudgetGuard, Budgets, SpendTally, StopReason};
pub use enrich::{
    CodeOwners, EnrichOptions, EnrichOutcome, EnrichProgress, EnrichProgressKind, enrich,
    enrich_file_record, enrich_fn,
};
pub use files::{DiffBase, FileSources, ResolvedFiles, resolve_files};
pub use process::{
    ProcessError, ProcessOutcome, ProcessParams, ProcessProgress, ProgressType, Reinvestigate,
    process,
};
pub use revalidate::{
    DEFAULT_MAX_VARIANT_PASSES, DEFAULT_REVALIDATE_BATCH_SIZE, MAX_VARIANT_TARGETS,
    RevalidateOptions, RevalidateOutcome, revalidate,
};
pub use triage::{TriageOptions, TriageOutcome, triage};
