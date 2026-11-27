// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! `metrics`: port of R1's `commands/metrics.ts`.

use anyhow::Result;
use isonomic_audit_core::types::Severity;
use isonomic_audit_report::export::list_project_ids;
use isonomic_audit_report::metrics::{get_metrics, render_metrics};

use super::revalidate::severity;
use crate::style::palette;
use crate::workspace::Workspace;

pub fn run(project_id: Option<&str>, min_severity: Option<&str>) -> Result<()> {
    let ws = Workspace::load()?;
    let min = min_severity.map(severity).transpose()?.unwrap_or(Severity::Low);
    let ids = match project_id {
        Some(id) => vec![id.to_owned()],
        None => list_project_ids(&ws.store),
    };
    // Projects that fail to load are skipped, as in R1.
    let all: Vec<_> = ids
        .iter()
        .filter_map(|id| ws.store.load_all_file_records(id).ok().map(|r| get_metrics(id, &r, min)))
        .collect();
    eprintln!("{}", render_metrics(&all, min.as_str(), &palette()));
    Ok(())
}
