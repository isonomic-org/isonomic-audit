// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Runs to mark `error` if the process is interrupted (port of the shutdown
//! half of R1's `run.ts`). The CLI's signal handler calls [`flush`]; that
//! one write makes every claim the run held free to take at once.

use std::sync::{Arc, Mutex, OnceLock};

use crate::store::Store;
use crate::types::RunPhase;

struct Active {
    key: u64,
    store: Arc<Store>,
    project_id: String,
    run_id: String,
}

fn active() -> &'static Mutex<Vec<Active>> {
    static ACTIVE: OnceLock<Mutex<Vec<Active>>> = OnceLock::new();
    ACTIVE.get_or_init(|| Mutex::new(Vec::new()))
}

/// Unregisters the run when dropped (on normal completion).
pub struct ActiveRunGuard(u64);

impl Drop for ActiveRunGuard {
    fn drop(&mut self) {
        let mut list = active().lock().unwrap_or_else(|e| e.into_inner());
        list.retain(|a| a.key != self.0);
    }
}

/// Registers a run so an interruption marks it `error`.
pub fn register_active_run(store: Arc<Store>, project_id: &str, run_id: &str) -> ActiveRunGuard {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    let key = NEXT.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    active().lock().unwrap_or_else(|e| e.into_inner()).push(Active {
        key,
        store,
        project_id: project_id.to_owned(),
        run_id: run_id.to_owned(),
    });
    ActiveRunGuard(key)
}

/// Marks every registered run that is still `running` as `error`. Runs
/// already finished are left alone. Best effort; never panics.
pub fn flush() -> usize {
    let list = std::mem::take(&mut *active().lock().unwrap_or_else(|e| e.into_inner()));
    let mut flipped = 0;
    for a in list {
        if let Ok(meta) = a.store.read_run_meta(&a.project_id, &a.run_id)
            && meta.phase == RunPhase::Running
            && a.store.complete_run(&a.project_id, &a.run_id, RunPhase::Error, None).is_ok()
        {
            flipped += 1;
        }
    }
    flipped
}

/// The conventional exit code for a signal: 130 for SIGINT, 143 for SIGTERM.
pub fn signal_exit_code(sigterm: bool) -> i32 {
    if sigterm { 143 } else { 130 }
}
