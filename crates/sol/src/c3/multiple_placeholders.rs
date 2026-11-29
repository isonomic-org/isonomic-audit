// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! C3 `multiple-placeholders` (low/multiple_placeholders.rs): a modifier
//! where one placeholder `_;` can be followed, along some path of the
//! body's control flow, by another. The function body then runs twice.
//! C3 builds its control flow graph of the modifier body
//! (`context/flow`), takes each placeholder reachable from the start, and
//! reports the modifier if a different placeholder is reachable from one
//! of them. The port builds a graph with the same paths:
//!
//! - statements run in order; `return` goes to the end of the body;
//! - `if` goes to either branch, or past the statement without an `else`;
//! - a loop's condition goes to the body and past the loop; the body goes
//!   back to the condition, through the update expression of a `for`;
//! - `break` goes past the innermost loop and `continue` to its condition
//!   (to the update of a `for`); outside a loop, both go to the end;
//! - `revert(...)`, `require(...)` and a `revert` statement do not end a
//!   path, as C3 models them as plain statements;
//! - a `try` statement and an assembly block are single statements: C3
//!   does not look inside them, so a placeholder in a `try` clause is not
//!   seen.

use super::{MultiplePlaceholders, Severity, SolLint};
use crate::linter::{EarlyLintPass, LintContext};
use solar::ast::{self, FunctionKind, ItemFunction, StmtKind};

declare_c3_lint!(
    MULTIPLE_PLACEHOLDERS,
    Severity::Low,
    "multiple-placeholders",
    "modifier can run its placeholder more than once"
);

/// A node of the graph: an edge list and whether it is a placeholder.
#[derive(Default)]
struct Node {
    next: Vec<usize>,
    placeholder: bool,
}

/// Where `break` and `continue` go inside the innermost loop.
#[derive(Clone, Copy)]
struct Loop {
    exit: usize,
    cont: usize,
}

struct Graph {
    nodes: Vec<Node>,
    end: usize,
}

impl Graph {
    fn node(&mut self, next: &[usize], placeholder: bool) -> usize {
        self.nodes.push(Node { next: next.to_vec(), placeholder });
        self.nodes.len() - 1
    }

    /// The entry of `stmts` run in order, followed by `next`.
    fn stmts(&mut self, stmts: &[ast::Stmt<'_>], next: usize, lp: Option<Loop>) -> usize {
        stmts.iter().rev().fold(next, |next, stmt| self.stmt(stmt, next, lp))
    }

    /// The entry of `stmt`, followed by `next`.
    fn stmt(&mut self, stmt: &ast::Stmt<'_>, next: usize, lp: Option<Loop>) -> usize {
        match &stmt.kind {
            StmtKind::Placeholder => self.node(&[next], true),
            StmtKind::Return(_) => self.node(&[self.end], false),
            StmtKind::Break => self.node(&[lp.map_or(self.end, |l| l.exit)], false),
            StmtKind::Continue => self.node(&[lp.map_or(self.end, |l| l.cont)], false),
            StmtKind::Block(block) | StmtKind::UncheckedBlock(block) => {
                self.stmts(block.stmts, next, lp)
            }
            StmtKind::If(_, then, other) => {
                let then = self.stmt(then, next, lp);
                let other = match other {
                    Some(other) => self.stmt(other, next, lp),
                    None => next,
                };
                self.node(&[then, other], false)
            }
            StmtKind::While(_, body) => {
                let cond = self.node(&[], false);
                let body = self.stmt(body, cond, Some(Loop { exit: next, cont: cond }));
                self.nodes[cond].next = vec![next, body];
                cond
            }
            StmtKind::DoWhile(body, _) => {
                let cond = self.node(&[], false);
                let body = self.stmt(body, cond, Some(Loop { exit: next, cont: cond }));
                self.nodes[cond].next = vec![body, next];
                body
            }
            StmtKind::For { init, body, .. } => {
                let cond = self.node(&[], false);
                let update = self.node(&[cond], false);
                let body = self.stmt(body, update, Some(Loop { exit: next, cont: update }));
                self.nodes[cond].next = vec![body, next];
                match init {
                    Some(init) => self.stmt(init, cond, lp),
                    None => cond,
                }
            }
            // A plain statement, `try` and assembly included.
            _ => next,
        }
    }

    /// The nodes reachable from `from`, `from` included.
    fn reach(&self, from: usize) -> Vec<bool> {
        let mut seen = vec![false; self.nodes.len()];
        let mut todo = vec![from];
        while let Some(n) = todo.pop() {
            if !std::mem::replace(&mut seen[n], true) {
                todo.extend(&self.nodes[n].next);
            }
        }
        seen
    }
}

fn runs_placeholder_twice(body: &ast::Block<'_>) -> bool {
    let mut graph = Graph { nodes: Vec::new(), end: 0 };
    graph.end = graph.node(&[], false);
    let start = graph.stmts(body.stmts, graph.end, None);
    let placeholders = |seen: &[bool]| {
        (0..graph.nodes.len()).filter(|&n| seen[n] && graph.nodes[n].placeholder).count()
    };
    let from_start = graph.reach(start);
    (0..graph.nodes.len())
        .filter(|&n| from_start[n] && graph.nodes[n].placeholder)
        .any(|p| placeholders(&graph.reach(p)) > 1)
}

impl<'ast> EarlyLintPass<'ast> for MultiplePlaceholders {
    fn check_item_function(&mut self, ctx: &LintContext, func: &'ast ItemFunction<'ast>) {
        if func.kind != FunctionKind::Modifier {
            return;
        }
        let Some(body) = &func.body else { return };
        if runs_placeholder_twice(body) {
            let span = func.header.name.map_or(func.header.span, |n| n.span);
            ctx.emit(&MULTIPLE_PLACEHOLDERS, span);
        }
    }
}
