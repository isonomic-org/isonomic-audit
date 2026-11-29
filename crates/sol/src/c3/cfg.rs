// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! C3's control flow graph of a function body (`Cfg::from_function_body`),
//! over C1's semantic model. Its nodes are what C3's graph reflects to the
//! syntax tree: each simple statement (a declaration, an expression, `emit`,
//! `revert`, `return`, `break`, `continue`, `_`, a `try` statement with its
//! clauses, an assembly block) and the condition of each `if` and loop.
//! Blocks, branches and loops only shape the edges: an `if` condition leads
//! to both branches, a loop condition to the body and past the loop,
//! `return` to the end of the body, `break` past its loop and `continue` to
//! its loop's update or condition. `revert` and `require` lead on to the
//! next statement, as in C3.
//!
//! C1 lowers every loop to one `loop` statement: `while (c) s` to
//! `loop { if (c) s else break; }`, `do s while (c)` to
//! `loop { s; if (c) continue else break; }` and a `for` to its
//! initializer and `loop { if (c) { body } else break; }` with the update
//! kept beside it. The condition of each such `if` is the loop's condition.
//! A `for` without a condition still leads past the loop, as in C3, whose
//! condition node always has that edge.

use solar::{
    interface::Span,
    sema::hir::{self, LoopSource, StmtKind},
};

/// What a node holds.
#[derive(Clone, Copy)]
pub(crate) enum Node<'hir> {
    /// The end of the body, or a loop's head: nothing of the source.
    Join,
    Stmt(&'hir hir::Stmt<'hir>),
    Cond(&'hir hir::Expr<'hir>),
}

impl Node<'_> {
    /// The span C3 reports for the node.
    pub(crate) fn span(&self) -> Option<Span> {
        match self {
            Node::Join => None,
            Node::Stmt(s) => Some(s.span),
            Node::Cond(e) => Some(e.span),
        }
    }
}

pub(crate) struct Cfg<'hir> {
    pub nodes: Vec<Node<'hir>>,
    /// The node the body starts at. A node after a `return`, `break` or
    /// `continue` is built but not reachable from it.
    pub entry: usize,
    succ: Vec<Vec<usize>>,
}

/// Where `break` and `continue` lead in the loop being built.
#[derive(Clone, Copy)]
struct Jumps {
    brk: usize,
    cont: usize,
}

/// The end of the body.
const END: usize = 0;

/// Whether an `if` is the one C1 builds for a loop's condition: its `else`
/// is a `break` that C1 gives the span of the whole loop, which starts
/// before the condition. A `break` written in the source comes after it.
pub(crate) fn is_loop_condition(stmt: &hir::Stmt<'_>) -> bool {
    matches!(stmt.kind, StmtKind::If(cond, _, Some(e))
        if matches!(e.kind, StmtKind::Break) && e.span.lo() < cond.span.lo())
}

impl<'hir> Cfg<'hir> {
    /// The graph of a function body.
    pub(crate) fn of_body(body: &'hir [hir::Stmt<'hir>]) -> Self {
        let mut cfg = Cfg { nodes: vec![Node::Join], entry: END, succ: vec![Vec::new()] };
        let jumps = Jumps { brk: END, cont: END };
        cfg.entry = cfg.seq(body, END, jumps);
        cfg
    }

    fn add(&mut self, node: Node<'hir>, succ: Vec<usize>) -> usize {
        self.nodes.push(node);
        self.succ.push(succ);
        self.nodes.len() - 1
    }

    /// Builds `stmts` in order, leading to `exit`; returns the entry.
    fn seq(&mut self, stmts: &'hir [hir::Stmt<'hir>], exit: usize, jumps: Jumps) -> usize {
        stmts.iter().rev().fold(exit, |next, stmt| self.stmt(stmt, next, jumps))
    }

    fn stmt(&mut self, stmt: &'hir hir::Stmt<'hir>, exit: usize, jumps: Jumps) -> usize {
        match &stmt.kind {
            StmtKind::Block(block) | StmtKind::UncheckedBlock(block) => {
                self.seq(block.stmts, exit, jumps)
            }
            StmtKind::Return(_) => self.add(Node::Stmt(stmt), vec![END]),
            StmtKind::Break => self.add(Node::Stmt(stmt), vec![jumps.brk]),
            StmtKind::Continue => self.add(Node::Stmt(stmt), vec![jumps.cont]),
            StmtKind::If(cond, then, els) => {
                let then = self.stmt(then, exit, jumps);
                let els = els.map_or(exit, |e| self.stmt(e, exit, jumps));
                self.add(Node::Cond(cond), vec![then, els])
            }
            StmtKind::Loop(block, source) => self.lp(block.stmts, source, exit),
            _ => self.add(Node::Stmt(stmt), vec![exit]),
        }
    }

    fn lp(
        &mut self,
        stmts: &'hir [hir::Stmt<'hir>],
        source: &LoopSource<'hir>,
        exit: usize,
    ) -> usize {
        let head = self.add(Node::Join, Vec::new());
        let entry = match source {
            LoopSource::For { update } => {
                let next = update.map_or(head, |u| self.add(Node::Stmt(u), vec![head]));
                let entry = self.seq(stmts, next, Jumps { brk: exit, cont: next });
                if !matches!(stmts, [s] if is_loop_condition(s)) {
                    self.succ[head].push(exit);
                }
                entry
            }
            LoopSource::DoWhile => match stmts {
                [body, check] => {
                    // The check's own `continue` starts the next round; one
                    // in the body goes to the condition.
                    let check = self.stmt(check, head, Jumps { brk: exit, cont: head });
                    self.stmt(body, check, Jumps { brk: exit, cont: check })
                }
                _ => self.seq(stmts, head, Jumps { brk: exit, cont: head }),
            },
            _ => self.seq(stmts, head, Jumps { brk: exit, cont: head }),
        };
        self.succ[head].insert(0, entry);
        head
    }

    /// Every node reachable from `from`, `from` included.
    pub(crate) fn reachable(&self, from: usize) -> Vec<usize> {
        let mut seen = vec![false; self.nodes.len()];
        let mut todo = vec![from];
        let mut out = Vec::new();
        while let Some(n) = todo.pop() {
            if std::mem::replace(&mut seen[n], true) {
                continue;
            }
            out.push(n);
            todo.extend(self.succ[n].iter().copied());
        }
        out
    }
}
