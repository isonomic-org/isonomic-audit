// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! C3's `ApproximateStorageChangeFinder`: the state a function, a modifier
//! or one statement writes.

use solar::{
    ast::DataLocation,
    sema::{
        Gcx,
        hir::{self, ExprKind, FunctionId, VariableId, Visit},
        ty::TyKind,
    },
};
use std::{collections::HashSet, ops::ControlFlow};

/// C3's `ApproximateStorageChangeFinder` over one function or modifier: the
/// state variables it writes, by assignment, `delete`, `++`, `--`, `push`
/// or `pop` on the variable or a part of it, and whether it writes through
/// a local storage pointer. A pointer declared or assigned from a state
/// variable links to it, so a write through the pointer counts for that
/// variable too.
#[derive(Default)]
pub(crate) struct StorageWrites {
    pub state: HashSet<VariableId>,
    pub through_pointer: bool,
}

impl StorageWrites {
    pub(crate) fn of(gcx: Gcx<'_>, fid: FunctionId) -> Self {
        let mut finder = WriteFinder::new(gcx);
        let _ = finder.visit_nested_function(fid);
        let WriteFinder { mut out, pointers, links, .. } = finder;
        for (pointer, state) in links {
            if pointers.contains(&pointer) {
                out.state.insert(state);
            }
        }
        out
    }

    pub(crate) fn any(&self) -> bool {
        !self.state.is_empty() || self.through_pointer
    }

    /// Whether one statement writes state, through a storage pointer too:
    /// C3's finder on one node of its control flow graph.
    pub(crate) fn in_stmt<'gcx>(gcx: Gcx<'gcx>, stmt: &'gcx hir::Stmt<'gcx>) -> bool {
        let mut finder = WriteFinder::new(gcx);
        let _ = finder.visit_stmt(stmt);
        finder.out.any()
    }

    /// Whether one expression writes state, through a storage pointer too.
    pub(crate) fn in_expr<'gcx>(gcx: Gcx<'gcx>, expr: &'gcx hir::Expr<'gcx>) -> bool {
        let mut finder = WriteFinder::new(gcx);
        let _ = finder.visit_expr(expr);
        finder.out.any()
    }
}

struct WriteFinder<'gcx> {
    gcx: Gcx<'gcx>,
    out: StorageWrites,
    /// Local storage pointers written through.
    pointers: HashSet<VariableId>,
    /// (pointer, state variable) pairs from `p = s` and `T storage p = s`.
    links: Vec<(VariableId, VariableId)>,
}

impl<'gcx> WriteFinder<'gcx> {
    fn new(gcx: Gcx<'gcx>) -> Self {
        WriteFinder { gcx, out: StorageWrites::default(), pointers: HashSet::new(), links: Vec::new() }
    }

    /// The variables at the root of `expr`, each with whether `expr` names
    /// it bare: C3's `find_base`.
    fn bases(&self, expr: &hir::Expr<'_>, out: &mut Vec<(Option<VariableId>, bool)>) {
        match &expr.kind {
            ExprKind::Ident(_) => out.push((self.gcx.resolved_variable(expr), true)),
            ExprKind::Index(base, _) | ExprKind::Member(base, _) => {
                let start = out.len();
                self.bases(base, out);
                for entry in &mut out[start..] {
                    entry.1 = false;
                }
            }
            ExprKind::Tuple(elems) => {
                for elem in elems.iter() {
                    match elem {
                        Some(e) => self.bases(e, out),
                        None => out.push((None, false)),
                    }
                }
            }
            _ => {}
        }
    }

    fn write(&mut self, target: &hir::Expr<'_>, skip_bare_pointers: bool) {
        let mut bases = Vec::new();
        self.bases(target, &mut bases);
        for (var, bare) in bases {
            let Some(vid) = var else { continue };
            let v = self.gcx.hir.variable(vid);
            // C3 leaves transient variables out.
            if v.data_location == Some(DataLocation::Transient) {
                continue;
            }
            if v.kind.is_state() {
                self.out.state.insert(vid);
            } else if v.data_location == Some(DataLocation::Storage)
                && !(bare && skip_bare_pointers)
            {
                self.pointers.insert(vid);
                self.out.through_pointer = true;
            }
        }
    }

    fn link(&mut self, lhs: &[(Option<VariableId>, bool)], rhs: &hir::Expr<'_>) {
        let mut right = Vec::new();
        self.bases(rhs, &mut right);
        if lhs.len() != right.len() {
            return;
        }
        for (&(l, _), (r, _)) in lhs.iter().zip(right) {
            let (Some(l), Some(r)) = (l, r) else { continue };
            let (lv, rv) = (self.gcx.hir.variable(l), self.gcx.hir.variable(r));
            if !lv.kind.is_state()
                && lv.data_location == Some(DataLocation::Storage)
                && rv.kind.is_state()
                && rv.data_location != Some(DataLocation::Transient)
            {
                self.links.push((l, r));
            }
        }
    }
}

impl<'gcx> Visit<'gcx> for WriteFinder<'gcx> {
    type BreakValue = ();

    fn hir(&self) -> &'gcx hir::Hir<'gcx> {
        &self.gcx.hir
    }

    fn visit_stmt(&mut self, stmt: &'gcx hir::Stmt<'gcx>) -> ControlFlow<()> {
        match stmt.kind {
            hir::StmtKind::DeclSingle(vid) => {
                if let Some(init) = self.gcx.hir.variable(vid).initializer {
                    self.link(&[(Some(vid), true)], init);
                }
            }
            hir::StmtKind::DeclMulti(vars, init) => {
                let lhs: Vec<_> = vars.iter().map(|v| (*v, true)).collect();
                self.link(&lhs, init);
            }
            _ => {}
        }
        self.walk_stmt(stmt)
    }

    fn visit_expr(&mut self, expr: &'gcx hir::Expr<'gcx>) -> ControlFlow<()> {
        match &expr.kind {
            ExprKind::Assign(lhs, _, rhs) => {
                // Assigning to a bare pointer moves the pointer; it writes
                // nothing in storage.
                self.write(lhs, true);
                let mut left = Vec::new();
                self.bases(lhs, &mut left);
                self.link(&left, rhs);
            }
            ExprKind::Delete(target) => self.write(target, false),
            ExprKind::Unary(op, target)
                if matches!(
                    op.kind,
                    hir::UnOpKind::PreInc
                        | hir::UnOpKind::PostInc
                        | hir::UnOpKind::PreDec
                        | hir::UnOpKind::PostDec
                ) =>
            {
                self.write(target, false)
            }
            ExprKind::Member(base, name)
                if matches!(name.as_str(), "push" | "pop")
                    && self.gcx.type_of_expr(base.id).is_some_and(|ty| {
                        matches!(ty.kind, TyKind::Ref(inner, DataLocation::Storage)
                            if matches!(inner.kind, TyKind::DynArray(_)))
                    }) =>
            {
                self.write(base, false)
            }
            _ => {}
        }
        self.walk_expr(expr)
    }
}
