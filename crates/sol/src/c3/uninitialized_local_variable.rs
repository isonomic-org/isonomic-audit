// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! C3 `uninitialized-local-variable` (low/uninitialized_local_variable.rs):
//! a local variable declared without a value and never assigned. C3 takes
//! every variable declared by a declaration statement with no initial
//! value (`uint x;`, a `for` loop's `uint i;` too) and drops:
//!
//! - each variable named anywhere on the left of an assignment, of any
//!   operator, anywhere in the project (`x = 1`, and in `a[i] = 1` both `a`
//!   and `i`); `x++`, `delete x` and passing `x` to a call do not count;
//! - each variable whose name, in full, is assigned in inline assembly
//!   anywhere in the project (`x := 1` drops every local named `x`;
//!   `x.slot := s` drops none, since the name is `x.slot`), in a file
//!   whose first `pragma solidity` allows a 0.6 or later release, or that
//!   has none: older compilers export an assembly block as a string, so C3
//!   sees no Yul assignment in a file only they can build;
//! - each variable whose type string holds `struct `: a struct, or a type
//!   that names one.
//!
//! Whether the variable is read does not matter. C3 reports the variable
//! declaration.
//!
//! The port is a project pass: the assignments and the assembly names are
//! collected once per run, over every source of the compilation, and only
//! declarations in the project's own files are emitted.

use super::{
    Severity, SolLint, UninitializedLocalVariable, outside_assembly::walk_source,
    solidity_pragma, state_no_address_check::names_type, yul_return::allows_yul_ast,
};
use crate::linter::{Lint, ProjectLintEmitter, ProjectLintPass, ProjectSource};
use solar::{
    ast::{self, visit::Visit, yul},
    interface::source_map::FileName,
    sema::{
        hir::{ExprKind, StmtKind, VariableId},
        ty::TyKind,
    },
};
use std::{
    collections::{BTreeSet, HashSet},
    ops::ControlFlow,
};

declare_c3_lint!(
    UNINITIALIZED_LOCAL_VARIABLE,
    Severity::Low,
    "uninitialized-local-variable",
    "local variable is declared without a value and never assigned"
);

/// The names assigned in inline assembly, each path joined by `.`.
#[derive(Default)]
struct YulAssigned(HashSet<String>);

impl YulAssigned {
    fn add(&mut self, path: &ast::PathSlice) {
        let names: Vec<&str> = path.segments().iter().map(|s| s.as_str()).collect();
        self.0.insert(names.join("."));
    }
}

impl<'ast> Visit<'ast> for YulAssigned {
    type BreakValue = ();

    fn visit_yul_stmt(&mut self, stmt: &'ast yul::Stmt<'ast>) -> ControlFlow<()> {
        match &stmt.kind {
            yul::StmtKind::AssignSingle(path, _) => self.add(path),
            yul::StmtKind::AssignMulti(paths, _) => paths.iter().for_each(|p| self.add(p)),
            _ => {}
        }
        self.walk_yul_stmt(stmt)
    }
}

impl<'ast> ProjectLintPass<'ast> for UninitializedLocalVariable {
    fn check_project(&mut self, ctx: &ProjectLintEmitter<'_, '_>, sources: &[ProjectSource<'ast>]) {
        if !ctx.is_lint_enabled(UNINITIALIZED_LOCAL_VARIABLE.id()) {
            return;
        }
        let gcx = ctx.gcx();
        let mut declared = BTreeSet::new();
        let mut assigned: HashSet<VariableId> = HashSet::new();
        let mut yul = YulAssigned::default();
        for id in gcx.hir.source_ids() {
            let mut decls = Vec::new();
            walk_source(
                gcx,
                id,
                |expr| {
                    if let ExprKind::Assign(lhs, ..) = expr.kind {
                        let _ = lhs.visit(&mut |e| {
                            if matches!(e.kind, ExprKind::Ident(_))
                                && let Some(vid) = gcx.resolved_variable(e)
                            {
                                assigned.insert(vid);
                            }
                            ControlFlow::<()>::Continue(())
                        });
                    }
                },
                |stmt| {
                    if let StmtKind::DeclSingle(vid) = stmt.kind
                        && gcx.hir.variable(vid).initializer.is_none()
                    {
                        decls.push(vid);
                    }
                },
            );
            declared.extend(decls);
            let file = &gcx.hir.source(id).file;
            // Compilers before 0.6 export an assembly block as a string, so
            // C3 sees no Yul assignment in a file only they can build.
            if let Some(unit) = gcx.sources.get_file(file).and_then(|s| s.1.ast.as_ref())
                && solidity_pragma(unit).is_none_or(allows_yul_ast)
            {
                let _ = yul.visit_source_unit(unit);
            }
        }
        for vid in declared {
            let var = gcx.hir.variable(vid);
            if assigned.contains(&vid)
                || var.name.is_some_and(|n| yul.0.contains(n.as_str()))
                || names_type(gcx.type_of_item(vid.into()), &|k| matches!(k, TyKind::Struct(_)))
            {
                continue;
            }
            let FileName::Real(path) = &gcx.hir.source(var.source).file.name else { continue };
            if let Some(source) = sources.iter().find(|s| &s.path == path) {
                ctx.emit(source, &UNINITIALIZED_LOCAL_VARIABLE, var.span);
            }
        }
    }
}
