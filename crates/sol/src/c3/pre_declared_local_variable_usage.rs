// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! C3 `pre-declared-local-variable-usage` (high/pre_declared_variable_usage.rs):
//! a local variable used before the line that declares it. Before 0.5 a
//! local was in scope in its whole function, so the use compiled and read
//! or wrote the later variable. C3 reads the compiler's name resolution;
//! C1 resolves names with today's block scoping, where such a use does not
//! resolve, so the port works on the syntax tree, in files whose pragma
//! allows a compiler older than 0.5 (C3's version test, `first_pragma_below`;
//! on later compilers such a use cannot compile). In each implemented
//! function (not modifiers, which C3 does not read), an identifier that
//! names a local declared later in the same function, with no parameter or
//! earlier declaration of that name, is reported at the use.

use super::{PreDeclaredLocalVariableUsage, Severity, SolLint, first_pragma_below};
use crate::linter::{EarlyLintPass, LintContext};
use solar::{
    ast::{
        Expr, ExprKind, FunctionKind, ItemFunction, ItemKind, SourceUnit, Type, TypeKind,
        VariableDefinition, visit::Visit,
    },
    interface::{BytePos, Span, Symbol},
};
use std::{collections::HashMap, ops::ControlFlow};

declare_c3_lint!(
    PRE_DECLARED_LOCAL_VARIABLE_USAGE,
    Severity::Med,
    "pre-declared-local-variable-usage",
    "local variable is used before it is declared"
);

impl<'ast> EarlyLintPass<'ast> for PreDeclaredLocalVariableUsage {
    fn check_full_source_unit(
        &mut self,
        ctx: &LintContext<'ast, '_>,
        unit: &'ast SourceUnit<'ast>,
    ) {
        if !first_pragma_below(unit, 5) {
            return;
        }
        for item in unit.items.iter() {
            match &item.kind {
                ItemKind::Function(f) => check_function(ctx, f),
                ItemKind::Contract(c) => {
                    for inner in c.body.iter() {
                        if let ItemKind::Function(f) = &inner.kind
                            && f.kind != FunctionKind::Modifier
                        {
                            check_function(ctx, f);
                        }
                    }
                }
                _ => {}
            }
        }
    }
}

fn check_function<'ast>(ctx: &LintContext<'_, '_>, func: &'ast ItemFunction<'ast>) {
    let Some(body) = &func.body else { return };
    let mut walk = Walk::default();
    for param in func.header.parameters.iter().chain(func.header.returns()) {
        walk.declare(param);
    }
    for stmt in body.iter() {
        let _ = walk.visit_stmt(stmt);
    }
    for (name, span) in walk.uses {
        if walk.first_decl.get(&name).is_some_and(|&decl| span.lo() < decl) {
            ctx.emit(&PRE_DECLARED_LOCAL_VARIABLE_USAGE, span);
        }
    }
}

#[derive(Default)]
struct Walk {
    /// Where each name is first declared in the function.
    first_decl: HashMap<Symbol, BytePos>,
    uses: Vec<(Symbol, Span)>,
}

impl Walk {
    fn declare(&mut self, var: &VariableDefinition<'_>) {
        if let Some(name) = var.name {
            let at = self.first_decl.entry(name.name).or_insert(var.span.lo());
            *at = (*at).min(var.span.lo());
        }
    }
}

impl<'ast> Visit<'ast> for Walk {
    type BreakValue = ();

    fn visit_variable_definition(
        &mut self,
        var: &'ast VariableDefinition<'ast>,
    ) -> ControlFlow<()> {
        self.declare(var);
        self.walk_variable_definition(var)
    }

    /// The parameter names of a function type declare nothing in the
    /// function, wherever the type appears (a variable's own type, an array
    /// element, a mapping value): its parameters are not walked.
    fn visit_ty(&mut self, ty: &'ast Type<'ast>) -> ControlFlow<()> {
        if matches!(ty.kind, TypeKind::Function(_)) {
            return ControlFlow::Continue(());
        }
        self.walk_ty(ty)
    }

    fn visit_expr(&mut self, expr: &'ast Expr<'ast>) -> ControlFlow<()> {
        if let ExprKind::Ident(id) = &expr.kind {
            self.uses.push((id.name, expr.span));
        }
        self.walk_expr(expr)
    }
}
