// Copied from C2 (THIRD_PARTY_NOTICES.md) at 4be7c860532e: Part 1 of crates/lint/src/sol/high/enumerable_loop_removal.rs
// Copyright the C2 contributors.
// SPDX-License-Identifier: MIT OR Apache-2.0
/// What each local `storage` reference names at the point being analyzed, the latest entry
/// winning; `None` marks a reference no straight-line reading gives one answer for.
type Bindings = [(VariableId, Option<SetPath>)];

/// The path a set expression names, or `None` when it cannot be read: an index that varies, a
/// call result, a reference without one straight-line binding, anything the analysis would have
/// to evaluate.
fn set_path(
    gcx: Gcx<'_>,
    expr: &Expr<'_>,
    bindings: &Bindings,
    seen: &mut Vec<VariableId>,
) -> Option<SetPath> {
    match &expr.peel_parens().kind {
        ExprKind::Ident(_) => {
            let var = gcx.resolved_variable(expr)?;
            if seen.contains(&var) {
                return None;
            }
            seen.push(var);
            let variable = gcx.hir.variable(var);
            if !matches!(variable.kind, VarKind::Statement) {
                return Some(SetPath { base: var, steps: Vec::new() });
            }
            // A local `storage` reference is another name for the set its last binding gave it.
            // One declared inside the analyzed loop has no entry and is bound by its initializer
            // anew each turn; a tuple-destructured one has neither and may name any set.
            match bindings.iter().rev().find(|(bound, _)| *bound == var) {
                Some((_, binding)) => binding.clone(),
                None => set_path(gcx, variable.initializer?, bindings, seen),
            }
        }
        ExprKind::Member(base, field) => {
            let mut path = set_path(gcx, base, bindings, seen)?;
            path.steps.push(Step::Field(field.name));
            Some(path)
        }
        ExprKind::Index(base, Some(index)) => {
            let ExprKind::Lit(lit) = &index.peel_parens().kind else { return None };
            let LitKind::Number(key) = &lit.kind else { return None };
            let mut path = set_path(gcx, base, bindings, seen)?;
            path.steps.push(Step::Key(*key));
            Some(path)
        }
        _ => None,
    }
}
