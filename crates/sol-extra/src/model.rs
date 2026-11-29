// Copyright 2026 Anud Inc.
// Ported from C4 (THIRD_PARTY_NOTICES.md) at 97c1d10d8107:
// core/declarations/contract.py and core/declarations/function.py.
// Copyright the C4 contributors.
// SPDX-License-Identifier: AGPL-3.0-only

//! The notions of C4's that the ports rely on, on C1's HIR. Each is C4's
//! as far as C1's model gives it; `docs/sol-c4-gap.md` lists what differs.
//!
//! - A derived contract is one no other contract inherits
//!   (`contracts_derived`).
//! - A contract's functions are those it declares and inherits, modifiers
//!   left out; one is shadowed when a more derived contract declares a
//!   function with the same name and parameter types (`functions`,
//!   `is_shadowed`). Its entry points are the public and external ones
//!   that are not shadowed, with the fallback function
//!   (`functions_entry_points`). A constructor counts as public; C4 gives
//!   one declared `internal` (before 0.7) internal visibility, the port
//!   does not.
//! - A function's calls are read from its body as C4's intermediate
//!   representation records them: internal calls (to functions and
//!   modifiers of the contract, through virtual dispatch in the contract
//!   being analysed, and to free functions), library calls, low-level
//!   calls on an address, and calls of the language's builtins.
//! - The recursive version of a property follows C4's `_explore_functions`:
//!   the function itself and, from it and from each function reached, the
//!   functions it calls internally, the library functions it calls and its
//!   modifiers.

use isonomic_audit_sol::sol::analysis::{expr_is_address, for_each_lhs_var};
use solar::{
    ast::{ContractKind, FunctionKind, Visibility},
    interface::{Span, kw, source_map::FileName},
    sema::{
        Gcx,
        builtins::Builtin,
        hir::{self, ContractId, Expr, ExprKind, FunctionId, ItemId, Stmt, StmtKind, Visit},
        ty::TyKind,
    },
};
use solar_lint::{Lint, ProjectLintContext, ProjectSource};
use std::{collections::HashSet, ops::ControlFlow};

/// The contracts no other contract inherits, in declaration order.
pub fn derived(gcx: Gcx<'_>) -> Vec<ContractId> {
    let mut inherited = HashSet::new();
    for (_, contract) in gcx.hir.contracts_enumerated() {
        inherited.extend(contract.linearized_bases.iter().skip(1).copied());
    }
    gcx.hir.contract_ids().filter(|c| !inherited.contains(c)).collect()
}

/// A contract's bases, most derived first, without the contract itself
/// (`inheritance`).
pub fn inheritance(gcx: Gcx<'_>, cid: ContractId) -> &[ContractId] {
    gcx.hir.contract(cid).linearized_bases.get(1..).unwrap_or(&[])
}

/// What makes two functions the same to C4: kind, name and parameter
/// types as written.
fn key(gcx: Gcx<'_>, fid: FunctionId) -> (FunctionKind, String) {
    let func = gcx.hir.function(fid);
    let params: Vec<String> = func
        .parameters
        .iter()
        .map(|&p| gcx.type_of_hir_ty(&gcx.hir.variable(p).ty).display(gcx).to_string())
        .collect();
    let name = func.name.map(|n| n.to_string()).unwrap_or_default();
    (func.kind, format!("{name}({})", params.join(",")))
}

/// A function of a contract, declared or inherited.
#[derive(Clone, Copy, Debug)]
pub struct Func {
    pub id: FunctionId,
    pub shadowed: bool,
}

/// The functions of `cid` (`functions`): its own and those of its bases,
/// most derived first, modifiers left out.
pub fn functions(gcx: Gcx<'_>, cid: ContractId) -> Vec<Func> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for &base in gcx.hir.contract(cid).linearized_bases {
        for fid in gcx.hir.contract(base).functions() {
            if gcx.hir.function(fid).kind == FunctionKind::Modifier {
                continue;
            }
            let shadowed = !seen.insert(key(gcx, fid));
            out.push(Func { id: fid, shadowed });
        }
    }
    out
}

/// The modifiers of `cid` and its bases, most derived first.
pub fn modifiers(gcx: Gcx<'_>, cid: ContractId) -> Vec<FunctionId> {
    let bases = gcx.hir.contract(cid).linearized_bases;
    bases
        .iter()
        .flat_map(|&b| gcx.hir.contract(b).functions())
        .filter(|&f| gcx.hir.function(f).kind == FunctionKind::Modifier)
        .collect()
}

/// Whether the function is public or external, a constructor counting as
/// public whatever it declares.
pub fn is_public(gcx: Gcx<'_>, fid: FunctionId) -> bool {
    let func = gcx.hir.function(fid);
    func.kind == FunctionKind::Constructor
        || matches!(func.visibility, Visibility::Public | Visibility::External)
}

/// The entry points of `cid` (`functions_entry_points`).
pub fn entry_points(gcx: Gcx<'_>, cid: ContractId) -> Vec<FunctionId> {
    functions(gcx, cid)
        .into_iter()
        .filter(|f| {
            let kind = gcx.hir.function(f.id).kind;
            (is_public(gcx, f.id) && !f.shadowed) || kind == FunctionKind::Fallback
        })
        .map(|f| f.id)
        .collect()
}

/// The modifiers a function invokes, resolved in `cid`.
pub fn invoked_modifiers(
    gcx: Gcx<'_>,
    cid: Option<ContractId>,
    fid: FunctionId,
) -> Vec<FunctionId> {
    let func = gcx.hir.function(fid);
    func.modifiers
        .iter()
        .filter_map(|m| match cid {
            Some(c) => gcx.resolve_modifier_target(c, m),
            None => m.id.as_function(),
        })
        .filter(|&m| gcx.hir.function(m).kind == FunctionKind::Modifier)
        .collect()
}

/// The names of the modifiers a function invokes, as written.
pub fn modifier_names(gcx: Gcx<'_>, fid: FunctionId) -> Vec<String> {
    gcx.hir
        .function(fid)
        .modifiers
        .iter()
        .filter_map(|m| m.id.as_function())
        .filter_map(|m| gcx.hir.function(m).name.map(|n| n.to_string()))
        .collect()
}

/// One call in a function body.
#[derive(Clone, Copy, Debug)]
pub enum Call {
    /// To a function or modifier of the contract, or a free function.
    Internal(FunctionId),
    /// To a function of a library.
    Library(FunctionId),
    /// `delegatecall` on an address.
    Delegatecall,
    /// A builtin of the language or of Yul.
    Builtin(Builtin),
}

/// The calls a function makes in its own body, in source order, with the
/// contract virtual calls resolve in.
pub fn calls<'gcx>(gcx: Gcx<'gcx>, cid: Option<ContractId>, fid: FunctionId) -> Vec<Call> {
    let mut out = Vec::new();
    let Some(body) = gcx.hir.function(fid).body else { return out };
    let mut walker = Exprs { gcx, f: |e: &'gcx Expr<'gcx>| call_of(gcx, cid, e, &mut out) };
    for stmt in body.stmts {
        let _ = walker.visit_stmt(stmt);
    }
    out
}

/// The calls made in `expr` and its sub-expressions, in source order.
pub fn expr_calls<'gcx>(
    gcx: Gcx<'gcx>,
    cid: Option<ContractId>,
    expr: &'gcx Expr<'gcx>,
) -> Vec<Call> {
    let mut out = Vec::new();
    let mut walker = Exprs { gcx, f: |e: &'gcx Expr<'gcx>| call_of(gcx, cid, e, &mut out) };
    let _ = walker.visit_expr(expr);
    out
}

fn call_of<'gcx>(
    gcx: Gcx<'gcx>,
    cid: Option<ContractId>,
    expr: &'gcx Expr<'gcx>,
    out: &mut Vec<Call>,
) {
    let ExprKind::Call(callee, ..) = &expr.kind else { return };
    let (callee, _) = callee.split_call_options();
    let callee = callee.peel_parens();
    if let ExprKind::Member(base, name) = &callee.kind
        && name.name == kw::Delegatecall
        && expr_is_address(gcx, base)
    {
        out.push(Call::Delegatecall);
        return;
    }
    match gcx.resolved_callee(callee.id).map(|r| r.res).or_else(|| gcx.resolved_expr(callee)) {
        Some(hir::Res::Builtin(builtin)) => out.push(Call::Builtin(builtin)),
        Some(hir::Res::Item(ItemId::Function(target))) => {
            let in_library = gcx
                .hir
                .function(target)
                .contract
                .is_some_and(|c| gcx.hir.contract(c).kind == ContractKind::Library);
            match &callee.kind {
                ExprKind::Ident(_) => {
                    let target = match cid {
                        Some(c) if !in_library => gcx.resolve_virtual_function(c, target),
                        _ => target,
                    };
                    out.push(Call::Internal(target));
                }
                ExprKind::Member(base, _) => match gcx.type_of_expr(base.id).map(|t| t.kind) {
                    Some(TyKind::Type(ty)) => match ty.kind {
                        TyKind::Contract(_) if in_library => out.push(Call::Library(target)),
                        TyKind::Contract(_) => out.push(Call::Internal(target)),
                        TyKind::Super(defining) => {
                            let target = match cid {
                                Some(c) => gcx.resolve_super_function(c, defining, target),
                                None => target,
                            };
                            out.push(Call::Internal(target));
                        }
                        _ => {}
                    },
                    // A function attached with `using for`.
                    _ if in_library => out.push(Call::Library(target)),
                    _ => {}
                },
                _ => {}
            }
        }
        _ => {}
    }
}

/// The functions and modifiers `fid` calls internally, its modifiers
/// first.
pub fn internal_calls(gcx: Gcx<'_>, cid: Option<ContractId>, fid: FunctionId) -> Vec<FunctionId> {
    let mut out = invoked_modifiers(gcx, cid, fid);
    out.extend(calls(gcx, cid, fid).into_iter().filter_map(|c| match c {
        Call::Internal(f) => Some(f),
        _ => None,
    }));
    out
}

/// The functions, modifiers and library functions `fid` calls: what C4's
/// `_explore_functions` follows from each function it reaches.
fn callees(gcx: Gcx<'_>, cid: Option<ContractId>, fid: FunctionId) -> Vec<FunctionId> {
    let mut out = invoked_modifiers(gcx, cid, fid);
    out.extend(calls(gcx, cid, fid).into_iter().filter_map(|c| match c {
        Call::Internal(f) | Call::Library(f) => Some(f),
        _ => None,
    }));
    out
}

/// What C4's `_explore_functions` visits from `fid`, `fid` first: every
/// function, modifier and library function reached through internal and
/// library calls and modifier invocations.
pub fn explore(gcx: Gcx<'_>, cid: Option<ContractId>, fid: FunctionId) -> Vec<FunctionId> {
    let mut explored = vec![fid];
    let mut todo = callees(gcx, cid, fid);
    while let Some(f) = todo.pop() {
        if explored.contains(&f) {
            continue;
        }
        explored.push(f);
        todo.extend(callees(gcx, cid, f).into_iter().filter(|g| !explored.contains(g)));
    }
    explored
}

/// The state variables `fid` writes in its own body: assigned, deleted,
/// incremented or decremented, or pushed to or popped from, through any
/// index or member.
pub fn state_variables_written(gcx: Gcx<'_>, fid: FunctionId) -> Vec<hir::VariableId> {
    let mut out = Vec::new();
    let Some(body) = gcx.hir.function(fid).body else { return out };
    let mut add = |e: &Expr<'_>| {
        for_each_lhs_var(gcx, e, &mut |v| {
            if gcx.hir.variable(v).kind.is_state() && !out.contains(&v) {
                out.push(v);
            }
        })
    };
    let mut walker = Exprs {
        gcx,
        f: |e: &Expr<'_>| match &e.kind {
            ExprKind::Assign(lhs, ..) | ExprKind::Delete(lhs) => add(lhs),
            ExprKind::Unary(op, target) if op.kind.has_side_effects() => add(target),
            ExprKind::Call(callee, ..) => {
                if let ExprKind::Member(base, name) = &callee.peel_parens().kind
                    && matches!(name.as_str(), "push" | "pop")
                    && gcx.resolved_builtin(callee).is_some()
                {
                    add(base);
                }
            }
            _ => {}
        },
    };
    for stmt in body.stmts {
        let _ = walker.visit_stmt(stmt);
    }
    out
}

/// Runs `f` on every expression of the statements it visits, nested ones
/// included, assembly too.
pub struct Exprs<'gcx, F> {
    pub gcx: Gcx<'gcx>,
    pub f: F,
}

impl<'gcx, F: FnMut(&'gcx Expr<'gcx>)> Visit<'gcx> for Exprs<'gcx, F> {
    type BreakValue = ();

    fn hir(&self) -> &'gcx hir::Hir<'gcx> {
        &self.gcx.hir
    }

    fn visit_expr(&mut self, expr: &'gcx Expr<'gcx>) -> ControlFlow<()> {
        (self.f)(expr);
        self.walk_expr(expr)
    }
}

/// Whether `stmts` holds a statement C4 makes a node of.
pub fn has_node(stmts: &[Stmt<'_>]) -> bool {
    stmts.iter().any(|s| match &s.kind {
        StmtKind::Block(b) | StmtKind::UncheckedBlock(b) => has_node(b.stmts),
        _ => true,
    })
}

/// The project source `source` is, if it is one of the project's own.
fn project_source<'a, 'ast>(
    gcx: Gcx<'_>,
    sources: &'a [ProjectSource<'ast>],
    source: hir::SourceId,
) -> Option<&'a ProjectSource<'ast>> {
    let FileName::Real(path) = &gcx.hir.source(source).file.name else { return None };
    sources.iter().find(|s| &s.path == path)
}

/// Whether `source` is one of the project's own sources.
pub fn in_project(gcx: Gcx<'_>, sources: &[ProjectSource<'_>], source: hir::SourceId) -> bool {
    project_source(gcx, sources, source).is_some()
}

/// Emits `lint` at `span` when the span lies in one of the project's own
/// sources.
pub fn emit<L: Lint>(
    ctx: &ProjectLintContext<'_, '_>,
    sources: &[ProjectSource<'_>],
    lint: &'static L,
    source: hir::SourceId,
    span: Span,
) {
    if let Some(s) = project_source(ctx.gcx(), sources, source) {
        ctx.emit(s, lint, span);
    }
}
