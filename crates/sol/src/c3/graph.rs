// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! C3's two call graphs, as its detectors walk them: the legacy one
//! (`reachable`, `entry_and_reachable`), which follows only bare-name calls
//! and modifiers to the declarations they name, and the per-contract one
//! (`ContractGraph`), which resolves calls and modifiers for one deployable
//! contract.

use solar::{
    ast::{ContractKind, FunctionKind, Visibility},
    sema::{
        Gcx,
        builtins::Builtin,
        hir::{self, ContractId, ExprKind, FunctionId, ItemId, VariableId, Visit},
        ty::TyKind,
    },
};
use std::{
    collections::{HashMap, HashSet},
    ops::ControlFlow,
    sync::atomic::{AtomicUsize, Ordering},
};

/// How many per-contract graphs have been built in this process. The
/// review tests read it to check that each graph is built once per run and
/// lint pass, not once per function or loop.
pub static GRAPH_BUILDS: AtomicUsize = AtomicUsize::new(0);

/// What C3's legacy call graph visits past an entry point. Its surface
/// points are every implemented function or modifier the entry names (in
/// any expression, called or not, through a member access too:
/// `surface`); from each it follows the graph, whose edges are only calls
/// by a bare name (`f()`, not `this.f()`, `L.f()` or `super.f()`) and
/// modifier invocations. Each edge leads to the declaration the name
/// resolves to, not a virtual override. The surface points come first.
pub(crate) fn reachable(gcx: Gcx<'_>, surface: Vec<FunctionId>) -> Vec<FunctionId> {
    let mut seen: HashSet<FunctionId> = surface.iter().copied().collect();
    let mut order = surface;
    let mut i = 0;
    while let Some(&fid) = order.get(i) {
        i += 1;
        let mut callees = Callees { gcx, found: Vec::new() };
        let _ = callees.visit_nested_function(fid);
        for callee in callees.found {
            if seen.insert(callee) {
                order.push(callee);
            }
        }
    }
    order
}

/// C3's checks from a function entry point: the function itself, then what
/// `reachable` visits from the functions and modifiers it names.
pub(crate) fn entry_and_reachable(gcx: Gcx<'_>, entry: FunctionId) -> Vec<FunctionId> {
    let mut names = Names::new(gcx);
    let _ = names.visit_nested_function(entry);
    let mut out = vec![entry];
    out.extend(reachable(gcx, names.functions).into_iter().filter(|&f| f != entry));
    out
}

/// C3's per-contract call graph (the one its `CallGraphConsumer::get`
/// walks), for one deployable contract `base`: a contract that is neither
/// abstract, an interface nor a library. Its nodes are the functions and
/// modifiers reached from `base`'s entry points (each public or external
/// function, `receive` and `fallback` as `base` resolves them, a public
/// state variable's getter taking its selector) by the edges of
/// `ContractGraph::callees`. A function or modifier no deployable contract
/// reaches is in no graph.
pub(crate) struct ContractGraph<'gcx> {
    gcx: Gcx<'gcx>,
    /// `base` and its bases, linearized, `base` first.
    order: &'gcx [ContractId],
    edges: HashMap<FunctionId, Vec<FunctionId>>,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum Route {
    Selector([u8; 4]),
    Receive,
    Fallback,
}

impl<'gcx> ContractGraph<'gcx> {
    /// The contracts C3 builds a graph for.
    pub(crate) fn deployable(gcx: Gcx<'gcx>) -> impl Iterator<Item = ContractId> + 'gcx {
        gcx.hir.contract_ids().filter(move |&c| gcx.hir.contract(c).kind == ContractKind::Contract)
    }

    pub(crate) fn new(gcx: Gcx<'gcx>, base: ContractId) -> Self {
        GRAPH_BUILDS.fetch_add(1, Ordering::Relaxed);
        let mut graph =
            Self { gcx, order: gcx.hir.contract(base).linearized_bases, edges: HashMap::new() };
        let mut todo = graph.entry_points();
        while let Some(fid) = todo.pop() {
            if graph.edges.contains_key(&fid) {
                continue;
            }
            let callees = graph.callees(fid);
            todo.extend(callees.iter().copied());
            graph.edges.insert(fid, callees);
        }
        graph
    }

    /// The functions and modifiers of the graph.
    pub(crate) fn nodes(&self) -> impl Iterator<Item = FunctionId> + '_ {
        self.edges.keys().copied()
    }

    /// Whether the graph holds `fid`.
    pub(crate) fn contains(&self, fid: FunctionId) -> bool {
        self.edges.contains_key(&fid)
    }

    /// What C3 visits past an entry point that is not a function, such as
    /// a loop: the nodes the resolved calls in it lead to (`resolve_call`
    /// for each callee, `surface`), each once, followed through the
    /// graph's edges, in the order C3 visits them.
    pub(crate) fn reach(&self, surface: Vec<FunctionId>) -> Vec<FunctionId> {
        let mut out = Vec::new();
        let mut seen = HashSet::new();
        let mut todo = surface;
        todo.reverse();
        while let Some(fid) = todo.pop() {
            if !seen.insert(fid) {
                continue;
            }
            out.push(fid);
            let next = self.edges.get(&fid).cloned().unwrap_or_default();
            todo.extend(next.into_iter().rev());
        }
        out
    }

    /// What C3 visits from `entry`: the entry itself, then every node its
    /// resolved calls and modifiers lead to, each once, followed through
    /// the graph's edges. The entry comes again if it is reached, as it
    /// does in C3.
    pub(crate) fn visits(&self, entry: FunctionId) -> Vec<FunctionId> {
        let mut out = vec![entry];
        out.extend(self.reach(self.callees(entry)));
        out
    }

    /// The entry points: for each selector, the first public or external
    /// function along the linearization, a public variable's getter taking
    /// its selector without being an entry point, and the first `receive`
    /// and `fallback`.
    pub(crate) fn entry_points(&self) -> Vec<FunctionId> {
        let hir = &self.gcx.hir;
        let mut routes: HashMap<Route, Option<FunctionId>> = HashMap::new();
        for &c in self.order {
            let contract = hir.contract(c);
            for vid in contract.variables() {
                if let Some(getter) = hir.variable(vid).getter {
                    let selector = Route::Selector(self.gcx.function_selector(getter).0);
                    routes.entry(selector).or_insert(None);
                }
            }
            for fid in contract.functions() {
                let func = hir.function(fid);
                let route = match func.kind {
                    FunctionKind::Function
                        if matches!(func.visibility, Visibility::Public | Visibility::External)
                            && !func.is_yul =>
                    {
                        Route::Selector(self.gcx.function_selector(fid).0)
                    }
                    FunctionKind::Receive => Route::Receive,
                    FunctionKind::Fallback => Route::Fallback,
                    _ => continue,
                };
                routes.entry(route).or_insert(Some(fid));
            }
        }
        routes.into_values().flatten().collect()
    }

    /// The edges out of one function or modifier: each call C3 counts as
    /// internal and each modifier, resolved for `base`
    /// (`resolve_call`, `resolve_modifier`). Inline assembly is not looked
    /// into.
    fn callees(&self, fid: FunctionId) -> Vec<FunctionId> {
        let func = self.gcx.hir.function(fid);
        let mut out: Vec<FunctionId> = Vec::new();
        for callee in calls_in(self.gcx, fid) {
            if let Some(target) = self.resolve_call(func.contract, callee)
                && !out.contains(&target)
            {
                out.push(target);
            }
        }
        for modifier in func.modifiers {
            if let Some(target) = self.resolve_modifier(func.contract, modifier)
                && !out.contains(&target)
            {
                out.push(target);
            }
        }
        out
    }

    /// Whether a call made in `caller` can be part of `base`'s graph:
    /// `Some(true)` from a library (taken as is), `Some(false)` from a
    /// contract outside `base`'s linearization, `None` otherwise.
    fn caller_is(&self, caller: Option<ContractId>) -> Option<bool> {
        let c = caller?;
        match self.gcx.hir.contract(c).kind {
            ContractKind::Library => Some(true),
            ContractKind::Contract | ContractKind::AbstractContract
                if !self.order.contains(&c) =>
            {
                Some(false)
            }
            _ => None,
        }
    }

    /// C3's `resolve_internal_call`: a call by a bare name or a member
    /// access whose callee has an internal function type and names a
    /// function. A private function, a library function and a call from a
    /// library are taken as named; otherwise the function is looked up by
    /// name and parameter types along the linearization, from `base` for a
    /// bare name, from the contract after the caller's for `super.f`, and
    /// from `C` for `C.f`, and is the named one when the lookup finds none.
    pub(crate) fn resolve_call(
        &self,
        caller: Option<ContractId>,
        callee: &hir::Expr<'_>,
    ) -> Option<FunctionId> {
        let gcx = self.gcx;
        if !matches!(callee.kind, ExprKind::Ident(_) | ExprKind::Member(..)) {
            return None;
        }
        let ty = gcx.type_of_expr(callee.id)?;
        if !matches!(ty.kind, TyKind::Fn(f) if f.is_internal()) {
            return None;
        }
        let suspect = gcx.resolved_function(callee)?;
        match self.caller_is(caller) {
            Some(true) => return Some(suspect),
            Some(false) => return None,
            None => {}
        }
        let target = gcx.hir.function(suspect);
        if target.visibility == Visibility::Private
            || target.contract.is_some_and(|c| gcx.hir.contract(c).kind == ContractKind::Library)
        {
            return Some(suspect);
        }
        let start = match &callee.kind {
            ExprKind::Ident(_) => 0,
            ExprKind::Member(base, _) if matches!(base.kind, ExprKind::Ident(_)) => {
                match gcx.resolved_expr(base)? {
                    hir::Res::Builtin(Builtin::Super) => {
                        self.order.iter().position(|&c| Some(c) == caller)? + 1
                    }
                    hir::Res::Item(ItemId::Contract(c)) => {
                        self.order.iter().position(|&o| o == c)?
                    }
                    _ => return None,
                }
            }
            _ => return None,
        };
        if start >= self.order.len() {
            return None;
        }
        Some(self.lookup(start, suspect, FunctionKind::Function).unwrap_or(suspect))
    }

    /// C3's `resolve_modifier_call`: a modifier invocation, taken as named
    /// from a library or when qualified (`B.m`), otherwise looked up by name
    /// and parameter types along `base`'s linearization, and the named one
    /// when the lookup finds none.
    fn resolve_modifier(
        &self,
        caller: Option<ContractId>,
        modifier: &hir::Modifier<'_>,
    ) -> Option<FunctionId> {
        let ItemId::Function(suspect) = modifier.id else { return None };
        match self.caller_is(caller) {
            Some(true) => return Some(suspect),
            Some(false) => return None,
            None => {}
        }
        if modifier.qualified {
            return Some(suspect);
        }
        Some(self.lookup(0, suspect, FunctionKind::Modifier).unwrap_or(suspect))
    }

    /// The first function of `kind` (internal or public for a function,
    /// any modifier) with `like`'s name and parameter types, along the
    /// linearization from index `start`: C3's `selectorish` routes.
    fn lookup(&self, start: usize, like: FunctionId, kind: FunctionKind) -> Option<FunctionId> {
        let hir = &self.gcx.hir;
        let want = hir.function(like);
        let params = |f: &hir::Function<'_>| {
            f.parameters.iter().map(|&p| self.gcx.type_of_item(p.into())).collect::<Vec<_>>()
        };
        let want_params = params(want);
        self.order[start..].iter().find_map(|&c| {
            hir.contract(c).functions().find(|&fid| {
                let f = hir.function(fid);
                f.kind == kind
                    && !f.is_yul
                    && (kind == FunctionKind::Modifier
                        || matches!(f.visibility, Visibility::Internal | Visibility::Public))
                    && f.name.map(|n| n.name) == want.name.map(|n| n.name)
                    && params(f) == want_params
            })
        })
    }
}

struct Calls<'gcx> {
    gcx: Gcx<'gcx>,
    found: Vec<&'gcx hir::Expr<'gcx>>,
}

impl<'gcx> Visit<'gcx> for Calls<'gcx> {
    type BreakValue = ();

    fn hir(&self) -> &'gcx hir::Hir<'gcx> {
        &self.gcx.hir
    }

    fn visit_stmt(&mut self, stmt: &'gcx hir::Stmt<'gcx>) -> ControlFlow<()> {
        if matches!(stmt.kind, hir::StmtKind::AssemblyBlock(..)) {
            return ControlFlow::Continue(());
        }
        self.walk_stmt(stmt)
    }

    fn visit_expr(&mut self, expr: &'gcx hir::Expr<'gcx>) -> ControlFlow<()> {
        if let ExprKind::Call(callee, ..) = &expr.kind {
            self.found.push(callee);
        }
        self.walk_expr(expr)
    }
}

/// The callee of every call in a function or modifier, outside inline
/// assembly (C3's `ExtractFunctionCalls`), for the graph's edges and for
/// detectors that look at the calls of what `ContractGraph::visits`
/// returns.
pub(crate) fn calls_in<'gcx>(gcx: Gcx<'gcx>, fid: FunctionId) -> Vec<&'gcx hir::Expr<'gcx>> {
    let mut calls = Calls { gcx, found: Vec::new() };
    let _ = calls.visit_nested_function(fid);
    calls.found
}

/// The callee of every call in one statement, outside inline assembly:
/// C3's `ExtractFunctionCalls` on a node that is not a function.
pub(crate) fn calls_in_stmt<'gcx>(
    gcx: Gcx<'gcx>,
    stmt: &'gcx hir::Stmt<'gcx>,
) -> Vec<&'gcx hir::Expr<'gcx>> {
    let mut calls = Calls { gcx, found: Vec::new() };
    let _ = calls.visit_stmt(stmt);
    calls.found
}

/// An implemented Solidity function or modifier (not a Yul function).
fn implemented(gcx: Gcx<'_>, fid: FunctionId) -> bool {
    let func = gcx.hir.function(fid);
    func.body.is_some() && !func.is_yul
}

/// The edges of C3's legacy call graph out of one function or modifier.
struct Callees<'gcx> {
    gcx: Gcx<'gcx>,
    found: Vec<FunctionId>,
}

impl<'gcx> Visit<'gcx> for Callees<'gcx> {
    type BreakValue = ();

    fn hir(&self) -> &'gcx hir::Hir<'gcx> {
        &self.gcx.hir
    }

    fn visit_modifier(&mut self, modifier: &'gcx hir::Modifier<'gcx>) -> ControlFlow<()> {
        if let ItemId::Function(fid) = modifier.id
            && implemented(self.gcx, fid)
        {
            self.found.push(fid);
        }
        self.visit_call_args(&modifier.args)
    }

    fn visit_expr(&mut self, expr: &'gcx hir::Expr<'gcx>) -> ControlFlow<()> {
        if let ExprKind::Call(callee, ..) = &expr.kind
            && matches!(callee.kind, ExprKind::Ident(_))
            && let Some(fid) = self.gcx.resolved_function(callee)
            && implemented(self.gcx, fid)
        {
            self.found.push(fid);
        }
        self.walk_expr(expr)
    }
}

/// Collects the implemented functions and modifiers and the variables an
/// HIR walk names: C3's `ExtractReferencedDeclarations`.
pub(crate) struct Names<'gcx> {
    gcx: Gcx<'gcx>,
    pub functions: Vec<FunctionId>,
    pub variables: HashSet<VariableId>,
}

impl<'gcx> Names<'gcx> {
    pub(crate) fn new(gcx: Gcx<'gcx>) -> Self {
        Names { gcx, functions: Vec::new(), variables: HashSet::new() }
    }

    fn function(&mut self, fid: FunctionId) {
        if implemented(self.gcx, fid) && !self.functions.contains(&fid) {
            self.functions.push(fid);
        }
    }
}

impl<'gcx> Visit<'gcx> for Names<'gcx> {
    type BreakValue = ();

    fn hir(&self) -> &'gcx hir::Hir<'gcx> {
        &self.gcx.hir
    }

    fn visit_modifier(&mut self, modifier: &'gcx hir::Modifier<'gcx>) -> ControlFlow<()> {
        if let ItemId::Function(fid) = modifier.id {
            self.function(fid);
        }
        self.visit_call_args(&modifier.args)
    }

    fn visit_expr(&mut self, expr: &'gcx hir::Expr<'gcx>) -> ControlFlow<()> {
        if matches!(expr.kind, ExprKind::Ident(_) | ExprKind::Member(..)) {
            match self.gcx.resolved_expr(expr) {
                Some(hir::Res::Item(ItemId::Function(fid))) => self.function(fid),
                Some(hir::Res::Item(ItemId::Variable(vid))) => _ = self.variables.insert(vid),
                _ => {}
            }
        }
        self.walk_expr(expr)
    }
}
