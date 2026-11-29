// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! C3 `unsafe-erc20-operation` (low/unsafe_erc20_operation.rs): a direct
//! `transfer`, `transferFrom` or `approve`, whose result some tokens do not
//! return or do not mean, where a safe wrapper should be used. C3's test
//! reads `(ERC20-typed && transferFrom) || approve || transfer`, so every
//! member access named `approve` or `transfer` is reported, whatever its
//! base (an `address payable`'s `transfer` too) and whether it is called
//! or not (`t.transfer.selector`), and `transferFrom` only on a base whose
//! type, as the compiler writes it, contains `ERC20` (`contract IERC20`,
//! `IERC20[] storage ref`, `type(contract ERC20)`). The port keeps that
//! test. C3 reports the member access.
//!
//! C3's test contract imports a token library C1 cannot resolve here, so
//! the port reads the syntax tree and takes the base's type from what it
//! starts from (`erc20_typed`); `docs/sol-c3-gap.md` lists the difference.

use super::{Severity, SolLint, UnsafeErc20Operation};
use crate::linter::{EarlyLintPass, LintContext};
use solar::{
    ast::{
        Expr, ExprKind, Item, ItemContract, ItemFunction, ItemKind, SourceUnit, Type, TypeKind,
        VariableDefinition, Visibility, visit::Visit,
    },
    interface::{SpannedOption, Symbol},
};
use std::{
    collections::{HashMap, HashSet},
    ops::ControlFlow,
};

declare_c3_lint!(
    UNSAFE_ERC20_OPERATION,
    Severity::Low,
    "unsafe-erc20-operation",
    "ERC20 operation used directly, not through a safe wrapper"
);

impl<'ast> EarlyLintPass<'ast> for UnsafeErc20Operation {
    fn check_full_source_unit(
        &mut self,
        ctx: &LintContext<'ast, '_>,
        unit: &'ast SourceUnit<'ast>,
    ) {
        let mut file = FileTypes::default();
        let _ = file.visit_source_unit(unit);
        let contracts: HashMap<Symbol, &ItemContract<'_>> = unit
            .items
            .iter()
            .filter_map(|item| match &item.kind {
                ItemKind::Contract(c) => Some((c.name.name, c)),
                _ => None,
            })
            .collect();
        let mut finder = Finder {
            ctx,
            file,
            contracts,
            contract: None,
            state: HashMap::new(),
            locals: HashMap::new(),
        };
        let _ = finder.visit_source_unit(unit);
    }
}

struct Finder<'ast, 'c, 's> {
    ctx: &'c LintContext<'ast, 's>,
    file: FileTypes<'ast>,
    contracts: HashMap<Symbol, &'ast ItemContract<'ast>>,
    /// The contract being walked.
    contract: Option<&'ast ItemContract<'ast>>,
    /// The state variables of that contract and of its bases in this file
    /// (by name, a base in another file is not seen).
    state: HashMap<Symbol, &'ast Type<'ast>>,
    /// The parameters, returns and locals of the function being walked,
    /// the first declaration of a name winning.
    locals: HashMap<Symbol, &'ast Type<'ast>>,
}

impl<'ast> Finder<'ast, '_, '_> {
    /// Whether the compiler's type string for `expr` would contain `ERC20`,
    /// as far as the syntax tells: a name takes the declared type of the
    /// local, parameter or state variable it names, `this` and `super` the
    /// enclosing contract, and any other name (a contract, through
    /// `IERC20.transferFrom.selector`) its own text; a member `x.f` the
    /// type of a struct field named `f` in this file; a call `f(...)` or
    /// `x.f(...)` the first return type of a function, or the type of a
    /// public state variable (its getter), named `f` in this file, and
    /// otherwise, for a name that is not a variable, the name's text (a
    /// conversion `IERC20(a)`); an index takes its base's type, and
    /// parentheses and a conditional's first branch are looked through.
    fn erc20_typed(&self, expr: &Expr<'_>) -> bool {
        match &expr.kind {
            ExprKind::Ident(id) => match self.locals.get(&id.name).or(self.state.get(&id.name)) {
                Some(ty) => mentions_erc20(ty),
                None if matches!(id.as_str(), "this" | "super") => {
                    self.contract.is_some_and(|c| c.name.as_str().contains("ERC20"))
                }
                None => id.as_str().contains("ERC20"),
            },
            ExprKind::Member(_, field) => self.file.fields.get(&field.name).is_some_and(any_erc20),
            ExprKind::Call(callee, _) => {
                let name = match &callee.kind {
                    ExprKind::Ident(id) => *id,
                    ExprKind::Member(_, id) => *id,
                    _ => return false,
                };
                if let Some(types) = self.file.returns.get(&name.name) {
                    return any_erc20(types);
                }
                if let (ExprKind::Member(..), Some(types)) =
                    (&callee.kind, self.file.getters.get(&name.name))
                {
                    return any_erc20(types);
                }
                !self.locals.contains_key(&name.name)
                    && !self.state.contains_key(&name.name)
                    && name.as_str().contains("ERC20")
            }
            ExprKind::Index(base, _) => self.erc20_typed(base),
            ExprKind::Tuple(elems) if elems.len() == 1 => {
                matches!(&elems[0], SpannedOption::Some(e) if self.erc20_typed(e))
            }
            ExprKind::Ternary(_, first, _) => self.erc20_typed(first),
            _ => false,
        }
    }

    fn state_of(&mut self, contract: &'ast ItemContract<'ast>) {
        self.state.clear();
        let mut seen = HashSet::new();
        let mut todo = vec![contract];
        while let Some(c) = todo.pop() {
            if !seen.insert(c.name.name) {
                continue;
            }
            for item in c.body.iter() {
                if let ItemKind::Variable(v) = &item.kind
                    && let Some(name) = v.name
                {
                    self.state.entry(name.name).or_insert(&v.ty);
                }
            }
            todo.extend(c.bases.iter().filter_map(|b| self.contracts.get(&b.name.last().name)));
        }
    }
}

/// Whether a type name mentions `ERC20` in a contract, struct or other
/// user-defined name, in an array element or a mapping key or value too.
fn mentions_erc20(ty: &Type<'_>) -> bool {
    match &ty.kind {
        TypeKind::Custom(path) => path.segments().iter().any(|s| s.as_str().contains("ERC20")),
        TypeKind::Array(array) => mentions_erc20(&array.element),
        TypeKind::Mapping(map) => mentions_erc20(&map.key) || mentions_erc20(&map.value),
        TypeKind::Elementary(_) | TypeKind::Function(_) => false,
    }
}

fn any_erc20(types: &Vec<&Type<'_>>) -> bool {
    types.iter().any(|ty| mentions_erc20(ty))
}

/// The declarations of a file that give a member or a call its type, by
/// name: struct fields, the first return of each function, and public
/// state variables.
#[derive(Default)]
struct FileTypes<'ast> {
    fields: HashMap<Symbol, Vec<&'ast Type<'ast>>>,
    returns: HashMap<Symbol, Vec<&'ast Type<'ast>>>,
    getters: HashMap<Symbol, Vec<&'ast Type<'ast>>>,
}

impl<'ast> Visit<'ast> for FileTypes<'ast> {
    type BreakValue = ();

    fn visit_item(&mut self, item: &'ast Item<'ast>) -> ControlFlow<()> {
        match &item.kind {
            ItemKind::Struct(s) => {
                for field in s.fields.iter() {
                    if let Some(name) = field.name {
                        self.fields.entry(name.name).or_default().push(&field.ty);
                    }
                }
            }
            ItemKind::Function(f) => {
                if let (Some(name), Some(ret)) =
                    (f.header.name, f.header.returns().first())
                {
                    self.returns.entry(name.name).or_default().push(&ret.ty);
                }
            }
            ItemKind::Variable(v) if v.visibility == Some(Visibility::Public) => {
                if let Some(name) = v.name {
                    self.getters.entry(name.name).or_default().push(&v.ty);
                }
            }
            _ => {}
        }
        self.walk_item(item)
    }
}

/// Collects a function's parameters, returns and locals.
struct Locals<'ast> {
    found: HashMap<Symbol, &'ast Type<'ast>>,
}

impl<'ast> Visit<'ast> for Locals<'ast> {
    type BreakValue = ();

    fn visit_variable_definition(
        &mut self,
        var: &'ast VariableDefinition<'ast>,
    ) -> ControlFlow<()> {
        if let Some(name) = var.name {
            self.found.entry(name.name).or_insert(&var.ty);
        }
        self.walk_variable_definition(var)
    }

    /// The parameter names of a function type declare nothing.
    fn visit_ty(&mut self, ty: &'ast Type<'ast>) -> ControlFlow<()> {
        if matches!(ty.kind, TypeKind::Function(_)) {
            return ControlFlow::Continue(());
        }
        self.walk_ty(ty)
    }
}

impl<'ast> Visit<'ast> for Finder<'ast, '_, '_> {
    type BreakValue = ();

    fn visit_item_contract(&mut self, contract: &'ast ItemContract<'ast>) -> ControlFlow<()> {
        self.contract = Some(contract);
        self.state_of(contract);
        let flow = self.walk_item_contract(contract);
        self.contract = None;
        self.state.clear();
        flow
    }

    fn visit_item_function(&mut self, func: &'ast ItemFunction<'ast>) -> ControlFlow<()> {
        let mut locals = Locals { found: HashMap::new() };
        let _ = locals.walk_item_function(func);
        self.locals = locals.found;
        let flow = self.walk_item_function(func);
        self.locals.clear();
        flow
    }

    fn visit_expr(&mut self, expr: &'ast Expr<'ast>) -> ControlFlow<()> {
        if let ExprKind::Member(base, member) = &expr.kind {
            let unsafe_op = match member.as_str() {
                "approve" | "transfer" => true,
                "transferFrom" => self.erc20_typed(base),
                _ => false,
            };
            if unsafe_op {
                self.ctx.emit(&UNSAFE_ERC20_OPERATION, expr.span);
            }
        }
        self.walk_expr(expr)
    }
}
