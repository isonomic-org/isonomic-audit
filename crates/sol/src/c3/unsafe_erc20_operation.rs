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
//! the port reads the syntax tree and guesses the base's type from the
//! declarations it can see (`Finder::guess`); `docs/sol-c3-gap.md` lists
//! the difference.

use super::{Severity, SolLint, UnsafeErc20Operation};
use crate::linter::{EarlyLintPass, LintContext};
use solar::{
    ast::{
        Block, Expr, ExprKind, ImportItems, Item, ItemContract, ItemFunction, ItemKind, SourceUnit,
        Stmt, StmtKind, TryCatchClause, Type, TypeKind, VariableDefinition, Visibility,
        visit::Visit,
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
            scopes: Vec::new(),
        };
        let _ = finder.visit_source_unit(unit);
    }
}

/// What the syntax tells of an expression's type: a type name, or only
/// whether the compiler's type string would contain `ERC20`.
enum Guess<'ast> {
    Decl(&'ast Type<'ast>),
    Text(bool),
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
    /// The parameters and locals in scope, innermost block last; a local
    /// is in scope from the end of its declaration to the end of its block.
    scopes: Vec<HashMap<Symbol, &'ast Type<'ast>>>,
}

impl<'ast> Finder<'ast, '_, '_> {
    fn variable(&self, name: Symbol) -> Option<&'ast Type<'ast>> {
        self.scopes
            .iter()
            .rev()
            .find_map(|scope| scope.get(&name).copied())
            .or_else(|| self.state.get(&name).copied())
    }

    fn declare(&mut self, var: &'ast VariableDefinition<'ast>) {
        if let (Some(name), Some(scope)) = (var.name, self.scopes.last_mut()) {
            scope.insert(name.name, &var.ty);
        }
    }

    /// The type of `expr`, as far as the syntax tells: a name takes the
    /// declaration in scope (a parameter, a local, or a state variable of
    /// the contract or its bases in this file), `this` and `super` the
    /// enclosing contract, and any other name (a contract, through
    /// `IERC20.transferFrom.selector`) its own text; a member `x.f` the
    /// type of a struct field named `f` in this file; a call `f(...)` or
    /// `x.f(...)` the first return type of a function, or what the getter
    /// of a public state variable named `f` in this file returns, and
    /// otherwise, for a name that is not a variable, the name's text (a
    /// conversion `IERC20(a)`); an index the element type of an array or
    /// the value type of a mapping; parentheses and a conditional's first
    /// branch are looked through. Names imported under an alias stand for
    /// the name imported.
    fn guess(&self, expr: &Expr<'_>) -> Option<Guess<'ast>> {
        match &expr.kind {
            ExprKind::Ident(id) => Some(match self.variable(id.name) {
                Some(ty) => Guess::Decl(ty),
                None if matches!(id.as_str(), "this" | "super") => {
                    Guess::Text(self.contract.is_some_and(|c| c.name.as_str().contains("ERC20")))
                }
                None => Guess::Text(self.file.names_erc20(id.name)),
            }),
            ExprKind::Member(_, field) => one_of(self.file.fields.get(&field.name)?, &self.file),
            ExprKind::Call(callee, _) => {
                let name = match &callee.kind {
                    ExprKind::Ident(id) => *id,
                    ExprKind::Member(_, id) => *id,
                    _ => return None,
                };
                if let Some(types) = self.file.returns.get(&name.name) {
                    return one_of(types, &self.file);
                }
                if let (ExprKind::Member(..), Some(types)) =
                    (&callee.kind, self.file.getters.get(&name.name))
                {
                    let returned: Vec<_> = types.iter().map(|ty| getter_returns(ty)).collect();
                    return one_of(&returned, &self.file);
                }
                if self.variable(name.name).is_some() {
                    return None;
                }
                Some(Guess::Text(self.file.names_erc20(name.name)))
            }
            ExprKind::Index(base, _) => match self.guess(base)? {
                Guess::Decl(ty) => match &ty.kind {
                    TypeKind::Array(array) => Some(Guess::Decl(&array.element)),
                    TypeKind::Mapping(map) => Some(Guess::Decl(&map.value)),
                    _ => None,
                },
                Guess::Text(_) => None,
            },
            ExprKind::Tuple(elems) if elems.len() == 1 => match &elems[0] {
                SpannedOption::Some(e) => self.guess(e),
                SpannedOption::None(_) => None,
            },
            ExprKind::Ternary(_, first, _) => self.guess(first),
            _ => None,
        }
    }

    fn erc20_typed(&self, expr: &Expr<'_>) -> bool {
        match self.guess(expr) {
            Some(Guess::Decl(ty)) => self.file.mentions_erc20(ty),
            Some(Guess::Text(found)) => found,
            None => false,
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

/// The type a getter returns: a public variable's type past its mapping
/// keys and array indices.
fn getter_returns<'a, 'ast>(mut ty: &'a Type<'ast>) -> &'a Type<'ast> {
    loop {
        match &ty.kind {
            TypeKind::Mapping(map) => ty = &map.value,
            TypeKind::Array(array) => ty = &array.element,
            _ => return ty,
        }
    }
}

/// One candidate is the type; several of the same name only tell whether
/// any of them mentions `ERC20`.
fn one_of<'ast>(types: &[&'ast Type<'ast>], file: &FileTypes<'ast>) -> Option<Guess<'ast>> {
    match types {
        [] => None,
        [ty] => Some(Guess::Decl(ty)),
        _ => Some(Guess::Text(types.iter().any(|ty| file.mentions_erc20(ty)))),
    }
}

/// The declarations of a file that give a member or a call its type, by
/// name: struct fields, the first return of each function, and public
/// state variables; and the file's import aliases.
#[derive(Default)]
struct FileTypes<'ast> {
    fields: HashMap<Symbol, Vec<&'ast Type<'ast>>>,
    returns: HashMap<Symbol, Vec<&'ast Type<'ast>>>,
    getters: HashMap<Symbol, Vec<&'ast Type<'ast>>>,
    /// `import {A as B}`: B -> A.
    aliases: HashMap<Symbol, Symbol>,
}

impl FileTypes<'_> {
    /// Whether a name, or the name it is an import alias of, contains
    /// `ERC20`.
    fn names_erc20(&self, name: Symbol) -> bool {
        name.as_str().contains("ERC20")
            || self.aliases.get(&name).is_some_and(|n| n.as_str().contains("ERC20"))
    }

    /// Whether the compiler's type string for a type name would contain
    /// `ERC20`: a user-defined name (through an alias too), in an array
    /// element or a mapping key or value.
    fn mentions_erc20(&self, ty: &Type<'_>) -> bool {
        match &ty.kind {
            TypeKind::Custom(path) => path.segments().iter().any(|s| self.names_erc20(s.name)),
            TypeKind::Array(array) => self.mentions_erc20(&array.element),
            TypeKind::Mapping(map) => {
                self.mentions_erc20(&map.key) || self.mentions_erc20(&map.value)
            }
            TypeKind::Elementary(_) | TypeKind::Function(_) => false,
        }
    }
}

impl<'ast> Visit<'ast> for FileTypes<'ast> {
    type BreakValue = ();

    fn visit_item(&mut self, item: &'ast Item<'ast>) -> ControlFlow<()> {
        match &item.kind {
            ItemKind::Import(import) => {
                if let ImportItems::Aliases(aliases) = &import.items {
                    for (name, alias) in aliases.iter() {
                        if let Some(alias) = alias {
                            self.aliases.insert(alias.name, name.name);
                        }
                    }
                }
            }
            ItemKind::Struct(s) => {
                for field in s.fields.iter() {
                    if let Some(name) = field.name {
                        self.fields.entry(name.name).or_default().push(&field.ty);
                    }
                }
            }
            ItemKind::Function(f) => {
                if let (Some(name), Some(ret)) = (f.header.name, f.header.returns().first()) {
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
        self.scopes.push(HashMap::new());
        for param in func.header.parameters.iter().chain(func.header.returns()) {
            self.declare(param);
        }
        let flow = self.walk_item_function(func);
        self.scopes.pop();
        flow
    }

    fn visit_block(&mut self, block: &'ast Block<'ast>) -> ControlFlow<()> {
        self.scopes.push(HashMap::new());
        let flow = self.walk_block(block);
        self.scopes.pop();
        flow
    }

    fn visit_stmt(&mut self, stmt: &'ast Stmt<'ast>) -> ControlFlow<()> {
        match &stmt.kind {
            StmtKind::DeclSingle(var) => {
                let flow = self.walk_stmt(stmt);
                self.declare(var);
                flow
            }
            StmtKind::DeclMulti(vars, _) => {
                let flow = self.walk_stmt(stmt);
                for var in vars.iter() {
                    if let SpannedOption::Some(var) = var {
                        self.declare(var);
                    }
                }
                flow
            }
            // The loop's own declaration is scoped to the loop.
            StmtKind::For { .. } => {
                self.scopes.push(HashMap::new());
                let flow = self.walk_stmt(stmt);
                self.scopes.pop();
                flow
            }
            _ => self.walk_stmt(stmt),
        }
    }

    fn visit_try_catch_clause(&mut self, clause: &'ast TryCatchClause<'ast>) -> ControlFlow<()> {
        self.scopes.push(HashMap::new());
        for param in clause.args.iter() {
            self.declare(param);
        }
        let flow = self.walk_try_catch_clause(clause);
        self.scopes.pop();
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
