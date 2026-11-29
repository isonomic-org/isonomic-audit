// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! C8's check for `unwrap` and `expect`, shared by its two detectors: a
//! call is reported unless its receiver is known to hold a value. C8 knows
//! that from the compiled body; this reads the same facts off the syntax
//! tree, with a local variable known by its name (docs/rs-not-ported.md).
//!
//! A receiver holds a value when it is a local set from a constant, when it
//! was tested with `is_some` or `is_ok` in the `if` around the call, when an
//! earlier `if x.is_none()` or `if x.is_err()` returned or panicked, when
//! `x?` was evaluated earlier, or when it is a `checked_div` or
//! `checked_sub` that the conditions around it show cannot fail.

use std::collections::{HashMap, HashSet};

use syn::visit::{self, Visit};

use crate::detectors::{UNSAFE_EXPECT, UNSAFE_UNWRAP};
use crate::source::Hits;

/// The hits in a function body. `fallible`: the function returns `Result`
/// or `Option`, which is where C8 reports `expect`.
pub(crate) fn check(block: &syn::Block, fallible: bool, hits: &mut Hits) {
    let mut constants = Constants::default();
    constants.visit_block(block);
    let mut checks = Checks::new(constants.found, fallible, std::mem::take(hits));
    checks.visit_block(block);
    *hits = checks.hits;
}

/// The same for a closure, whose body is an expression. C8 starts from
/// that expression's children, so `|x| x.unwrap()` is not reported and
/// `|x| { x.unwrap() }` is.
pub(crate) fn check_expr(body: &syn::Expr, fallible: bool, hits: &mut Hits) {
    let mut constants = Constants::default();
    constants.visit_expr(body);
    let mut checks = Checks::new(constants.found, fallible, std::mem::take(hits));
    match crate::source::closure_top(body) {
        Some(top) => visit::visit_expr(&mut checks, top),
        None => checks.visit_expr(body),
    }
    *hits = checks.hits;
}

/// What a constant is known to be.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Constant {
    Int(u128),
    Other,
}

/// The local a simple expression names: `x` or `&x`.
fn local(expr: &syn::Expr) -> Option<String> {
    match expr {
        syn::Expr::Reference(r) => local(&r.expr),
        syn::Expr::Paren(p) => local(&p.expr),
        syn::Expr::Path(p) if p.qself.is_none() => {
            p.path.get_ident().map(|i| i.to_string()).filter(|n| !is_const_name(n))
        }
        _ => None,
    }
}

/// A name written as constants are.
fn is_const_name(name: &str) -> bool {
    name.len() > 1 && name.chars().all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
}

/// What the compiler would evaluate ahead of time: literals and arithmetic
/// on them.
fn evaluate(expr: &syn::Expr) -> Option<Constant> {
    match expr {
        syn::Expr::Lit(l) => Some(match &l.lit {
            syn::Lit::Int(i) => Constant::Int(i.base10_parse().ok()?),
            _ => Constant::Other,
        }),
        syn::Expr::Paren(p) => evaluate(&p.expr),
        syn::Expr::Group(g) => evaluate(&g.expr),
        syn::Expr::Cast(c) => evaluate(&c.expr),
        syn::Expr::Unary(u) => evaluate(&u.expr).map(|_| Constant::Other),
        syn::Expr::Binary(b) => {
            let (l, r) = (evaluate(&b.left)?, evaluate(&b.right)?);
            let (Constant::Int(l), Constant::Int(r)) = (l, r) else { return Some(Constant::Other) };
            use syn::BinOp::*;
            Some(Constant::Int(match b.op {
                Add(_) => l.checked_add(r)?,
                Sub(_) => l.checked_sub(r)?,
                Mul(_) => l.checked_mul(r)?,
                Div(_) => l.checked_div(r)?,
                Rem(_) => l.checked_rem(r)?,
                _ => return Some(Constant::Other),
            }))
        }
        syn::Expr::Path(p) if p.qself.is_none() => {
            let last = p.path.segments.last()?.ident.to_string();
            is_const_name(&last).then_some(Constant::Other)
        }
        _ => None,
    }
}

/// The locals set from constants, with the value where it is a number.
#[derive(Default)]
struct Constants {
    found: HashMap<String, Option<Constant>>,
}

impl Constants {
    /// C8's rule for a constant initializer. `value` is the last value
    /// met on the way, which is what C8 keeps for the local.
    fn is_constant(&self, expr: &syn::Expr, value: &mut Option<Constant>) -> bool {
        self.constant_within(expr, value, 32)
    }

    /// An initializer nested past `depth` levels is not taken for one:
    /// each level evaluates what is under it.
    fn constant_within(
        &self,
        expr: &syn::Expr,
        value: &mut Option<Constant>,
        depth: usize,
    ) -> bool {
        let Some(depth) = depth.checked_sub(1) else { return false };
        if let Some(v) = evaluate(expr) {
            *value = Some(v);
            return true;
        }
        match expr {
            syn::Expr::Paren(p) => self.constant_within(&p.expr, value, depth),
            syn::Expr::Array(a) => a.elems.iter().all(|e| self.constant_within(e, value, depth)),
            syn::Expr::Binary(b) => {
                self.constant_within(&b.left, value, depth)
                    && self.constant_within(&b.right, value, depth)
            }
            syn::Expr::Cast(c) => self.constant_within(&c.expr, value, depth),
            syn::Expr::Field(f) => self.constant_within(&f.base, value, depth),
            syn::Expr::Lit(_) => true,
            syn::Expr::Path(p) if p.qself.is_none() => {
                let last = p.path.segments.last().map(|s| s.ident.to_string()).unwrap_or_default();
                last == "Some"
                    || last == "Ok"
                    || is_const_name(&last)
                    || local(expr).is_some_and(|n| self.found.contains_key(&n))
            }
            syn::Expr::Repeat(r) => self.constant_within(&r.expr, value, depth),
            syn::Expr::Struct(s) => {
                s.fields.iter().all(|f| self.constant_within(&f.expr, value, depth))
            }
            syn::Expr::Call(c) => {
                self.constant_within(&c.func, value, depth)
                    && c.args.iter().all(|a| self.constant_within(a, value, depth))
            }
            _ => false,
        }
    }
}

impl<'ast> Visit<'ast> for Constants {
    fn visit_local(&mut self, l: &'ast syn::Local) {
        let name = match &l.pat {
            syn::Pat::Ident(p) => Some(&p.ident),
            syn::Pat::Type(t) => match &*t.pat {
                syn::Pat::Ident(p) => Some(&p.ident),
                _ => None,
            },
            _ => None,
        };
        if let (Some(name), Some(init)) = (name, &l.init) {
            let mut value = None;
            if self.is_constant(&init.expr, &mut value) {
                self.found.insert(name.to_string(), value);
            }
        }
        visit::visit_local(self, l);
    }

    fn visit_item(&mut self, _: &'ast syn::Item) {}
    fn visit_expr_closure(&mut self, _: &'ast syn::ExprClosure) {}
}

/// The names are the methods'.
#[allow(clippy::enum_variant_names)]
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum Test {
    IsSome,
    IsNone,
    IsOk,
    IsErr,
}

impl Test {
    fn named(name: &syn::Ident) -> Option<Test> {
        Some(match name.to_string().as_str() {
            "is_some" => Test::IsSome,
            "is_none" => Test::IsNone,
            "is_ok" => Test::IsOk,
            "is_err" => Test::IsErr,
            _ => return None,
        })
    }

    fn inverse(self) -> Test {
        match self {
            Test::IsSome => Test::IsNone,
            Test::IsNone => Test::IsSome,
            Test::IsOk => Test::IsErr,
            Test::IsErr => Test::IsOk,
        }
    }

    /// The branch runs when there is no value, so leaving it proves one.
    fn halts(self) -> bool {
        matches!(self, Test::IsNone | Test::IsErr)
    }

    fn holds(self) -> bool {
        matches!(self, Test::IsSome | Test::IsOk)
    }
}

/// The tests an `if` condition makes: `x.is_some()`, `!x.is_none()`, and
/// any of them joined by `||`.
fn tests(condition: &syn::Expr) -> HashSet<(Test, String)> {
    let one = |mut e: &syn::Expr, invert: bool| -> HashSet<(Test, String)> {
        while let syn::Expr::Paren(p) = e {
            e = &p.expr;
        }
        let syn::Expr::MethodCall(call) = e else { return HashSet::new() };
        match (Test::named(&call.method), local(&call.receiver)) {
            (Some(test), Some(name)) if !matches!(&*call.receiver, syn::Expr::Reference(_)) => {
                [(if invert { test.inverse() } else { test }, name)].into()
            }
            _ => HashSet::new(),
        }
    };
    match condition {
        syn::Expr::Paren(p) => tests(&p.expr),
        syn::Expr::Unary(u) => one(&u.expr, matches!(u.op, syn::UnOp::Not(_))),
        syn::Expr::Binary(b) if matches!(b.op, syn::BinOp::Or(_)) => {
            let mut all = tests(&b.left);
            all.extend(tests(&b.right));
            all
        }
        syn::Expr::MethodCall(_) => one(condition, false),
        _ => HashSet::new(),
    }
}

/// What a condition says about a number.
#[derive(Clone)]
struct Bound {
    max: u128,
    /// The local this one is at least as large as.
    at_least: Option<String>,
    non_zero: bool,
}

/// A number or a local, as the arithmetic rules key them. A literal is
/// never the same key twice, as in C8.
fn key(expr: &syn::Expr) -> Option<Option<String>> {
    match expr {
        syn::Expr::Lit(syn::ExprLit { lit: syn::Lit::Int(_), .. }) => Some(None),
        _ => local(expr).map(Some),
    }
}

struct Checks {
    constants: HashMap<String, Option<Constant>>,
    fallible: bool,
    /// The tests of the `if`s around the node.
    tests: HashSet<(Test, String)>,
    /// Locals known to hold a value.
    checked: HashSet<String>,
    /// Every name a halting test in `tests` makes is in `checked`, so a
    /// further exit adds nothing. A body can have an exit on every line.
    settled: bool,
    bounds: HashMap<String, Bound>,
    hits: Hits,
}

impl Checks {
    fn new(constants: HashMap<String, Option<Constant>>, fallible: bool, hits: Hits) -> Checks {
        Checks {
            constants,
            fallible,
            tests: HashSet::new(),
            checked: HashSet::new(),
            settled: true,
            bounds: HashMap::new(),
            hits,
        }
    }

    fn constant(&self, expr: &syn::Expr) -> Option<Constant> {
        evaluate(expr).or_else(|| self.constants.get(&local(expr)?).copied().flatten())
    }

    fn int(&self, expr: &syn::Expr) -> Option<Option<u128>> {
        self.constant(expr).map(|c| match c {
            Constant::Int(i) => Some(i),
            Constant::Other => None,
        })
    }

    fn bound(&self, expr: &syn::Expr) -> Option<&Bound> {
        self.bounds.get(&key(expr)??)
    }

    /// C8's rule: a `checked_div` by a number known not to be zero, or a
    /// `checked_sub` the conditions show stays at or above zero.
    fn arithmetic_safe(&self, receiver: &syn::Expr) -> bool {
        let syn::Expr::MethodCall(call) = receiver else { return false };
        let Some(arg) = call.args.first() else { return false };
        if call.method == "checked_div" && key(arg).is_some() {
            return match self.int(arg) {
                Some(Some(divisor)) => divisor != 0,
                Some(None) => false,
                None => self.bound(arg).is_some_and(|b| b.non_zero),
            };
        }
        if call.method == "checked_sub" && key(&call.receiver).is_some() && key(arg).is_some() {
            return match (self.int(&call.receiver), self.int(arg)) {
                (Some(Some(r)), Some(Some(a))) => a <= r,
                (Some(Some(r)), None) => self.bound(arg).is_some_and(|b| b.max <= r),
                (None, Some(Some(a))) => self.bound(&call.receiver).is_some_and(|b| b.max >= a),
                (None, None) => match (self.bound(&call.receiver), self.bound(arg)) {
                    (Some(r), Some(a)) => {
                        r.at_least.is_some() && r.at_least == local(arg) || a.max <= r.max
                    }
                    _ => false,
                },
                _ => false,
            };
        }
        false
    }

    /// What an `if` condition says about the numbers in it.
    fn learn(&mut self, condition: &syn::Expr) {
        let condition = match condition {
            syn::Expr::Paren(p) => &*p.expr,
            other => other,
        };
        let syn::Expr::Binary(b) = condition else { return };
        use syn::BinOp::*;
        let (left, right) = (self.int(&b.left), self.int(&b.right));
        let mut set = |target: &syn::Expr, max: u128, non_zero: bool, at_least: Option<String>| {
            if let Some(Some(name)) = key(target) {
                self.bounds.insert(name, Bound { max, at_least, non_zero });
            }
        };
        match (left, right) {
            (Some(Some(value)), None) | (None, Some(Some(value))) => {
                let variable = if left.is_some() { &b.right } else { &b.left };
                match b.op {
                    Eq(_) => set(variable, 0, value != 0, None),
                    Ne(_) => set(variable, 0, value == 0, None),
                    Ge(_) | Gt(_) | Le(_) | Lt(_) => set(variable, value, value != 0, None),
                    _ => {}
                }
            }
            (None, None) => match b.op {
                Ge(_) | Gt(_) => set(&b.left, 0, false, local(&b.right)),
                Le(_) | Lt(_) => set(&b.right, 0, false, local(&b.left)),
                _ => {}
            },
            _ => {}
        }
    }

    /// A branch that tested for no value ends here, so there is one.
    fn halted(&mut self) {
        if self.settled {
            return;
        }
        self.settled = true;
        let proven: Vec<String> =
            self.tests.iter().filter(|(t, _)| t.halts()).map(|(_, n)| n.clone()).collect();
        self.checked.extend(proven);
    }

    /// An `if`, or a `while`, which the compiler turns into one: the
    /// branch is read with what the condition says, and, as in C8, the
    /// condition and the `else` are not read.
    fn branch(&mut self, condition: &syn::Expr, then: &syn::Block) {
        self.learn(condition);
        let found = tests(condition);
        for (test, name) in &found {
            self.settled &= !test.halts();
            self.tests.insert((*test, name.clone()));
            if test.holds() {
                self.checked.insert(name.clone());
            }
        }
        self.visit_block(then);
        for (test, name) in &found {
            if test.holds() {
                // It may be one an outer branch proved.
                self.settled &= !self.checked.remove(name);
            }
            self.tests.remove(&(*test, name.clone()));
        }
        self.bounds.clear();
    }

    fn call(&mut self, call: &syn::ExprMethodCall) {
        let id = if call.method == "unwrap" {
            UNSAFE_UNWRAP
        } else if call.method == "expect" && self.fallible {
            UNSAFE_EXPECT
        } else {
            return;
        };
        if self.arithmetic_safe(&call.receiver) || self.constant(&call.receiver).is_some() {
            return;
        }
        if local(&call.receiver).is_some_and(|name| {
            !matches!(&*call.receiver, syn::Expr::Reference(_)) && self.checked.contains(&name)
        }) {
            return;
        }
        self.hits.call(id, call);
    }
}

/// A macro that ends in a panic, which the compiler shows C8 as a call
/// to a function with `panic` in its name; `bail` is C8's own addition.
fn panics(mac: &syn::Macro) -> bool {
    const NAMES: &[&str] = &["panic", "bail", "unreachable", "todo", "unimplemented"];
    mac.path.segments.last().is_some_and(|s| {
        let name = s.ident.to_string();
        NAMES.iter().any(|n| name.contains(n)) || name.starts_with("assert")
    })
}

impl<'ast> Visit<'ast> for Checks {
    fn visit_item(&mut self, _: &'ast syn::Item) {}
    fn visit_expr_closure(&mut self, _: &'ast syn::ExprClosure) {}

    fn visit_stmt_macro(&mut self, m: &'ast syn::StmtMacro) {
        if !self.tests.is_empty() && panics(&m.mac) {
            self.halted();
        }
    }

    fn visit_expr(&mut self, expr: &'ast syn::Expr) {
        if let syn::Expr::Try(t) = expr
            && let Some(name) = local(&t.expr).filter(|_| matches!(&*t.expr, syn::Expr::Path(_)))
        {
            self.checked.insert(name);
        }
        if !self.tests.is_empty() {
            let leaves = match expr {
                // `?` returns when there is no value.
                syn::Expr::Return(_) | syn::Expr::Try(_) => true,
                syn::Expr::Macro(m) => panics(&m.mac),
                syn::Expr::Call(c) => {
                    matches!(&*c.func, syn::Expr::Path(p) if p.path.segments.iter().any(|s| {
                        let name = s.ident.to_string();
                        name.contains("panic") || name.contains("bail")
                    }))
                }
                _ => false,
            };
            if leaves {
                self.halted();
            }
        }
        match expr {
            syn::Expr::If(i) => {
                let condition = match &*i.cond {
                    syn::Expr::Let(l) => &*l.expr,
                    other => other,
                };
                self.branch(condition, &i.then_branch);
            }
            syn::Expr::While(w) if !matches!(&*w.cond, syn::Expr::Let(_)) => {
                self.branch(&w.cond, &w.body);
            }
            _ => {
                if let syn::Expr::MethodCall(call) = expr {
                    self.call(call);
                }
                visit::visit_expr(self, expr);
            }
        }
    }
}
