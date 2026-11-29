// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The detectors that read a source file, as one walk of its syntax tree.
//!
//! C8 runs some of its detectors before macro expansion and the rest on
//! the compiled program. The first kind see every item, tests included,
//! and say themselves when they leave tests alone. The second kind never
//! see an item behind `#[cfg(test)]` or `#[test]`, since it is not
//! compiled, and they run once per function body. The walk keeps both
//! views: `test` counts the test items it is inside by the first kind's
//! rule, `uncompiled` the items a plain build leaves out, `bodies` the
//! function bodies.

use std::collections::HashMap;

use syn::spanned::Spanned;
use syn::visit::{self, Visit};

use crate::detectors::{
    ASSERT_VIOLATION, AVOID_PANIC_ERROR, AVOID_UNSAFE_BLOCK, DIVIDE_BEFORE_MULTIPLY, EMPTY_EXPECT,
    Hit, INCORRECT_EXPONENTIATION,
};
use crate::{taint, unwraps};

/// The most hits one detector reports in one file. A file can be written
/// to hit on every line; past this many the rest say nothing new.
pub const MAX_HITS: usize = 200;

/// What the source-level detectors find in one file.
#[derive(Debug, Default)]
pub struct Checked {
    pub hits: Vec<Hit>,
    /// Hits were dropped at [`MAX_HITS`].
    pub capped: bool,
}

/// Every hit of the source-level detectors in `text`.
pub fn check(text: &str) -> Result<Checked, String> {
    let file = syn::parse_file(text).map_err(|e| e.to_string())?;
    // `#![cfg(test)]` at the top leaves the whole file out.
    let uncompiled = usize::from(is_uncompiled(&file.attrs));
    let mut walk = Walk { uncompiled, ..Walk::default() };
    walk.visit_file(&file);
    let Hits { mut found, capped, .. } = walk.hits;
    found.sort();
    found.dedup();
    Ok(Checked { hits: found, capped })
}

/// The hits of one file, as they are found. A detector that has reached
/// [`MAX_HITS`] is not asked for another, so a file of nothing but hits
/// costs no more to read than its size.
#[derive(Debug, Default)]
pub(crate) struct Hits {
    found: Vec<Hit>,
    counts: HashMap<&'static str, usize>,
    capped: bool,
}

impl Hits {
    fn room(&mut self, id: &'static str) -> bool {
        let n = self.counts.entry(id).or_default();
        *n += 1;
        self.capped |= *n > MAX_HITS;
        *n <= MAX_HITS
    }

    /// A hit on an expression.
    pub(crate) fn expr(&mut self, id: &'static str, expr: &syn::Expr) {
        if self.room(id) {
            self.found.push(Hit::new(id, first_line(expr), last_line(expr)));
        }
    }

    /// A hit on a method call.
    pub(crate) fn call(&mut self, id: &'static str, call: &syn::ExprMethodCall) {
        if self.room(id) {
            let first = match call.attrs.first() {
                Some(attr) => line(attr.pound_token.span.start()),
                None => first_line(&call.receiver),
            };
            self.found.push(Hit::new(id, first, line(call.paren_token.span.close().end())));
        }
    }

    /// A hit on a macro call.
    fn mac(&mut self, id: &'static str, mac: &syn::Macro) {
        if self.room(id) {
            let first = match (&mac.path.leading_colon, mac.path.segments.first()) {
                (None, Some(segment)) => line(segment.ident.span().start()),
                _ => line(mac.path.span().start()),
            };
            let last = line(mac.delimiter.span().close().end());
            self.found.push(Hit::new(id, first, last));
        }
    }
}

fn line(at: proc_macro2::LineColumn) -> u32 {
    at.line as u32
}

/// The line an expression starts on. Asking an expression for its span
/// reads all of it, which for a long chain of operators or a large block
/// is the cost of the file again for every hit; the ends are found by
/// walking down its sides instead. An expression with attributes, or of a
/// kind not listed, is asked for its span.
fn first_line(mut expr: &syn::Expr) -> u32 {
    use syn::Expr::*;
    loop {
        expr = match expr {
            Binary(e) if e.attrs.is_empty() => &e.left,
            MethodCall(e) if e.attrs.is_empty() => &e.receiver,
            Field(e) if e.attrs.is_empty() => &e.base,
            Try(e) if e.attrs.is_empty() => &e.expr,
            Index(e) if e.attrs.is_empty() => &e.expr,
            Call(e) if e.attrs.is_empty() => &e.func,
            Cast(e) if e.attrs.is_empty() => &e.expr,
            Assign(e) if e.attrs.is_empty() => &e.left,
            Unsafe(e) if e.attrs.is_empty() => return line(e.unsafe_token.span.start()),
            Paren(e) if e.attrs.is_empty() => return line(e.paren_token.span.open().start()),
            Block(e) if e.attrs.is_empty() && e.label.is_none() => {
                return line(e.block.brace_token.span.open().start());
            }
            Lit(e) if e.attrs.is_empty() => return line(e.lit.span().start()),
            If(e) if e.attrs.is_empty() => return line(e.if_token.span.start()),
            Match(e) if e.attrs.is_empty() => return line(e.match_token.span.start()),
            Reference(e) if e.attrs.is_empty() => return line(e.and_token.span.start()),
            Tuple(e) if e.attrs.is_empty() => return line(e.paren_token.span.open().start()),
            Array(e) if e.attrs.is_empty() => return line(e.bracket_token.span.open().start()),
            Return(e) if e.attrs.is_empty() => return line(e.return_token.span.start()),
            Await(e) if e.attrs.is_empty() => &e.base,
            Range(e) if e.attrs.is_empty() => match &e.start {
                Some(start) => start,
                None => return line(e.limits.span().start()),
            },
            Unary(e) if e.attrs.is_empty() => return line(e.op.span().start()),
            Closure(e) if e.attrs.is_empty() => {
                let first = e
                    .lifetimes
                    .as_ref()
                    .map(|l| l.for_token.span)
                    .or(e.constness.as_ref().map(|t| t.span))
                    .or(e.movability.as_ref().map(|t| t.span))
                    .or(e.asyncness.as_ref().map(|t| t.span))
                    .or(e.capture.as_ref().map(|t| t.span))
                    .unwrap_or(e.or1_token.spans[0]);
                return line(first.start());
            }
            Path(e) if e.attrs.is_empty() => {
                let first = match (&e.qself, &e.path.leading_colon, e.path.segments.first()) {
                    (Some(qself), _, _) => qself.lt_token.span,
                    (None, Some(colon), _) => colon.spans[0],
                    (None, None, Some(segment)) => segment.ident.span(),
                    (None, None, None) => return line(e.span().start()),
                };
                return line(first.start());
            }
            other => return line(other.span().start()),
        }
    }
}

/// The line an expression ends on, found the same way.
fn last_line(mut expr: &syn::Expr) -> u32 {
    use syn::Expr::*;
    loop {
        expr = match expr {
            Binary(e) => &e.right,
            Assign(e) => &e.right,
            Reference(e) => &e.expr,
            Unary(e) => &e.expr,
            Closure(e) => &e.body,
            Return(syn::ExprReturn { expr: Some(e), .. }) => e,
            MethodCall(e) => return line(e.paren_token.span.close().end()),
            Call(e) => return line(e.paren_token.span.close().end()),
            Index(e) => return line(e.bracket_token.span.close().end()),
            Paren(e) => return line(e.paren_token.span.close().end()),
            Tuple(e) => return line(e.paren_token.span.close().end()),
            Array(e) => return line(e.bracket_token.span.close().end()),
            Unsafe(e) => return line(e.block.brace_token.span.close().end()),
            Block(e) => return line(e.block.brace_token.span.close().end()),
            Match(e) => return line(e.brace_token.span.close().end()),
            Struct(e) => return line(e.brace_token.span.close().end()),
            Macro(e) => return line(e.mac.delimiter.span().close().end()),
            If(e) => match &e.else_branch {
                Some((_, otherwise)) => otherwise,
                None => return line(e.then_branch.brace_token.span.close().end()),
            },
            Try(e) => return line(e.question_token.span.end()),
            Lit(e) => return line(e.lit.span().end()),
            Field(e) => return line(e.member.span().end()),
            // The type alone, not the expression cast.
            Cast(e) => return line(e.ty.span().end()),
            Await(e) => return line(e.await_token.span.end()),
            Range(e) => match &e.end {
                Some(end) => end,
                None => return line(e.limits.span().end()),
            },
            other => return line(other.span().end()),
        }
    }
}

/// C8's test for a test item: `#[test]`, `#[cfg(test)]`, or any attribute
/// with `test` among its arguments.
fn is_test(attrs: &[syn::Attribute]) -> bool {
    attrs.iter().any(|attr| {
        attr.path().is_ident("test")
            || matches!(&attr.meta, syn::Meta::List(list) if list.tokens.clone().into_iter().any(
                |t| matches!(t, proc_macro2::TokenTree::Ident(i) if i == "test"),
            ))
    })
}

/// What a `cfg` predicate comes to in a plain build, where `test` is
/// off and nothing else is known. A predicate nested past `depth` levels
/// is not known either.
fn evaluate(predicate: &syn::Meta, depth: usize) -> Option<bool> {
    type Parts = syn::punctuated::Punctuated<syn::Meta, syn::Token![,]>;
    let each = |list: &syn::MetaList| -> Option<Vec<Option<bool>>> {
        let parts = list.parse_args_with(Parts::parse_terminated).ok()?;
        Some(parts.iter().map(|part| evaluate(part, depth.checked_sub(1)?)).collect())
    };
    match predicate {
        syn::Meta::Path(path) if path.is_ident("test") => Some(false),
        syn::Meta::List(list) if list.path.is_ident("not") => match each(list)?.as_slice() {
            [one] => one.map(|v| !v),
            _ => None,
        },
        syn::Meta::List(list) if list.path.is_ident("all") => {
            let parts = each(list)?;
            if parts.contains(&Some(false)) {
                Some(false)
            } else {
                parts.iter().all(|p| *p == Some(true)).then_some(true)
            }
        }
        syn::Meta::List(list) if list.path.is_ident("any") => {
            let parts = each(list)?;
            if parts.contains(&Some(true)) {
                Some(true)
            } else {
                parts.iter().all(|p| *p == Some(false)).then_some(false)
            }
        }
        _ => None,
    }
}

/// Whether a plain build leaves the item out: a `cfg` that is off whenever
/// `test` is (`cfg(test)`, `cfg(all(test, ..))`; not `cfg(any(test, ..))`
/// or `cfg(not(test))`), or a test function (`#[test]`, `#[tokio::test]`).
fn is_uncompiled(attrs: &[syn::Attribute]) -> bool {
    attrs.iter().any(|attr| {
        let path = attr.path();
        if path.is_ident("cfg") {
            return attr.parse_args::<syn::Meta>().is_ok_and(|p| evaluate(&p, 8) == Some(false));
        }
        let names: Vec<String> = path.segments.iter().map(|s| s.ident.to_string()).collect();
        matches!(
            names.iter().map(String::as_str).collect::<Vec<_>>().as_slice(),
            ["test"] | ["tokio", "test"]
        )
    })
}

/// The expression a closure's body is, when it is not a block. C8 walks a
/// body from its expression's children, so that expression itself is not
/// looked at by the detectors that run once per body.
pub(crate) fn closure_top(body: &syn::Expr) -> Option<&syn::Expr> {
    match body {
        syn::Expr::Paren(p) => closure_top(&p.expr),
        syn::Expr::Group(g) => closure_top(&g.expr),
        syn::Expr::Block(_) => None,
        other => Some(other),
    }
}

fn returns(output: &syn::ReturnType, names: &[&str]) -> bool {
    let syn::ReturnType::Type(_, ty) = output else { return false };
    let syn::Type::Path(path) = &**ty else { return false };
    path.qself.is_none()
        && path.path.segments.last().is_some_and(|s| names.iter().any(|n| s.ident == n))
}

const ASSERTS: &[&str] =
    &["assert", "assert_eq", "assert_ne", "debug_assert", "debug_assert_eq", "debug_assert_ne"];

#[derive(Default)]
struct Walk {
    hits: Hits,
    /// Test items around the node, by the rule of the detectors that read
    /// every item.
    test: usize,
    /// Items around the node that a plain build leaves out.
    uncompiled: usize,
    /// Function bodies around the node.
    bodies: usize,
    /// Functions around the node that return `Result`.
    result_fns: usize,
    /// Multiplications around the node, inside the same body.
    multiplications: usize,
    /// A closure's body expression, which the per-body detectors skip.
    skipped: Option<*const syn::Expr>,
}

impl Walk {
    fn item(&mut self, attrs: &[syn::Attribute], walk: impl FnOnce(&mut Self)) {
        let test = is_test(attrs);
        self.test += usize::from(test);
        self.member(attrs, walk);
        self.test -= usize::from(test);
    }

    /// A method, which C8's test rule does not look at; one behind
    /// `#[cfg(test)]` is still not compiled.
    fn member(&mut self, attrs: &[syn::Attribute], walk: impl FnOnce(&mut Self)) {
        let uncompiled = is_uncompiled(attrs);
        self.uncompiled += usize::from(uncompiled);
        // An item inside a body is not part of that body.
        let outer = (self.bodies, self.multiplications);
        (self.bodies, self.multiplications) = (0, 0);
        walk(self);
        (self.bodies, self.multiplications) = outer;
        self.uncompiled -= usize::from(uncompiled);
    }

    fn compiled(&self) -> bool {
        self.uncompiled == 0
    }

    /// A function with a body: an item, a method or a provided method.
    fn function(&mut self, sig: &syn::Signature, block: &syn::Block, walk: impl FnOnce(&mut Self)) {
        if self.compiled() {
            let fallible = returns(&sig.output, &["Result", "Option"]);
            unwraps::check(block, fallible, &mut self.hits);
            taint::check(block, &mut self.hits);
        }
        let result = returns(&sig.output, &["Result"]);
        self.bodies += 1;
        self.result_fns += usize::from(result);
        walk(self);
        self.result_fns -= usize::from(result);
        self.bodies -= 1;
    }

    fn mac(&mut self, mac: &syn::Macro, expression: bool) {
        if self.test > 0 || !self.compiled() {
            return;
        }
        if ASSERTS.iter().any(|name| mac.path.is_ident(name)) {
            self.hits.mac(ASSERT_VIOLATION, mac);
        }
        // C8 looks at macro calls that are expressions; a `panic!(..);`
        // statement is one here too (docs/rs-not-ported.md).
        let _ = expression;
        if self.result_fns > 0 && mac.path.is_ident("panic") {
            self.hits.mac(AVOID_PANIC_ERROR, mac);
        }
    }
}

impl<'ast> Visit<'ast> for Walk {
    fn visit_item(&mut self, item: &'ast syn::Item) {
        use syn::Item::*;
        let attrs: &[syn::Attribute] = match item {
            Const(i) => &i.attrs,
            Enum(i) => &i.attrs,
            ExternCrate(i) => &i.attrs,
            Fn(i) => &i.attrs,
            ForeignMod(i) => &i.attrs,
            Impl(i) => &i.attrs,
            Macro(i) => &i.attrs,
            Mod(i) => &i.attrs,
            Static(i) => &i.attrs,
            Struct(i) => &i.attrs,
            Trait(i) => &i.attrs,
            TraitAlias(i) => &i.attrs,
            Type(i) => &i.attrs,
            Union(i) => &i.attrs,
            Use(i) => &i.attrs,
            _ => &[],
        };
        self.item(attrs, |w| visit::visit_item(w, item));
    }

    fn visit_item_fn(&mut self, f: &'ast syn::ItemFn) {
        self.function(&f.sig, &f.block, |w| visit::visit_item_fn(w, f));
    }

    fn visit_impl_item_fn(&mut self, f: &'ast syn::ImplItemFn) {
        self.member(&f.attrs, |w| {
            w.function(&f.sig, &f.block, |w| visit::visit_impl_item_fn(w, f));
        });
    }

    fn visit_trait_item_fn(&mut self, f: &'ast syn::TraitItemFn) {
        match &f.default {
            Some(block) => self.member(&f.attrs, |w| {
                w.function(&f.sig, block, |w| visit::visit_trait_item_fn(w, f));
            }),
            None => visit::visit_trait_item_fn(self, f),
        }
    }

    fn visit_expr_closure(&mut self, c: &'ast syn::ExprClosure) {
        // A body of its own, as the compiler has it.
        if self.compiled() {
            let fallible = returns(&c.output, &["Result", "Option"]);
            unwraps::check_expr(&c.body, fallible, &mut self.hits);
            taint::check_expr(&c.body, &mut self.hits);
        }
        let outer = (self.multiplications, self.skipped);
        self.multiplications = 0;
        self.skipped = closure_top(&c.body).map(std::ptr::from_ref);
        self.bodies += 1;
        visit::visit_expr_closure(self, c);
        self.bodies -= 1;
        (self.multiplications, self.skipped) = outer;
    }

    fn visit_expr(&mut self, expr: &'ast syn::Expr) {
        let compiled = self.compiled();
        let in_body = self.bodies > 0 && self.skipped != Some(std::ptr::from_ref(expr));
        let mut multiplication = false;
        match expr {
            syn::Expr::Unsafe(_) => self.hits.expr(AVOID_UNSAFE_BLOCK, expr),
            syn::Expr::Binary(b) if compiled => {
                use syn::BinOp::*;
                match b.op {
                    BitXor(_) | BitXorAssign(_) if in_body => {
                        self.hits.expr(INCORRECT_EXPONENTIATION, expr);
                    }
                    // A division anywhere under a multiplication.
                    Div(_) if self.multiplications > 0 => {
                        self.hits.expr(DIVIDE_BEFORE_MULTIPLY, expr);
                    }
                    Mul(_) => multiplication = true,
                    _ => {}
                }
            }
            syn::Expr::MethodCall(call) if compiled && in_body => {
                let empty = call.method == "expect"
                    && matches!(call.args.first(), Some(syn::Expr::Lit(syn::ExprLit {
                        lit: syn::Lit::Str(s), ..
                    })) if s.value().is_empty());
                if empty {
                    self.hits.expr(EMPTY_EXPECT, expr);
                }
            }
            syn::Expr::Macro(m) => self.mac(&m.mac, true),
            _ => {}
        }
        self.multiplications += usize::from(multiplication);
        visit::visit_expr(self, expr);
        self.multiplications -= usize::from(multiplication);
    }

    fn visit_stmt_macro(&mut self, m: &'ast syn::StmtMacro) {
        self.mac(&m.mac, false);
        visit::visit_stmt_macro(self, m);
    }

    fn visit_item_macro(&mut self, m: &'ast syn::ItemMacro) {
        self.mac(&m.mac, false);
        visit::visit_item_macro(self, m);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The walk down the sides finds the lines asking for the whole span
    /// would.
    #[test]
    fn an_expressions_lines_are_found_down_its_sides() {
        let cases = [
            // On the left.
            "-a\n    .b\n    ^ c",
            "!g(\n    1,\n) ^ c",
            "*a ^\n    b",
            "g()\n    .await\n    ^ c",
            "move |x|\n    x\n    + 1",
            "async move || {\n    1\n}",
            "|| 1 ^\n    2",
            "a..\n    b",
            "..\n    b",
            "a..=\n    b",
            "a\n    ..",
            "std::mem::take\n    (a)",
            "::std::mem::take\n    (a)",
            "<T as Default>::default\n    ()",
            "a\n    ^ b",
            // On the right.
            "a ^ b\n    as\n    u8",
            "a ^ b as\n    Vec<\n        u8,\n    >",
            "a ^ g()\n    .await",
            "a = b..\n    c",
            "a = ..",
            "a = b\n    ..",
        ];
        for case in cases {
            let expr: syn::Expr = syn::parse_str(case).unwrap();
            let span = expr.span();
            let whole = (span.start().line as u32, span.end().line as u32);
            assert_eq!((first_line(&expr), last_line(&expr)), whole, "{case}");
        }
    }
}
