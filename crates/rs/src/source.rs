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
    /// Modules the file declares without a body (`mod name;`) that a plain
    /// build leaves out.
    pub test_modules: Vec<String>,
}

/// Every hit of the source-level detectors in `text`.
pub fn check(text: &str) -> Result<Checked, String> {
    let file = syn::parse_file(text).map_err(|e| e.to_string())?;
    // `#![cfg(test)]` at the top leaves the whole file out.
    let uncompiled = usize::from(is_uncompiled(&file.attrs));
    let mut walk = Walk { uncompiled, ..Walk::default() };
    walk.visit_file(&file);
    let mut hits = walk.hits;
    hits.sort();
    hits.dedup();
    let mut counts: HashMap<String, usize> = HashMap::new();
    let before = hits.len();
    hits.retain(|h| {
        let n = counts.entry(h.detector.clone()).or_default();
        *n += 1;
        *n <= MAX_HITS
    });
    Ok(Checked { capped: hits.len() < before, hits, test_modules: walk.test_modules })
}

pub(crate) fn hit(id: &'static str, node: &impl Spanned) -> Hit {
    let span = node.span();
    Hit::new(id, span.start().line as u32, span.end().line as u32)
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

/// Whether a plain build leaves the item out: `#[cfg(test)]`, or a test
/// function (`#[test]`, `#[tokio::test]`). `#[cfg(not(test))]` is compiled.
fn is_uncompiled(attrs: &[syn::Attribute]) -> bool {
    let has = |list: &syn::MetaList, name: &str| {
        list.tokens.clone().into_iter().any(|t| match t {
            proc_macro2::TokenTree::Ident(i) => i == name,
            proc_macro2::TokenTree::Group(g) => g
                .stream()
                .into_iter()
                .any(|t| matches!(t, proc_macro2::TokenTree::Ident(i) if i == name)),
            _ => false,
        })
    };
    attrs.iter().any(|attr| {
        attr.path().segments.last().is_some_and(|s| s.ident == "test")
            || matches!(&attr.meta, syn::Meta::List(list)
                if attr.path().is_ident("cfg") && has(list, "test") && !has(list, "not"))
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
    hits: Vec<Hit>,
    test_modules: Vec<String>,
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
            self.hits.extend(unwraps::check(block, fallible));
            self.hits.extend(taint::check(block));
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
            self.hits.push(hit(ASSERT_VIOLATION, mac));
        }
        // C8 looks at macro calls that are expressions; a `panic!(..);`
        // statement is one here too (docs/rs-not-ported.md).
        let _ = expression;
        if self.result_fns > 0 && mac.path.is_ident("panic") {
            self.hits.push(hit(AVOID_PANIC_ERROR, mac));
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
        if let Mod(m) = item
            && m.content.is_none()
            && (is_uncompiled(attrs) || !self.compiled())
        {
            self.test_modules.push(m.ident.to_string());
        }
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
            self.hits.extend(unwraps::check_expr(&c.body, fallible));
            self.hits.extend(taint::check_expr(&c.body));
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
            syn::Expr::Unsafe(_) => self.hits.push(hit(AVOID_UNSAFE_BLOCK, expr)),
            syn::Expr::Binary(b) if compiled => {
                use syn::BinOp::*;
                match b.op {
                    BitXor(_) | BitXorAssign(_) if in_body => {
                        self.hits.push(hit(INCORRECT_EXPONENTIATION, expr));
                    }
                    // A division anywhere under a multiplication.
                    Div(_) if self.multiplications > 0 => {
                        self.hits.push(hit(DIVIDE_BEFORE_MULTIPLY, expr));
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
                    self.hits.push(hit(EMPTY_EXPECT, expr));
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
