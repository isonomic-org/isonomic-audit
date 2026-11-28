// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The detectors that read a source file, as one walk of its syntax tree.
//!
//! C8 runs some of its detectors before macro expansion and the rest on
//! the compiled program. The first kind see every item, tests included,
//! and say themselves when they leave tests alone. The second kind never
//! see an item behind `#[cfg(test)]` or `#[test]`, since it is not
//! compiled, and they run once per function body. The walk keeps both
//! views: `test` counts the test items it is inside, `bodies` the function
//! bodies.

use syn::spanned::Spanned;
use syn::visit::{self, Visit};

use crate::detectors::{
    ASSERT_VIOLATION, AVOID_PANIC_ERROR, AVOID_UNSAFE_BLOCK, DIVIDE_BEFORE_MULTIPLY, EMPTY_EXPECT,
    Hit, INCORRECT_EXPONENTIATION,
};
use crate::{taint, unwraps};

/// Every hit of the source-level detectors in `text`.
pub fn check(text: &str) -> Result<Vec<Hit>, String> {
    let file = syn::parse_file(text).map_err(|e| e.to_string())?;
    let mut walk = Walk::default();
    walk.visit_file(&file);
    walk.hits.sort();
    walk.hits.dedup();
    Ok(walk.hits)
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
    /// Test items around the node.
    test: usize,
    /// Function bodies around the node.
    bodies: usize,
    /// Functions around the node that return `Result`.
    result_fns: usize,
}

impl Walk {
    fn item(&mut self, attrs: &[syn::Attribute], walk: impl FnOnce(&mut Self)) {
        let test = is_test(attrs);
        self.test += usize::from(test);
        walk(self);
        self.test -= usize::from(test);
    }

    /// A function with a body: an item, a method or a provided method.
    fn function(&mut self, sig: &syn::Signature, block: &syn::Block, walk: impl FnOnce(&mut Self)) {
        if self.test == 0 {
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
        if self.test > 0 {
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
        self.item(attrs, |w| visit::visit_item(w, item));
    }

    fn visit_item_fn(&mut self, f: &'ast syn::ItemFn) {
        self.function(&f.sig, &f.block, |w| visit::visit_item_fn(w, f));
    }

    fn visit_impl_item_fn(&mut self, f: &'ast syn::ImplItemFn) {
        self.item(&f.attrs, |w| {
            w.function(&f.sig, &f.block, |w| visit::visit_impl_item_fn(w, f));
        });
    }

    fn visit_trait_item_fn(&mut self, f: &'ast syn::TraitItemFn) {
        match &f.default {
            Some(block) => self.item(&f.attrs, |w| {
                w.function(&f.sig, block, |w| visit::visit_trait_item_fn(w, f));
            }),
            None => visit::visit_trait_item_fn(self, f),
        }
    }

    fn visit_expr_closure(&mut self, c: &'ast syn::ExprClosure) {
        // A body of its own, as the compiler has it.
        if self.test == 0 {
            let fallible = returns(&c.output, &["Result", "Option"]);
            self.hits.extend(unwraps::check_expr(&c.body, fallible));
        }
        self.bodies += 1;
        visit::visit_expr_closure(self, c);
        self.bodies -= 1;
    }

    fn visit_expr(&mut self, expr: &'ast syn::Expr) {
        let compiled = self.test == 0;
        match expr {
            syn::Expr::Unsafe(_) => self.hits.push(hit(AVOID_UNSAFE_BLOCK, expr)),
            syn::Expr::Binary(b) if compiled => {
                use syn::BinOp::*;
                match b.op {
                    BitXor(_) | BitXorAssign(_) if self.bodies > 0 => {
                        self.hits.push(hit(INCORRECT_EXPONENTIATION, expr));
                    }
                    Mul(_) => {
                        let mut divisions = Divisions::default();
                        visit::visit_expr_binary(&mut divisions, b);
                        self.hits.append(&mut divisions.0);
                    }
                    _ => {}
                }
            }
            syn::Expr::MethodCall(call) if compiled && self.bodies > 0 => {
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
        visit::visit_expr(self, expr);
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

/// The divisions inside a multiplication.
#[derive(Default)]
struct Divisions(Vec<Hit>);

impl<'ast> Visit<'ast> for Divisions {
    fn visit_expr_binary(&mut self, b: &'ast syn::ExprBinary) {
        if matches!(b.op, syn::BinOp::Div(_)) {
            self.0.push(hit(DIVIDE_BEFORE_MULTIPLY, b));
        }
        visit::visit_expr_binary(self, b);
    }
}
