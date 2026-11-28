// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The second half of C8's divide-before-multiply: in a function that
//! uses `checked_div`, `checked_mul` or `saturating_mul`, a multiplication
//! of a value that came out of a division. C8 follows the value through
//! the compiled body; this follows it through the statements in the order
//! they are written, by the names of the locals it is stored in
//! (docs/rs-not-ported.md).

use std::collections::HashSet;

use syn::visit::{self, Visit};

use crate::detectors::{DIVIDE_BEFORE_MULTIPLY, Hit};
use crate::source::hit;

pub fn check(block: &syn::Block) -> Vec<Hit> {
    let mut uses = Uses(false);
    uses.visit_block(block);
    if !uses.0 {
        return Vec::new();
    }
    let mut flow = Flow::default();
    flow.visit_block(block);
    flow.hits
}

/// Whether the body calls one of the methods C8 switches the check on for.
struct Uses(bool);

impl<'ast> Visit<'ast> for Uses {
    fn visit_expr_method_call(&mut self, call: &'ast syn::ExprMethodCall) {
        let name = call.method.to_string();
        self.0 |= matches!(name.as_str(), "checked_div" | "checked_mul" | "saturating_mul");
        visit::visit_expr_method_call(self, call);
    }

    fn visit_item(&mut self, _: &'ast syn::Item) {}
}

/// Whether an expression holds the result of a division.
struct Divided<'a> {
    tainted: &'a HashSet<String>,
    found: bool,
}

impl<'ast> Visit<'ast> for Divided<'_> {
    fn visit_expr(&mut self, expr: &'ast syn::Expr) {
        self.found |= match expr {
            syn::Expr::Binary(b) => matches!(b.op, syn::BinOp::Div(_) | syn::BinOp::DivAssign(_)),
            syn::Expr::MethodCall(c) => c.method == "checked_div" || c.method == "saturating_div",
            syn::Expr::Path(p) => {
                p.path.get_ident().is_some_and(|i| self.tainted.contains(&i.to_string()))
            }
            _ => false,
        };
        if !self.found {
            visit::visit_expr(self, expr);
        }
    }

    fn visit_item(&mut self, _: &'ast syn::Item) {}
    fn visit_expr_closure(&mut self, _: &'ast syn::ExprClosure) {}
}

#[derive(Default)]
struct Flow {
    tainted: HashSet<String>,
    hits: Vec<Hit>,
}

impl Flow {
    fn divided(&self, expr: &syn::Expr) -> bool {
        let mut d = Divided { tainted: &self.tainted, found: false };
        d.visit_expr(expr);
        d.found
    }
}

/// The names a pattern binds.
struct Names<'a>(&'a mut HashSet<String>);

impl<'ast> Visit<'ast> for Names<'_> {
    fn visit_pat_ident(&mut self, p: &'ast syn::PatIdent) {
        self.0.insert(p.ident.to_string());
        visit::visit_pat_ident(self, p);
    }
}

impl<'ast> Visit<'ast> for Flow {
    fn visit_item(&mut self, _: &'ast syn::Item) {}
    fn visit_expr_closure(&mut self, _: &'ast syn::ExprClosure) {}

    fn visit_local(&mut self, l: &'ast syn::Local) {
        visit::visit_local(self, l);
        if l.init.as_ref().is_some_and(|init| self.divided(&init.expr)) {
            Names(&mut self.tainted).visit_pat(&l.pat);
        }
    }

    fn visit_expr(&mut self, expr: &'ast syn::Expr) {
        visit::visit_expr(self, expr);
        match expr {
            syn::Expr::Assign(a) if self.divided(&a.right) => {
                if let syn::Expr::Path(p) = &*a.left
                    && let Some(name) = p.path.get_ident()
                {
                    self.tainted.insert(name.to_string());
                }
            }
            syn::Expr::Binary(b)
                if matches!(b.op, syn::BinOp::Mul(_) | syn::BinOp::MulAssign(_))
                    && (self.divided(&b.left) || self.divided(&b.right)) =>
            {
                self.hits.push(hit(DIVIDE_BEFORE_MULTIPLY, expr));
            }
            syn::Expr::MethodCall(c)
                if (c.method == "checked_mul" || c.method == "saturating_mul")
                    && (self.divided(&c.receiver) || c.args.iter().any(|a| self.divided(a))) =>
            {
                self.hits.push(hit(DIVIDE_BEFORE_MULTIPLY, expr));
            }
            _ => {}
        }
    }
}
