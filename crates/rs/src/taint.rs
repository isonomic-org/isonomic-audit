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

use crate::detectors::DIVIDE_BEFORE_MULTIPLY;
use crate::source::{Hits, closure_top};

pub(crate) fn check(block: &syn::Block, hits: &mut Hits) {
    let mut uses = Uses(false);
    uses.visit_block(block);
    if uses.0 {
        let mut flow = Flow { hits: std::mem::take(hits), ..Flow::default() };
        flow.visit_block(block);
        *hits = flow.hits;
    }
}

/// The same for a closure, whose body is an expression. C8 looks for the
/// methods from that expression's children.
pub(crate) fn check_expr(body: &syn::Expr, hits: &mut Hits) {
    let mut uses = Uses(false);
    match closure_top(body) {
        Some(top) => visit::visit_expr(&mut uses, top),
        None => uses.visit_expr(body),
    }
    if uses.0 {
        let mut flow = Flow { hits: std::mem::take(hits), ..Flow::default() };
        flow.visit_expr(body);
        *hits = flow.hits;
    }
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
    fn visit_expr_closure(&mut self, _: &'ast syn::ExprClosure) {}
}

#[derive(Default)]
struct Flow {
    tainted: HashSet<String>,
    hits: Hits,
    /// Whether the expressions visited since this was last cleared hold
    /// the result of a division. Each expression is read once: the answer
    /// for a parent is built from its children's.
    divided: bool,
}

impl Flow {
    /// Visits `expr` and says whether it holds the result of a division.
    fn holds(&mut self, expr: &syn::Expr) -> bool {
        let outer = std::mem::replace(&mut self.divided, false);
        self.visit_expr(expr);
        let held = self.divided;
        self.divided |= outer;
        held
    }

    fn bind(&mut self, pat: &syn::Pat) {
        Names(&mut self.tainted).visit_pat(pat);
    }
}

/// The names a pattern binds.
struct Names<'a>(&'a mut HashSet<String>);

impl<'ast> Visit<'ast> for Names<'_> {
    fn visit_pat_ident(&mut self, p: &'ast syn::PatIdent) {
        // `None` and other unit names are patterns that bind nothing.
        let name = p.ident.to_string();
        if name.starts_with(|c: char| c.is_lowercase() || c == '_') {
            self.0.insert(name);
        }
        visit::visit_pat_ident(self, p);
    }
}

fn name(expr: &syn::Expr) -> Option<String> {
    match expr {
        syn::Expr::Path(p) => p.path.get_ident().map(ToString::to_string),
        _ => None,
    }
}

impl<'ast> Visit<'ast> for Flow {
    fn visit_item(&mut self, _: &'ast syn::Item) {}
    fn visit_expr_closure(&mut self, _: &'ast syn::ExprClosure) {}

    fn visit_local(&mut self, l: &'ast syn::Local) {
        let Some(init) = &l.init else { return };
        if self.holds(&init.expr) {
            self.bind(&l.pat);
        }
        if let Some((_, diverge)) = &init.diverge {
            self.visit_expr(diverge);
        }
    }

    fn visit_expr(&mut self, expr: &'ast syn::Expr) {
        use syn::BinOp::{Div, DivAssign, Mul, MulAssign};
        let outer = std::mem::replace(&mut self.divided, false);
        match expr {
            syn::Expr::Assign(a) => {
                self.visit_expr(&a.left);
                if self.holds(&a.right)
                    && let Some(name) = name(&a.left)
                {
                    self.tainted.insert(name);
                }
            }
            // What a pattern takes out of a divided value is divided.
            syn::Expr::Let(l) => {
                if self.holds(&l.expr) {
                    self.bind(&l.pat);
                }
            }
            syn::Expr::Match(m) => {
                let held = self.holds(&m.expr);
                for arm in &m.arms {
                    if held {
                        self.bind(&arm.pat);
                    }
                    self.visit_arm(arm);
                }
            }
            syn::Expr::Binary(b) => {
                visit::visit_expr_binary(self, b);
                match b.op {
                    Mul(_) | MulAssign(_) if self.divided => {
                        self.hits.expr(DIVIDE_BEFORE_MULTIPLY, expr);
                    }
                    Div(_) => self.divided = true,
                    DivAssign(_) => {
                        self.divided = true;
                        if let Some(name) = name(&b.left) {
                            self.tainted.insert(name);
                        }
                    }
                    _ => {}
                }
            }
            syn::Expr::MethodCall(c) => {
                visit::visit_expr_method_call(self, c);
                if (c.method == "checked_mul" || c.method == "saturating_mul") && self.divided {
                    self.hits.expr(DIVIDE_BEFORE_MULTIPLY, expr);
                }
                self.divided |= c.method == "checked_div" || c.method == "saturating_div";
            }
            syn::Expr::Path(_) => {
                self.divided = name(expr).is_some_and(|n| self.tainted.contains(&n));
            }
            _ => visit::visit_expr(self, expr),
        }
        self.divided |= outer;
    }
}
