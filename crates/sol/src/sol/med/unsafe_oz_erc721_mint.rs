// Copied from C2 (THIRD_PARTY_NOTICES.md) at 4be7c860532e: crates/lint/src/sol/med/unsafe_oz_erc721_mint.rs
// Copyright the C2 contributors.
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::UnsafeOzErc721Mint;
use crate::{
    linter::{LateLintPass, LintContext},
    sol::{
        Severity, SolLint,
        analysis::{
            OPENZEPPELIN_ROOTS, arg_for_param, for_each_lhs_var, is_address_type, is_builtin,
            is_literal_false, is_require_or_assert, loop_stmts, source_in_package, underlying_var,
            unique, write_target,
        },
    },
};
use alloy_primitives::U256;
use solar::{
    ast::{ElementaryType, LitKind, StateMutability, Visibility},
    interface::{Span, kw},
    sema::{
        Gcx,
        hir::{
            self, BinOpKind, CallArgs, Expr, ExprKind, FunctionId, Hir, ItemId, Stmt, StmtKind,
            TypeKind, VariableId, Visit,
        },
        ty::{TyFn, TyKind},
    },
};
use std::{ops::ControlFlow, slice};

declare_forge_lint!(
    UNSAFE_OZ_ERC721_MINT,
    Severity::Med,
    "unsafe-oz-erc721-mint",
    "`ERC721._mint` does not check that the recipient can receive the token; use `_safeMint`"
);

impl<'gcx> LateLintPass<'gcx> for UnsafeOzErc721Mint {
    fn check_function(
        &mut self,
        ctx: &LintContext,
        gcx: Gcx<'gcx>,
        func: &'gcx hir::Function<'gcx>,
    ) {
        let cx = Cx { gcx };
        // Only the canonical OZ `_safeMint` wrapper is exempt: it legitimately calls `_mint`
        // next to its receiver check. A user-defined `_safeMint` override stays analyzed, since
        // it can call `_mint` directly without any check.
        if named(func, "_safeMint")
            && func
                .contract
                .is_some_and(|id| is_canonical_erc721(gcx.hir.contract(id).name.as_str()))
            && source_in_package(&gcx.hir, func.source, OPENZEPPELIN_ROOTS)
        {
            return;
        }
        // A user `_mint` override is part of the mint primitive itself: `super._mint` there is
        // delegation (the capped/pausable pattern), and `_safeMint` there would re-enter the
        // override through the virtual dispatch. A delegating override reports at its call
        // sites instead, where `_safeMint` is the fix. The same holds for a helper such an
        // override delegates through.
        if (named(func, "_mint") && func.override_) || cx.is_override_delegation_helper(func) {
            return;
        }
        // `ERC721._mint` credits the token without calling `onERC721Received`, so minting to a
        // contract that cannot handle ERC721 tokens locks the token; `_safeMint` performs the
        // check. Flag calls that resolve to a `_mint` declared in an ERC721 contract. The type
        // checker's resolution already accounts for overload selection, override shadowing and
        // `super._mint(...)`.
        let Some(body) = &func.body else { return };
        for (callee, _, span) in cx.calls(body.stmts) {
            let helper = cx.is_override_delegation_helper(gcx.hir.function(callee));
            if cx.unsafe_mint_target(callee, helper, &mut Vec::new()).is_some() {
                ctx.emit(&UNSAFE_OZ_ERC721_MINT, span);
            }
        }
    }
}

/// An unsafe mint target and whether every recursive hop preserves the recipient and token it
/// receives. A callback guard needs both guarantees, while a code-less-recipient proof needs
/// only the first.
#[derive(Clone, Copy)]
struct UnsafeMintTarget {
    preserves_recipient: bool,
    preserves_token: bool,
    preserves_code_length: bool,
}

/// A resolved call: its target, arguments and span.
type Call<'gcx> = (FunctionId, &'gcx CallArgs<'gcx>, Span);

/// The analysis context.
#[derive(Clone, Copy)]
struct Cx<'gcx> {
    gcx: Gcx<'gcx>,
}

include!("unsafe_oz_erc721_mint_parts/part1.rs");
include!("unsafe_oz_erc721_mint_parts/part2.rs");
include!("unsafe_oz_erc721_mint_parts/part3.rs");
include!("unsafe_oz_erc721_mint_parts/part4.rs");
