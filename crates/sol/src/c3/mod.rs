// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! C3's detectors that C2 lacks (`docs/sol-c3-gap.md`), ported from C3 at
//! `a902831fcb31` onto C2's lint framework. Each keeps C3's detector ID and
//! must report the instances C3 reports on its own test contracts
//! (`tests/c3_parity.rs`). This module is a child of C2's `sol` module,
//! wired in by `xtask/c2/vendor.py`, so it builds `SolLint` values the
//! same way C2's lints do.

use super::{Severity, SolLint};
use solar::{
    ast::{
        DataLocation, ItemKind, PragmaTokens, SemverReq, SemverReqComponentKind, SemverVersion,
        SemverVersionNumber, SourceUnit,
    },
    interface::Span,
    sema::{
        Gcx,
        hir::{self, ExprKind},
        ty::TyKind,
    },
};
use std::ops::RangeInclusive;

/// Declares a ported lint. The help text points at the gap list, which
/// records C3's own severity and what the port covers.
macro_rules! declare_c3_lint {
    ($id:ident, $severity:expr, $str_id:expr, $desc:expr) => {
        pub static $id: SolLint = SolLint {
            id: $str_id,
            severity: $severity,
            description: $desc,
            help: "docs/sol-c3-gap.md",
        };
    };
}

mod block_timestamp_deadline;
mod builtin_symbol_shadowing;
mod centralization_risk;
mod cfg;
mod constant_function_changes_state;
mod constant_function_contains_assembly;
mod dead_code;
mod dynamic_array_length_assignment;
mod empty_block_in_function;
mod empty_require_revert;
mod eth_send_unchecked_address;
mod experimental_encoder;
mod function_pointer_in_constructor;
mod graph;
mod incorrect_caret_operator;
mod large_numeric_literal;
mod local_variable_shadowing;
mod loop_reaches_storage_write;
mod misused_boolean;
mod multiple_constructors;
mod multiple_placeholders;
mod nested_struct_in_mapping;
mod out_of_order_retryable;
mod outside_assembly;
mod pre_declared_local_variable_usage;
mod push_zero_opcode;
mod redundant_statement;
mod reentrancy_state_change;
mod reused_contract_name;
mod selfdestruct;
mod signed_integer_storage_array;
mod state_change_without_event;
mod state_no_address_check;
mod state_variable_init_order;
mod state_variable_shadowing;
mod storage_array_memory_edit;
mod storage_writes;
mod unchecked_return;
mod unchecked_send;
mod uninitialized_local_variable;
mod unsafe_erc20_operation;
mod unspecific_solidity_pragma;
mod unused_public_function;
mod void_constructor;
mod weak_randomness;
mod yul_return;

register_lints!(
    block_timestamp_deadline: (BlockTimestampDeadline, early, (BLOCK_TIMESTAMP_DEADLINE));
    builtin_symbol_shadowing: (BuiltinSymbolShadowing, early, (BUILTIN_SYMBOL_SHADOWING));
    centralization_risk: (CentralizationRisk, early, (CENTRALIZATION_RISK));
    constant_function_changes_state:
        (ConstantFunctionChangesState, late, (CONSTANT_FUNCTION_CHANGES_STATE));
    constant_function_contains_assembly:
        (ConstantFunctionContainsAssembly, late, (CONSTANT_FUNCTION_CONTAINS_ASSEMBLY));
    dead_code: (DeadCode, project, (DEAD_CODE));
    dynamic_array_length_assignment:
        (DynamicArrayLengthAssignment, late, (DYNAMIC_ARRAY_LENGTH_ASSIGNMENT));
    empty_block_in_function: (EmptyBlockInFunction, early, (EMPTY_BLOCK_IN_FUNCTION));
    empty_require_revert: (EmptyRequireRevert, early, (EMPTY_REQUIRE_REVERT));
    eth_send_unchecked_address:
        (EthSendUncheckedAddress, project, (ETH_SEND_UNCHECKED_ADDRESS));
    experimental_encoder: (ExperimentalEncoder, early, (EXPERIMENTAL_ENCODER));
    function_pointer_in_constructor:
        (FunctionPointerInConstructor, early, (FUNCTION_POINTER_IN_CONSTRUCTOR));
    incorrect_caret_operator: (IncorrectCaretOperator, late, (INCORRECT_CARET_OPERATOR));
    large_numeric_literal: (LargeNumericLiteral, early, (LARGE_NUMERIC_LITERAL));
    local_variable_shadowing: (LocalVariableShadowing, late, (LOCAL_VARIABLE_SHADOWING));
    loop_reaches_storage_write:
        (LoopReachesStorageWrite, project, (LOOP_REACHES_STORAGE_WRITE));
    misused_boolean: (MisusedBoolean, late, (MISUSED_BOOLEAN));
    multiple_constructors: (MultipleConstructors, early, (MULTIPLE_CONSTRUCTORS));
    multiple_placeholders: (MultiplePlaceholders, early, (MULTIPLE_PLACEHOLDERS));
    nested_struct_in_mapping: (NestedStructInMapping, late, (NESTED_STRUCT_IN_MAPPING));
    out_of_order_retryable: (OutOfOrderRetryable, project, (OUT_OF_ORDER_RETRYABLE));
    pre_declared_local_variable_usage:
        (PreDeclaredLocalVariableUsage, early, (PRE_DECLARED_LOCAL_VARIABLE_USAGE));
    push_zero_opcode: (PushZeroOpcode, early, (PUSH_ZERO_OPCODE));
    redundant_statement: (RedundantStatement, early, (REDUNDANT_STATEMENT));
    reentrancy_state_change: (ReentrancyStateChange, late, (REENTRANCY_STATE_CHANGE));
    reused_contract_name: (ReusedContractName, project, (REUSED_CONTRACT_NAME));
    selfdestruct: (Selfdestruct, early, (SELFDESTRUCT));
    signed_integer_storage_array:
        (SignedIntegerStorageArray, late, (SIGNED_INTEGER_STORAGE_ARRAY));
    state_change_without_event:
        (StateChangeWithoutEvent, project, (STATE_CHANGE_WITHOUT_EVENT));
    state_no_address_check: (StateNoAddressCheck, late, (STATE_NO_ADDRESS_CHECK));
    state_variable_init_order: (StateVariableInitOrder, late, (STATE_VARIABLE_INIT_ORDER));
    state_variable_shadowing: (StateVariableShadowing, early, (STATE_VARIABLE_SHADOWING));
    storage_array_memory_edit: (StorageArrayMemoryEdit, late, (STORAGE_ARRAY_MEMORY_EDIT));
    unchecked_return: (UncheckedReturn, late, (UNCHECKED_RETURN));
    unchecked_send: (UncheckedSend, late, (UNCHECKED_SEND));
    uninitialized_local_variable:
        (UninitializedLocalVariable, project, (UNINITIALIZED_LOCAL_VARIABLE));
    unsafe_erc20_operation: (UnsafeErc20Operation, early, (UNSAFE_ERC20_OPERATION));
    unspecific_solidity_pragma:
        (UnspecificSolidityPragma, early, (UNSPECIFIC_SOLIDITY_PRAGMA));
    unused_public_function: (UnusedPublicFunction, project, (UNUSED_PUBLIC_FUNCTION));
    void_constructor: (VoidConstructor, late, (VOID_CONSTRUCTOR));
    weak_randomness: (WeakRandomness, late, (WEAK_RANDOMNESS));
    yul_return: (YulReturn, early, (YUL_RETURN));
);

pub(crate) use graph::{ContractGraph, Names, calls_in, entry_and_reachable, reachable};
pub(crate) use storage_writes::StorageWrites;
pub use graph::GRAPH_BUILDS;

/// The ports that read the syntax tree alone, so they also run on a file
/// whose imports do not resolve (`crate::run::lint_syntax`).
pub const SYNTAX_LINTS: &[&str] = &[
    "block-timestamp-deadline",
    "builtin-symbol-shadowing",
    "centralization-risk",
    "empty-block-in-function",
    "empty-require-revert",
    "experimental-encoder",
    "function-pointer-in-constructor",
    "large-numeric-literal",
    "multiple-constructors",
    "multiple-placeholders",
    "pre-declared-local-variable-usage",
    "push-zero-opcode",
    "redundant-statement",
    "selfdestruct",
    "state-variable-shadowing",
    "unsafe-erc20-operation",
    "unspecific-solidity-pragma",
    "yul-return",
];

/// C3's version test for detectors that only apply to old compilers
/// (`allows_below_0_6_0` and its kin): the first `pragma solidity` of the
/// file, its first comparator, has major version 0 and a minor version
/// below `minor`. A file without one does not qualify.
pub(crate) fn first_pragma_below(unit: &SourceUnit<'_>, minor: u32) -> bool {
    let Some(first) =
        solidity_pragma(unit).and_then(|r| r.dis.first()).and_then(|c| c.components.first())
    else {
        return false;
    };
    let version = match &first.kind {
        SemverReqComponentKind::Op(_, v) | SemverReqComponentKind::Range(v, _) => v,
    };
    matches!(version.major, SemverVersionNumber::Number(0))
        && matches!(version.minor, Some(SemverVersionNumber::Number(m)) if m < minor)
}

/// The requirement of the file's first `pragma solidity`.
pub(crate) fn solidity_pragma<'a, 'ast>(unit: &'a SourceUnit<'ast>) -> Option<&'a SemverReq<'ast>> {
    unit.items.iter().find_map(|item| match &item.kind {
        ItemKind::Pragma(p) => match &p.tokens {
            PragmaTokens::Version(name, req) if name.as_str() == "solidity" => Some(req),
            _ => None,
        },
        _ => None,
    })
}

/// C3's `version_req_allows_below_*` tests that try versions one by one:
/// the first `pragma solidity` matches some `0.minor.patch` for a minor and
/// patch among `versions`. A file without one does not qualify.
pub(crate) fn pragma_allows(unit: &SourceUnit<'_>, versions: &[(u32, RangeInclusive<u32>)]) -> bool {
    let Some(req) = solidity_pragma(unit) else { return false };
    versions.iter().any(|(minor, patches)| {
        patches.clone().any(|patch| {
            req.matches(&SemverVersion {
                span: Span::DUMMY,
                major: SemverVersionNumber::Number(0),
                minor: Some(SemverVersionNumber::Number(*minor)),
                patch: Some(SemverVersionNumber::Number(patch)),
            })
        })
    })
}

/// Every 0.4 release, 0.4.0 to 0.4.26: C3's `version_req_allows_below_0_5_0`
/// in the detectors that try versions one by one.
pub(crate) const ALL_0_4: (u32, RangeInclusive<u32>) = (4, 0..=26);

/// The syntax tree of the source that holds `span`, for the version tests
/// of late passes.
pub(crate) fn ast_unit<'gcx>(gcx: Gcx<'gcx>, span: Span) -> Option<&'gcx SourceUnit<'gcx>> {
    let file = gcx.sess.source_map().lookup_source_file(span.lo());
    gcx.sources.get_file(&file)?.1.ast.as_ref()
}

/// An expression the compiler C3 reads types as `storage ref`: a bare
/// name of a state variable, or an index or member access that yields a
/// storage type (the compiler types those `storage ref` whatever they are
/// reached from), looking through parentheses. A bare name of a local or
/// parameter, a call and a conditional are `storage pointer`, and are not.
pub(crate) fn is_storage_ref(gcx: Gcx<'_>, expr: &hir::Expr<'_>) -> bool {
    let expr = expr.peel_parens();
    let Some(ty) = gcx.type_of_expr(expr.id) else { return false };
    if !matches!(ty.kind, TyKind::Ref(_, DataLocation::Storage)) {
        return false;
    }
    match expr.kind {
        ExprKind::Ident(_) => {
            gcx.resolved_variable(expr).is_some_and(|v| gcx.hir.variable(v).kind.is_state())
        }
        ExprKind::Index(..) | ExprKind::Member(..) => true,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_are_unique_and_kebab_case() {
        let mut seen = std::collections::BTreeSet::new();
        for lint in REGISTERED_LINTS {
            assert!(seen.insert(lint.id), "duplicate {}", lint.id);
            assert!(
                lint.id.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'),
                "{}",
                lint.id
            );
            assert!(super::super::c2_lints().all(|c2| c2.id != lint.id), "{} is a C2 ID", lint.id);
        }
        for id in SYNTAX_LINTS {
            assert!(seen.contains(id), "{id} is not registered");
        }
    }

    /// `SYNTAX_LINTS` is kept by hand: it must list exactly the early passes
    /// registered above, read from this file's `register_lints!` call.
    #[test]
    fn syntax_lints_are_the_early_passes() {
        let source = include_str!("mod.rs");
        let start = source.find("register_lints!(\n").unwrap();
        let block = &source[start..start + source[start..].find("\n);").unwrap()];
        let mut early: Vec<String> = block
            .split(';')
            .filter(|entry| entry.contains(", early, ("))
            .map(|entry| {
                let name = entry.rsplit(", early, (").next().unwrap();
                name.trim_end_matches(|c: char| !c.is_ascii_alphanumeric())
                    .to_ascii_lowercase()
                    .replace('_', "-")
            })
            .collect();
        early.sort();
        let mut listed: Vec<String> = SYNTAX_LINTS.iter().map(|s| s.to_string()).collect();
        listed.sort();
        assert!(!early.is_empty());
        assert_eq!(early, listed);
    }
}
