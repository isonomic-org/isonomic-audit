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
        hir::{self, ExprKind, FunctionId, VariableId, Visit},
        ty::TyKind,
    },
};
use std::{collections::HashSet, ops::ControlFlow, ops::RangeInclusive};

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
mod constant_function_changes_state;
mod constant_function_contains_assembly;
mod dead_code;
mod dynamic_array_length_assignment;
mod empty_require_revert;
mod experimental_encoder;
mod function_pointer_in_constructor;
mod graph;
mod incorrect_caret_operator;
mod local_variable_shadowing;
mod multiple_constructors;
mod multiple_placeholders;
mod nested_struct_in_mapping;
mod out_of_order_retryable;
mod pre_declared_local_variable_usage;
mod push_zero_opcode;
mod redundant_statement;
mod reused_contract_name;
mod selfdestruct;
mod signed_integer_storage_array;
mod state_change_without_event;
mod state_variable_init_order;
mod state_variable_shadowing;
mod storage_array_memory_edit;
mod unchecked_send;
mod unsafe_erc20_operation;
mod unspecific_solidity_pragma;
mod void_constructor;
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
    empty_require_revert: (EmptyRequireRevert, early, (EMPTY_REQUIRE_REVERT));
    experimental_encoder: (ExperimentalEncoder, early, (EXPERIMENTAL_ENCODER));
    function_pointer_in_constructor:
        (FunctionPointerInConstructor, early, (FUNCTION_POINTER_IN_CONSTRUCTOR));
    incorrect_caret_operator: (IncorrectCaretOperator, late, (INCORRECT_CARET_OPERATOR));
    local_variable_shadowing: (LocalVariableShadowing, late, (LOCAL_VARIABLE_SHADOWING));
    multiple_constructors: (MultipleConstructors, early, (MULTIPLE_CONSTRUCTORS));
    multiple_placeholders: (MultiplePlaceholders, early, (MULTIPLE_PLACEHOLDERS));
    nested_struct_in_mapping: (NestedStructInMapping, late, (NESTED_STRUCT_IN_MAPPING));
    out_of_order_retryable: (OutOfOrderRetryable, project, (OUT_OF_ORDER_RETRYABLE));
    pre_declared_local_variable_usage:
        (PreDeclaredLocalVariableUsage, early, (PRE_DECLARED_LOCAL_VARIABLE_USAGE));
    push_zero_opcode: (PushZeroOpcode, early, (PUSH_ZERO_OPCODE));
    redundant_statement: (RedundantStatement, early, (REDUNDANT_STATEMENT));
    reused_contract_name: (ReusedContractName, project, (REUSED_CONTRACT_NAME));
    selfdestruct: (Selfdestruct, early, (SELFDESTRUCT));
    signed_integer_storage_array:
        (SignedIntegerStorageArray, late, (SIGNED_INTEGER_STORAGE_ARRAY));
    state_change_without_event:
        (StateChangeWithoutEvent, project, (STATE_CHANGE_WITHOUT_EVENT));
    state_variable_init_order: (StateVariableInitOrder, late, (STATE_VARIABLE_INIT_ORDER));
    state_variable_shadowing: (StateVariableShadowing, early, (STATE_VARIABLE_SHADOWING));
    storage_array_memory_edit: (StorageArrayMemoryEdit, late, (STORAGE_ARRAY_MEMORY_EDIT));
    unchecked_send: (UncheckedSend, late, (UNCHECKED_SEND));
    unsafe_erc20_operation: (UnsafeErc20Operation, early, (UNSAFE_ERC20_OPERATION));
    unspecific_solidity_pragma:
        (UnspecificSolidityPragma, early, (UNSPECIFIC_SOLIDITY_PRAGMA));
    void_constructor: (VoidConstructor, late, (VOID_CONSTRUCTOR));
    yul_return: (YulReturn, early, (YUL_RETURN));
);

pub(crate) use graph::{ContractGraph, Names, calls_in, entry_and_reachable, reachable};

/// The ports that read the syntax tree alone, so they also run on a file
/// whose imports do not resolve (`crate::run::lint_syntax`).
pub const SYNTAX_LINTS: &[&str] = &[
    "block-timestamp-deadline",
    "builtin-symbol-shadowing",
    "centralization-risk",
    "empty-require-revert",
    "experimental-encoder",
    "function-pointer-in-constructor",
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

/// C3's `ApproximateStorageChangeFinder` over one function or modifier: the
/// state variables it writes, by assignment, `delete`, `++`, `--`, `push`
/// or `pop` on the variable or a part of it, and whether it writes through
/// a local storage pointer. A pointer declared or assigned from a state
/// variable links to it, so a write through the pointer counts for that
/// variable too.
#[derive(Default)]
pub(crate) struct StorageWrites {
    pub state: HashSet<VariableId>,
    pub through_pointer: bool,
}

impl StorageWrites {
    pub(crate) fn of(gcx: Gcx<'_>, fid: FunctionId) -> Self {
        let mut finder = WriteFinder {
            gcx,
            out: StorageWrites::default(),
            pointers: HashSet::new(),
            links: Vec::new(),
        };
        let _ = finder.visit_nested_function(fid);
        let WriteFinder { mut out, pointers, links, .. } = finder;
        for (pointer, state) in links {
            if pointers.contains(&pointer) {
                out.state.insert(state);
            }
        }
        out
    }

    pub(crate) fn any(&self) -> bool {
        !self.state.is_empty() || self.through_pointer
    }
}

struct WriteFinder<'gcx> {
    gcx: Gcx<'gcx>,
    out: StorageWrites,
    /// Local storage pointers written through.
    pointers: HashSet<VariableId>,
    /// (pointer, state variable) pairs from `p = s` and `T storage p = s`.
    links: Vec<(VariableId, VariableId)>,
}

impl WriteFinder<'_> {
    /// The variables at the root of `expr`, each with whether `expr` names
    /// it bare: C3's `find_base`.
    fn bases(&self, expr: &hir::Expr<'_>, out: &mut Vec<(Option<VariableId>, bool)>) {
        match &expr.kind {
            ExprKind::Ident(_) => out.push((self.gcx.resolved_variable(expr), true)),
            ExprKind::Index(base, _) | ExprKind::Member(base, _) => {
                let start = out.len();
                self.bases(base, out);
                for entry in &mut out[start..] {
                    entry.1 = false;
                }
            }
            ExprKind::Tuple(elems) => {
                for elem in elems.iter() {
                    match elem {
                        Some(e) => self.bases(e, out),
                        None => out.push((None, false)),
                    }
                }
            }
            _ => {}
        }
    }

    fn write(&mut self, target: &hir::Expr<'_>, skip_bare_pointers: bool) {
        let mut bases = Vec::new();
        self.bases(target, &mut bases);
        for (var, bare) in bases {
            let Some(vid) = var else { continue };
            let v = self.gcx.hir.variable(vid);
            // C3 leaves transient variables out.
            if v.data_location == Some(DataLocation::Transient) {
                continue;
            }
            if v.kind.is_state() {
                self.out.state.insert(vid);
            } else if v.data_location == Some(DataLocation::Storage)
                && !(bare && skip_bare_pointers)
            {
                self.pointers.insert(vid);
                self.out.through_pointer = true;
            }
        }
    }

    fn link(&mut self, lhs: &[(Option<VariableId>, bool)], rhs: &hir::Expr<'_>) {
        let mut right = Vec::new();
        self.bases(rhs, &mut right);
        if lhs.len() != right.len() {
            return;
        }
        for (&(l, _), (r, _)) in lhs.iter().zip(right) {
            let (Some(l), Some(r)) = (l, r) else { continue };
            let (lv, rv) = (self.gcx.hir.variable(l), self.gcx.hir.variable(r));
            if !lv.kind.is_state()
                && lv.data_location == Some(DataLocation::Storage)
                && rv.kind.is_state()
                && rv.data_location != Some(DataLocation::Transient)
            {
                self.links.push((l, r));
            }
        }
    }
}

impl<'gcx> Visit<'gcx> for WriteFinder<'gcx> {
    type BreakValue = ();

    fn hir(&self) -> &'gcx hir::Hir<'gcx> {
        &self.gcx.hir
    }

    fn visit_stmt(&mut self, stmt: &'gcx hir::Stmt<'gcx>) -> ControlFlow<()> {
        match stmt.kind {
            hir::StmtKind::DeclSingle(vid) => {
                if let Some(init) = self.gcx.hir.variable(vid).initializer {
                    self.link(&[(Some(vid), true)], init);
                }
            }
            hir::StmtKind::DeclMulti(vars, init) => {
                let lhs: Vec<_> = vars.iter().map(|v| (*v, true)).collect();
                self.link(&lhs, init);
            }
            _ => {}
        }
        self.walk_stmt(stmt)
    }

    fn visit_expr(&mut self, expr: &'gcx hir::Expr<'gcx>) -> ControlFlow<()> {
        match &expr.kind {
            ExprKind::Assign(lhs, _, rhs) => {
                // Assigning to a bare pointer moves the pointer; it writes
                // nothing in storage.
                self.write(lhs, true);
                let mut left = Vec::new();
                self.bases(lhs, &mut left);
                self.link(&left, rhs);
            }
            ExprKind::Delete(target) => self.write(target, false),
            ExprKind::Unary(op, target)
                if matches!(
                    op.kind,
                    hir::UnOpKind::PreInc
                        | hir::UnOpKind::PostInc
                        | hir::UnOpKind::PreDec
                        | hir::UnOpKind::PostDec
                ) =>
            {
                self.write(target, false)
            }
            ExprKind::Member(base, name)
                if matches!(name.as_str(), "push" | "pop")
                    && self.gcx.type_of_expr(base.id).is_some_and(|ty| {
                        matches!(ty.kind, TyKind::Ref(inner, DataLocation::Storage)
                            if matches!(inner.kind, TyKind::DynArray(_)))
                    }) =>
            {
                self.write(base, false)
            }
            _ => {}
        }
        self.walk_expr(expr)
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
