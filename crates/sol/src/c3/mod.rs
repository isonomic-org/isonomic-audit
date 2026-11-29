// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! C3's detectors that C2 lacks (`docs/sol-c3-gap.md`), ported from C3 at
//! `a902831fcb31` onto C2's lint framework. Each keeps C3's detector ID and
//! must report the instances C3 reports on its own test contracts
//! (`tests/c3_parity.rs`). This module is a child of C2's `sol` module,
//! wired in by `xtask/c2/vendor.py`, so it builds `SolLint` values the
//! same way C2's lints do.

use super::{Severity, SolLint};
use solar::ast::{
    ItemKind, PragmaTokens, SemverReq, SemverReqComponentKind, SemverVersionNumber, SourceUnit,
};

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

mod builtin_symbol_shadowing;
mod function_pointer_in_constructor;
mod local_variable_shadowing;
mod multiple_constructors;
mod pre_declared_local_variable_usage;
mod reused_contract_name;
mod state_variable_shadowing;
mod void_constructor;

register_lints!(
    builtin_symbol_shadowing: (BuiltinSymbolShadowing, early, (BUILTIN_SYMBOL_SHADOWING));
    function_pointer_in_constructor:
        (FunctionPointerInConstructor, early, (FUNCTION_POINTER_IN_CONSTRUCTOR));
    local_variable_shadowing: (LocalVariableShadowing, late, (LOCAL_VARIABLE_SHADOWING));
    multiple_constructors: (MultipleConstructors, early, (MULTIPLE_CONSTRUCTORS));
    pre_declared_local_variable_usage:
        (PreDeclaredLocalVariableUsage, early, (PRE_DECLARED_LOCAL_VARIABLE_USAGE));
    reused_contract_name: (ReusedContractName, project, (REUSED_CONTRACT_NAME));
    state_variable_shadowing: (StateVariableShadowing, early, (STATE_VARIABLE_SHADOWING));
    void_constructor: (VoidConstructor, late, (VOID_CONSTRUCTOR));
);

/// The ports that read the syntax tree alone, so they also run on a file
/// whose imports do not resolve (`crate::run::lint_syntax`).
pub const SYNTAX_LINTS: &[&str] = &[
    "builtin-symbol-shadowing",
    "function-pointer-in-constructor",
    "multiple-constructors",
    "pre-declared-local-variable-usage",
    "state-variable-shadowing",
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_are_unique_and_kebab_case() {
        let mut seen = std::collections::BTreeSet::new();
        for lint in REGISTERED_LINTS {
            assert!(seen.insert(lint.id), "duplicate {}", lint.id);
            assert!(lint.id.bytes().all(|b| b.is_ascii_lowercase() || b == b'-'), "{}", lint.id);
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
