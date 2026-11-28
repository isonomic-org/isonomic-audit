// Copied from C2 (THIRD_PARTY_NOTICES.md) at 4be7c860532e: crates/lint/src/sol/high/protected_vars.rs
// Copyright the C2 contributors.
// SPDX-License-Identifier: MIT OR Apache-2.0
//! Slither-compatible protected-variable control-flow analysis.
//!
//! Storage references are tracked as may-alias sets across internal calls and control-flow joins.
//! Calls are memoized by their storage, slot, and guard context so recursive propagation
//! terminates.

use super::ProtectedVars;
use crate::{
    linter::{LateLintPass, LintContext},
    sol::{
        Severity, SolLint,
        analysis::{
            branch_always_exits, is_builtin, is_loop_termination_if, lhs_local_var, loop_update,
            runtime_entry_points,
        },
    },
};
use solar::{
    ast::{BinOpKind, ContractKind, DataLocation, FunctionKind},
    interface::sym,
    sema::{
        Gcx,
        builtins::Builtin,
        hir::{
            self, CallArgs, ContractId, ExprId, ExprKind, FunctionId, ItemId, LoopSource,
            NatSpecKind, Res, StmtKind, VariableId,
        },
        ty::{CallableParamSource, Ty, TyAbiPrinter, TyAbiPrinterMode, TyKind},
    },
};
use std::collections::{HashMap, HashSet};

type StorageRoots = HashSet<VariableId>;
type RootMap = HashMap<VariableId, StorageRoots>;

declare_forge_lint!(
    PROTECTED_VARS,
    Severity::High,
    "protected-vars",
    "protected variable is written without its required protection"
);

impl<'gcx> LateLintPass<'gcx> for ProtectedVars {
    fn check_nested_contract(
        &mut self,
        ctx: &LintContext,
        gcx: Gcx<'gcx>,
        contract_id: ContractId,
    ) {
        let contract = gcx.hir.contract(contract_id);
        if !matches!(contract.kind, ContractKind::Contract | ContractKind::AbstractContract)
            || contract.linearization_failed()
            || !is_most_derived_contract(&gcx.hir, contract_id)
        {
            return;
        }
        let bases = contract.linearized_bases;

        let protected = protected_variables(gcx, bases);
        if protected.is_empty() {
            return;
        }
        let targets = protection_targets(gcx, bases);

        // The effective runtime dispatch surface: most-derived overrides plus the inherited
        // fallback/receive functions.
        let entries = runtime_entry_points(gcx, contract_id);

        for entry_id in entries {
            let entry = gcx.hir.function(entry_id);
            let span = entry.name.map_or(entry.keyword_span(), |name| name.span);
            let context = if entry.contract == Some(contract_id) {
                String::new()
            } else {
                format!(" in most-derived contract `{}`", contract.name)
            };
            let mut writes: Vec<_> = analyze_entry(gcx, bases, entry_id).into_iter().collect();
            writes.sort_unstable_by_key(|(var_id, _)| *var_id);
            for (var_id, guards) in writes {
                let Some(requirements) = protected.get(&var_id) else { continue };
                let variable = gcx
                    .hir
                    .variable(var_id)
                    .name
                    .map_or("<unnamed>".to_string(), |n| n.to_string());
                for requirement in requirements {
                    let msg = match requirement {
                        Some(signature) => {
                            if targets.get(signature).is_some_and(|target| guards.contains(target))
                            {
                                continue;
                            }
                            format!(
                                "protected variable `{variable}` is written without `{signature}`{context}"
                            )
                        }
                        None => format!(
                            "protected variable `{variable}` has a malformed write-protection annotation{context}"
                        ),
                    };
                    ctx.emit_with_msg(&PROTECTED_VARS, span, msg);
                }
            }
        }
    }
}

/// Slither analyzes the effective entry points of leaf contracts so inherited declarations are
/// interpreted in the context in which they are ultimately deployed.
fn is_most_derived_contract(hir: &hir::Hir<'_>, contract_id: ContractId) -> bool {
    !hir.contract_ids().any(|candidate_id| {
        candidate_id != contract_id
            && hir.contract(candidate_id).linearized_bases[1..].contains(&contract_id)
    })
}

/// Protected state variables with their `@custom:security write-protection="<sig>"` requirements;
/// `None` marks a malformed annotation.
fn protected_variables(
    gcx: Gcx<'_>,
    bases: &[ContractId],
) -> HashMap<VariableId, Vec<Option<String>>> {
    let mut protected = HashMap::new();
    for var_id in bases.iter().flat_map(|&cid| gcx.hir.contract(cid).variables()) {
        let var = gcx.hir.variable(var_id);
        if !var.kind.is_state() {
            continue;
        }
        let mut requirements = Vec::new();
        for item in gcx.natspec_doc_comments(var.doc) {
            let NatSpecKind::Custom { name } = item.kind else { continue };
            let content = item.content();
            let Some(index) = write_protection_token(content) else { continue };
            if name.as_str() != "security" {
                continue;
            }
            let requirement = content[index + "write-protection".len()..]
                .strip_prefix("=\"")
                .and_then(|value| value.split_once('"'))
                .map(|(signature, _)| signature)
                .filter(|signature| !signature.is_empty())
                .map(str::to_owned);
            if !requirements.contains(&requirement) {
                requirements.push(requirement);
            }
        }
        if !requirements.is_empty() {
            protected.insert(var_id, requirements);
        }
    }
    protected
}

/// Byte offset of a standalone `write-protection` token in `content`.
fn write_protection_token(content: &str) -> Option<usize> {
    let is_token_char = |c: char| c.is_alphanumeric() || matches!(c, '_' | '-');
    content.match_indices("write-protection").find_map(|(index, token)| {
        let before = content[..index].chars().next_back();
        let after = content[index + token.len()..].chars().next();
        (!before.is_some_and(is_token_char) && !after.is_some_and(is_token_char)).then_some(index)
    })
}

/// Guard functions and modifiers by Slither signature. Functions take precedence over modifiers;
/// within a kind, linearization order keeps the most-derived declaration and drops shadowed ones.
fn protection_targets(gcx: Gcx<'_>, bases: &[ContractId]) -> HashMap<String, FunctionId> {
    let mut targets = HashMap::new();
    for kind in [FunctionKind::Function, FunctionKind::Modifier] {
        for fid in bases.iter().flat_map(|&cid| gcx.hir.contract(cid).functions()) {
            let function = gcx.hir.function(fid);
            if function.kind == kind && function.name.is_some() {
                targets.entry(callable_signature(gcx, fid)).or_insert(fid);
            }
        }
    }
    targets
}

fn callable_signature(gcx: Gcx<'_>, function_id: FunctionId) -> String {
    let function = gcx.hir.function(function_id);
    let params = function.parameters.iter().map(|&parameter| {
        let ty = gcx.type_of_item(parameter.into());
        if function.kind == FunctionKind::Modifier {
            source_type_signature(gcx, ty)
        } else {
            slither_function_parameter(gcx, ty, &mut HashSet::new())
        }
    });
    format!("{}({})", function.name.unwrap().as_str(), params.collect::<Vec<_>>().join(","))
}

/// Formats the source-level types used by Slither modifier signatures.
fn source_type_signature<'gcx>(gcx: Gcx<'gcx>, ty: Ty<'gcx>) -> String {
    let mut signature = ty.display(gcx).to_string();
    for prefix in ["contract ", "struct ", "enum "] {
        signature = signature.replace(prefix, "");
    }
    for suffix in
        [" storage", " memory", " calldata", " external", " internal", " pure", " view", " payable"]
    {
        signature = signature.replace(suffix, "");
    }
    signature.replace("function ", "function").replace("returns ", "returns")
}

/// Formats the Solidity-signature types used by Slither function lookup.
fn slither_function_parameter<'gcx>(
    gcx: Gcx<'gcx>,
    ty: Ty<'gcx>,
    seen_structs: &mut HashSet<hir::StructId>,
) -> String {
    match ty.kind {
        TyKind::Fn(_) | TyKind::Mapping(..) => source_type_signature(gcx, ty),
        TyKind::Ref(inner, _) => slither_function_parameter(gcx, inner, seen_structs),
        TyKind::DynArray(inner) => {
            format!("{}[]", slither_function_parameter(gcx, inner, seen_structs))
        }
        TyKind::Array(inner, length) => {
            format!("{}[{length}]", slither_function_parameter(gcx, inner, seen_structs))
        }
        TyKind::Struct(struct_id) => {
            if !seen_structs.insert(struct_id) {
                return source_type_signature(gcx, ty);
            }
            let fields = gcx
                .struct_field_types(struct_id)
                .iter()
                .map(|&field| slither_function_parameter(gcx, field, seen_structs))
                .collect::<Vec<_>>();
            format!("({})", fields.join(","))
        }
        _ => {
            let mut signature = String::new();
            TyAbiPrinter::new(gcx, &mut signature, TyAbiPrinterMode::Signature)
                .print(ty)
                .expect("writing to a String cannot fail");
            signature
        }
    }
}

#[derive(Clone, Default, PartialEq, Eq)]
struct AliasState {
    /// Storage pointer locals to the state variables they may alias.
    storage: RootMap,
    /// Yul locals holding a `.slot` to the state variables they may denote.
    slots: RootMap,
}

#[derive(Clone, Default, PartialEq, Eq)]
struct FlowState {
    aliases: AliasState,
    /// Guards that have run on every path reaching this point.
    guards: HashSet<FunctionId>,
}

impl FlowState {
    fn merge(&self, other: &Self) -> Self {
        fn merge_roots(lhs: &RootMap, rhs: &RootMap) -> RootMap {
            let mut merged = lhs.clone();
            for (&var_id, roots) in rhs {
                merged.entry(var_id).or_default().extend(roots);
            }
            merged
        }
        Self {
            aliases: AliasState {
                storage: merge_roots(&self.aliases.storage, &other.aliases.storage),
                slots: merge_roots(&self.aliases.slots, &other.aliases.slots),
            },
            guards: self.guards.intersection(&other.guards).copied().collect(),
        }
    }
}

/// Joins `state` into the accumulated state of the paths that reach a point.
fn join(destination: &mut Option<FlowState>, state: FlowState) {
    *destination = Some(match destination.take() {
        Some(current) => current.merge(&state),
        None => state,
    });
}

/// A finite call-graph key that distinguishes storage aliases without depending on values.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct CallContext {
    function_id: FunctionId,
    storage: Vec<(VariableId, Vec<VariableId>)>,
    slots: Vec<(VariableId, Vec<VariableId>)>,
    guards: Vec<FunctionId>,
}

impl CallContext {
    fn new(
        function_id: FunctionId,
        function: &hir::Function<'_>,
        aliases: &AliasState,
        guards: &HashSet<FunctionId>,
    ) -> Self {
        let roots = |aliases: &RootMap| {
            function
                .parameters
                .iter()
                .filter_map(|&parameter| {
                    let mut roots: Vec<_> = aliases.get(&parameter)?.iter().copied().collect();
                    roots.sort_unstable();
                    Some((parameter, roots))
                })
                .collect()
        };
        let mut guards: Vec<_> = guards.iter().copied().collect();
        guards.sort_unstable();
        Self { function_id, storage: roots(&aliases.storage), slots: roots(&aliases.slots), guards }
    }
}

#[derive(Clone, PartialEq, Eq)]
struct CallSummary {
    /// Storage roots that may be returned in each return slot.
    returns: Vec<StorageRoots>,
    /// Guards that hold after the call.
    guards: HashSet<FunctionId>,
    /// Whether the call can complete normally.
    completes: bool,
}

/// States collected at `break`/`continue` statements of the innermost loop.
#[derive(Default)]
struct LoopFlow {
    breaks: Option<FlowState>,
    continues: Option<FlowState>,
}

/// What `_` resumes: the rest of the modifier chain and the function body.
#[derive(Clone, Copy)]
struct ModifierContinuation<'gcx> {
    modifiers: &'gcx [hir::Modifier<'gcx>],
    next: usize,
    body: hir::Block<'gcx>,
}

/// Runs the entry to a fixpoint over the memoized call summaries and returns, per written state
/// variable, the guards that held on every path to some write.
fn analyze_entry<'gcx>(
    gcx: Gcx<'gcx>,
    bases: &'gcx [ContractId],
    entry_id: FunctionId,
) -> HashMap<VariableId, HashSet<FunctionId>> {
    let mut call_summaries = HashMap::new();
    let mut previous_writes = HashMap::new();
    loop {
        let mut analyzer = EntryAnalyzer {
            gcx,
            bases,
            writes: HashMap::new(),
            aliases: AliasState::default(),
            guards: HashSet::new(),
            call_returns: HashMap::new(),
            call_summaries: call_summaries.clone(),
            seen_calls: HashSet::new(),
            evaluated_calls: HashSet::new(),
            stack: Vec::new(),
            return_stack: Vec::new(),
            return_flow: Vec::new(),
            loop_flow: Vec::new(),
            modifier_continuations: Vec::new(),
            assembly_depth: 0,
        };
        analyzer.analyze_function(entry_id);
        if analyzer.writes == previous_writes && analyzer.call_summaries == call_summaries {
            return analyzer.writes;
        }
        previous_writes = analyzer.writes;
        call_summaries = analyzer.call_summaries;
    }
}

struct EntryAnalyzer<'gcx> {
    gcx: Gcx<'gcx>,
    bases: &'gcx [ContractId],
    /// Written state variables to the guards that held at every write.
    writes: HashMap<VariableId, HashSet<FunctionId>>,
    aliases: AliasState,
    guards: HashSet<FunctionId>,
    /// Storage roots returned by each analyzed call expression.
    call_returns: HashMap<ExprId, Vec<StorageRoots>>,
    call_summaries: HashMap<CallContext, CallSummary>,
    /// Contexts currently being analyzed (recursion detection).
    seen_calls: HashSet<CallContext>,
    /// Contexts already analyzed in this pass.
    evaluated_calls: HashSet<CallContext>,
    stack: Vec<FunctionId>,
    /// Per active function, the storage roots flowing into each return slot.
    return_stack: Vec<Vec<StorageRoots>>,
    /// Per active function, the joined state at its `return` statements.
    return_flow: Vec<Option<FlowState>>,
    loop_flow: Vec<LoopFlow>,
    modifier_continuations: Vec<ModifierContinuation<'gcx>>,
    assembly_depth: usize,
}

include!("protected_vars_parts/part1.rs");
include!("protected_vars_parts/part2.rs");
