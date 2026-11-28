// Copied from C2 (THIRD_PARTY_NOTICES.md) at 4be7c860532e: crates/lint/src/sol/med/cheatcode_environment.rs
// Copyright the C2 contributors.
// SPDX-License-Identifier: MIT OR Apache-2.0
//! Finds raw environment reads whose values can cross a Foundry environment mutation.
//!
//! A bounded source-level interpreter follows scalar locals, tuple assignments, internal calls,
//! and modifier placeholders. An environment setter marks matching live origins; a subsequent use
//! reports the original read. Reads on both sides of a mutation are also reported because a
//! compiler may reuse the earlier read. Branches retain separate states, and return, revert,
//! break, and continue stop the corresponding path. External calls are not inlined: the callee
//! has a separate EVM frame and its return data is already materialized.
//! Differing helper return values and conditional-expression values are discarded instead of
//! combining components from mutually exclusive outcomes.
//!
//! This analysis runs before optimization and never changes executable code. Cheatcodes are
//! recognized by their resolved signature and constant receiver address, including local aliases
//! and helper arguments, rather than by a variable or interface name. Getter results carry no
//! raw-read origin. Heap/storage aliases, indirect calls, low-level cheatcode calls, recursion,
//! and paths beyond the explicit analysis limits are not modeled. This is a source warning,
//! not a proof of a particular optimizer's scheduling decisions.

use super::CheatcodeEnvironment;
use crate::{
    linter::{Lint, ProjectLintEmitter, ProjectLintPass, ProjectSource},
    sol::{
        Severity, SolLint,
        analysis::{arg_for_param, dispatched_function, for_each_child, is_exit_call, loop_update},
    },
};
use alloy_primitives::{U256, keccak256, uint};
use solar::{
    ast::{BinOpKind, ElementaryType, FunctionKind, UnOpKind},
    interface::{Span, diagnostics::DiagId, source_map::FileName},
    sema::{
        Gcx,
        builtins::Builtin,
        eval::ConstValue,
        hir::{self, Expr, ExprKind, Function, FunctionId, Stmt, StmtKind, VariableId},
        ty::TyKind,
    },
};
use std::collections::HashMap;

declare_forge_lint!(
    ENVIRONMENT_READ_ACROSS_MUTATION,
    Severity::Med,
    "environment-read-across-mutation",
    "environment read may be reused across a Foundry environment mutation"
);

const CHEATCODE_ADDRESS: U256 = uint!(0x7109709ECfa91a80626fF3989D68f67F5b1DD12D_U256);
const MAX_STEPS: usize = 16_384;
const MAX_PATHS: usize = 32;
const MAX_CALL_DEPTH: usize = 8;
const MAX_LOOP_ITERATIONS: usize = 2;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Environment {
    Number,
    Timestamp,
    ChainId,
    Coinbase,
    Difficulty,
    Prevrandao,
    BaseFee,
    BlobBaseFee,
    GasLimit,
    SlotNumber,
    GasPrice,
    BlockHash,
    BlobHash,
}

impl Environment {
    /// Block/configuration fields and blockhash history replaced by fork operations.
    const BLOCK: &'static [Self] = &[
        Self::Number,
        Self::Timestamp,
        Self::ChainId,
        Self::Coinbase,
        Self::Difficulty,
        Self::Prevrandao,
        Self::BaseFee,
        Self::BlobBaseFee,
        Self::GasLimit,
        Self::SlotNumber,
        Self::BlockHash,
    ];

    /// Snapshots also restore cheatcode overrides of transaction properties.
    const ALL: &'static [Self] = &[
        Self::Number,
        Self::Timestamp,
        Self::ChainId,
        Self::Coinbase,
        Self::Difficulty,
        Self::Prevrandao,
        Self::BaseFee,
        Self::BlobBaseFee,
        Self::GasLimit,
        Self::SlotNumber,
        Self::BlockHash,
        Self::GasPrice,
        Self::BlobHash,
    ];

    const fn from_builtin(builtin: Builtin) -> Option<Self> {
        Some(match builtin {
            Builtin::BlockNumber => Self::Number,
            Builtin::BlockTimestamp => Self::Timestamp,
            Builtin::BlockChainid => Self::ChainId,
            Builtin::BlockCoinbase => Self::Coinbase,
            Builtin::BlockDifficulty => Self::Difficulty,
            Builtin::BlockPrevrandao => Self::Prevrandao,
            Builtin::BlockBasefee => Self::BaseFee,
            Builtin::BlockBlobbasefee => Self::BlobBaseFee,
            Builtin::BlockGaslimit => Self::GasLimit,
            Builtin::BlockSlotnum => Self::SlotNumber,
            Builtin::TxGasPrice => Self::GasPrice,
            Builtin::Blockhash => Self::BlockHash,
            Builtin::Blobhash => Self::BlobHash,
            _ => return None,
        })
    }

    const fn name(self) -> &'static str {
        match self {
            Self::Number => "block.number",
            Self::Timestamp => "block.timestamp",
            Self::ChainId => "block.chainid",
            Self::Coinbase => "block.coinbase",
            Self::Difficulty => "block.difficulty",
            Self::Prevrandao => "block.prevrandao",
            Self::BaseFee => "block.basefee",
            Self::BlobBaseFee => "block.blobbasefee",
            Self::GasLimit => "block.gaslimit",
            Self::SlotNumber => "block.slotnum",
            Self::GasPrice => "tx.gasprice",
            Self::BlockHash => "blockhash(...)",
            Self::BlobHash => "blobhash(...)",
        }
    }

    const fn getter(self) -> Option<&'static str> {
        Some(match self {
            Self::Number => "vm.getBlockNumber()",
            Self::Timestamp => "vm.getBlockTimestamp()",
            Self::ChainId => "vm.getChainId()",
            Self::BlobBaseFee => "vm.getBlobBaseFee()",
            Self::BlobHash => "vm.getBlobhashes()",
            _ => return None,
        })
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Read {
    environment: Environment,
    span: Span,
    changed: Option<Mutation>,
    origin: usize,
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Mutation {
    span: Span,
    function: FunctionId,
}

/// Exact unsigned and boolean locals used to prune exhausted loops and constant branches.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Scalar {
    Uint(U256),
    Bool(bool),
}

impl Scalar {
    const fn as_bool(self) -> Option<bool> {
        if let Self::Bool(value) = self { Some(value) } else { None }
    }

    fn binary(self, op: BinOpKind, rhs: Self) -> Option<Self> {
        Some(match (self, rhs) {
            (Self::Uint(lhs), Self::Uint(rhs)) => match op {
                BinOpKind::Lt => Self::Bool(lhs < rhs),
                BinOpKind::Le => Self::Bool(lhs <= rhs),
                BinOpKind::Gt => Self::Bool(lhs > rhs),
                BinOpKind::Ge => Self::Bool(lhs >= rhs),
                BinOpKind::Eq => Self::Bool(lhs == rhs),
                BinOpKind::Ne => Self::Bool(lhs != rhs),
                _ => return None,
            },
            (Self::Bool(lhs), Self::Bool(rhs)) => Self::Bool(match op {
                BinOpKind::And => lhs && rhs,
                BinOpKind::Or => lhs || rhs,
                BinOpKind::Eq => lhs == rhs,
                BinOpKind::Ne => lhs != rhs,
                _ => return None,
            }),
            _ => return None,
        })
    }
}

#[derive(Clone, Default, PartialEq, Eq)]
struct Value {
    reads: Vec<Read>,
    cheatcode: bool,
    tuple: Vec<Self>,
    scalar: Option<Scalar>,
}

impl Value {
    fn merge(&mut self, other: &Self) {
        if self.scalar != other.scalar {
            self.scalar = None;
        }
        for read in &other.reads {
            if !self.reads.contains(read) {
                self.reads.push(*read);
            }
        }
        self.cheatcode |= other.cheatcode;
        self.tuple.resize_with(self.tuple.len().max(other.tuple.len()), Self::default);
        for (a, b) in self.tuple.iter_mut().zip(&other.tuple) {
            a.merge(b);
        }
    }

    fn change(&mut self, environment: Environment, mutation: Mutation) {
        for read in &mut self.reads {
            if read.environment == environment {
                // Keep the first matching call on this path, not an unrelated or later setter.
                read.changed.get_or_insert(mutation);
            }
        }
        for part in &mut self.tuple {
            part.change(environment, mutation);
        }
    }

    /// Refresh origins held outside locals while sibling expressions execute.
    fn refresh(&mut self, state: &State) {
        for read in &mut self.reads {
            read.changed = read.changed.or_else(|| state.changed.get(&read.origin).copied());
        }
        for part in &mut self.tuple {
            part.refresh(state);
        }
    }

    fn part(&self, index: usize) -> Self {
        self.tuple.get(index).cloned().unwrap_or_default()
    }
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum Flow {
    #[default]
    Next,
    Return,
    Break,
    Continue,
    Halt,
}

#[derive(Clone, Default)]
struct State {
    locals: HashMap<VariableId, Value>,
    seen: Value,
    changed: HashMap<usize, Mutation>,
    return_parameters: Vec<VariableId>,
    flow: Flow,
    unchecked: bool,
}

impl State {
    fn change(&mut self, environment: Environment, mutation: Mutation) {
        for read in self.seen.reads.iter().filter(|read| read.environment == environment) {
            self.changed.entry(read.origin).or_insert(mutation);
        }
        self.seen.change(environment, mutation);
        for value in self.locals.values_mut() {
            value.change(environment, mutation);
        }
    }

    fn merge(&mut self, other: &Self) {
        for (&origin, &mutation) in &other.changed {
            self.changed.entry(origin).or_insert(mutation);
        }
        self.seen.merge(&other.seen);
        for (var, value) in &other.locals {
            self.locals.entry(*var).or_default().merge(value);
        }
    }
}

// Project sources expose the span-owner policies needed to emit a multi-span diagnostic.
// The pinned Solar late-pass context only supports single-span messages and suggestions.
impl<'ast> ProjectLintPass<'ast> for CheatcodeEnvironment {
    fn check_project(&mut self, ctx: &ProjectLintEmitter<'_, '_>, sources: &[ProjectSource<'ast>]) {
        if !ctx.is_lint_enabled(ENVIRONMENT_READ_ACROSS_MUTATION.id) {
            return;
        }
        let gcx = ctx.gcx();
        let input_sources = gcx
            .hir
            .sources_enumerated()
            .filter_map(|(id, source)| {
                let FileName::Real(path) = &source.file.name else { return None };
                Some((id, sources.iter().find(|source| &source.path == path)?))
            })
            .collect::<HashMap<_, _>>();
        for func in gcx.hir.functions() {
            if func.body.is_none()
                || func.kind == FunctionKind::Modifier
                || !input_sources.contains_key(&func.source)
            {
                continue;
            }
            let mut checker = Checker {
                sources,
                gcx,
                contract: func.contract,
                stack: vec![func.span],
                remaining: MAX_STEPS,
            };
            let initial = State { return_parameters: func.returns.to_vec(), ..State::default() };
            for state in checker.layer(func, 0, initial) {
                if matches!(state.flow, Flow::Next | Flow::Return) {
                    checker.use_value(&checker.return_values(func, &state));
                }
            }
        }
    }
}

struct Checker<'a, 'ast, 'gcx> {
    sources: &'a [ProjectSource<'ast>],
    gcx: Gcx<'gcx>,
    contract: Option<hir::ContractId>,
    stack: Vec<Span>,
    remaining: usize,
}

include!("cheatcode_environment_parts/part1.rs");
include!("cheatcode_environment_parts/part2.rs");
