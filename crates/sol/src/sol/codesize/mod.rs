// Copied from C2 (THIRD_PARTY_NOTICES.md) at 4be7c860532e: crates/lint/src/sol/codesize/mod.rs
// Copyright the C2 contributors.
// SPDX-License-Identifier: MIT OR Apache-2.0
use crate::sol::SolLint;

mod unwrapped_modifier_logic;

register_lints!(
    unwrapped_modifier_logic: (UnwrappedModifierLogic, late, (UNWRAPPED_MODIFIER_LOGIC));
);
