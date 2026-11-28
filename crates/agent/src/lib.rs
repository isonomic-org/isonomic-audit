// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The investigating agent (spec section 5.4). It has no tool that writes,
//! executes project code or reaches the network: every tool in [`tools`]
//! reads, is jailed to the project root and returns a size-capped result.

pub mod investigator;
pub mod js;
pub mod parse;
pub mod prompt;
pub mod reconcile;
pub mod revalidate;
pub mod tools;
pub mod triage;
