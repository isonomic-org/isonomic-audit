// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Supply-chain analysis (spec 5.10, after C6's supply-chain rules): the
//! packages a project locks and the contract libraries it pins, checked
//! for known vulnerabilities, abandoned upstreams and install-time
//! scripts. Offline: it reads the project's lockfiles and advisory data
//! on disk, and fetches nothing. See docs/supply-chain.md.

pub mod advisory;
pub mod analyzer;
mod collect;
pub mod database;
pub mod libraries;
pub mod lockfile;
pub mod snapshot;
