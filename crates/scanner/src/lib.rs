// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Isonomic Audit scanner: finds candidate code with regex matchers and
//! merges the candidates into the record store (port of R1's scanner).

mod chain_tech;
pub mod declarative;
pub mod gate;
pub mod glob;
pub mod jsre;
pub mod matchers;
pub mod rust_crate;
pub mod scan;
pub mod tech;
pub mod util;
pub mod walk;

/// What every matcher module imports.
pub(crate) mod prelude {
    pub use crate::jre;
    #[allow(unused_imports)]
    pub use crate::jre_dyn;
    pub use crate::util::*;
    pub use isonomic_audit_core::CandidateMatch;
    pub use isonomic_audit_core::registry::{Matcher, MatcherGate, NoiseTier};
}
