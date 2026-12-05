// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! C5's protocol threat profiles as tech highlights (Isonomic addition,
//! spec 5.10, "Threat profiles"). The text is C5's, one file per protocol
//! type under `prompts/profiles/`, written by `xtask/c5/lenses.py`; the
//! types, their titles and detection live in
//! `isonomic_audit_core::profiles`.
//!
//! The profiles join the Solidity highlight, after the L2 one, in their
//! ranking. They are the lowest-priority blocks of R1's section budget:
//! when the section would go over it, the profiles give way before R1's
//! one-line fallback is used, in [`plans`]' order.

use isonomic_audit_core::profiles::profile;

/// The heading of a profile's first checks, which the short form keeps.
pub const FIRST_CHECKS: &str = "**What to look for first:**";

const FILES: &[(&str, &str)] = &[
    ("lending", include_str!("../../prompts/profiles/lending.md")),
    ("dex", include_str!("../../prompts/profiles/dex.md")),
    ("vault", include_str!("../../prompts/profiles/vault.md")),
    ("stablecoin", include_str!("../../prompts/profiles/stablecoin.md")),
    ("derivatives", include_str!("../../prompts/profiles/derivatives.md")),
    ("liquid-staking", include_str!("../../prompts/profiles/liquid-staking.md")),
    ("bridge", include_str!("../../prompts/profiles/bridge.md")),
    ("governance", include_str!("../../prompts/profiles/governance.md")),
];

/// One protocol type's profile.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ThreatProfile {
    pub name: &'static str,
    pub title: &'static str,
    /// C5's profile: adversaries, attack patterns, invariants, first checks.
    pub full: &'static str,
    /// Its first checks only.
    pub short: &'static str,
}

/// The profile of that name, or `None` for a name C5 has no type for.
pub fn threat_profile(name: &str) -> Option<ThreatProfile> {
    let p = profile(name)?;
    let (name, text) = FILES.iter().find(|(n, _)| *n == name)?;
    let full = text.trim_end();
    let short = &full[full.find(FIRST_CHECKS)?..];
    Some(ThreatProfile { name, title: p.title.as_str(), full, short })
}

/// How a profile goes into the section.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Form {
    Full,
    Short,
    Dropped,
}

/// The forms tried for `n` ranked profiles, in order, until the section
/// fits. First the primary in full: all in full; then each secondary
/// profile shortened to its first checks, last-ranked first; then each
/// secondary dropped, last-ranked first. Then the primary shortened, with
/// every secondary short again, and the secondaries dropped as before.
/// The last plan drops them all, so the section is what it is without
/// profiles.
pub fn plans(n: usize) -> Vec<Vec<Form>> {
    let mut out = Vec::new();
    for primary in [Form::Full, Form::Short] {
        let mut forms = vec![primary; n];
        out.push(forms.clone());
        for form in [Form::Short, Form::Dropped] {
            for i in (1..n).rev() {
                if forms[i] != form {
                    forms[i] = form;
                    out.push(forms.clone());
                }
            }
        }
    }
    out.dedup();
    if n > 0 {
        out.push(vec![Form::Dropped; n]);
    }
    out
}

/// The blocks of the profiles not dropped. The first carries C5's
/// classification line, naming the profiles included.
pub fn render(profiles: &[ThreatProfile], forms: &[Form]) -> Vec<String> {
    let kept: Vec<(&ThreatProfile, Form)> =
        profiles.iter().zip(forms.iter().copied()).filter(|(_, f)| *f != Form::Dropped).collect();
    let titles: Vec<String> = kept.iter().map(|(p, _)| format!("**{}**", p.title)).collect();
    let lead = match titles.split_first() {
        Some((primary, [])) => format!("Protocol classified as: {primary}."),
        Some((primary, rest)) => format!(
            "Protocol classified as: {primary} with {} characteristics. The primary type's \
             threats come first; each secondary type adds its own.",
            rest.join(" and ")
        ),
        None => String::new(),
    };
    kept.iter()
        .enumerate()
        .map(|(i, (p, f))| {
            let text = if *f == Form::Full { p.full } else { p.short };
            let lead = if i == 0 { format!("{lead}\n\n") } else { String::new() };
            format!("### Protocol threat profile: {}\n{lead}{text}", p.title)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use isonomic_audit_core::profiles::known_profiles;

    use super::*;

    #[test]
    fn every_type_has_its_text() {
        assert_eq!(FILES.len(), known_profiles().len());
        for p in known_profiles() {
            let t = threat_profile(&p.name).unwrap_or_else(|| panic!("{}", p.name));
            assert!(t.full.starts_with("**Primary adversaries**"), "{}", p.name);
            assert!(t.short.starts_with(FIRST_CHECKS) && t.full.ends_with(t.short), "{}", p.name);
            assert!(t.short.len() * 2 < t.full.len(), "{}", p.name);
        }
        assert!(threat_profile("nft").is_none());
    }

    #[test]
    fn plans_give_way_secondaries_first() {
        use Form::*;
        assert_eq!(plans(0), [vec![]]);
        assert_eq!(plans(1), [vec![Full], vec![Short], vec![Dropped]]);
        assert_eq!(
            plans(3),
            [
                vec![Full, Full, Full],
                vec![Full, Full, Short],
                vec![Full, Short, Short],
                vec![Full, Short, Dropped],
                vec![Full, Dropped, Dropped],
                vec![Short, Short, Short],
                vec![Short, Short, Dropped],
                vec![Short, Dropped, Dropped],
                vec![Dropped, Dropped, Dropped],
            ]
        );
    }
}
