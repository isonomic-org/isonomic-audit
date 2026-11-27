// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The built-in Ownership provider (Isonomic addition): the checkout's
//! CODEOWNERS file. The first of the usual locations wins; within it the
//! last matching rule wins, and a rule with no owners leaves a path
//! unowned. Users and email owners become contributors, teams become
//! escalation teams (with no manager or on-call), and every owner of the
//! rule is listed as an approver.

use std::path::Path;
use std::sync::Arc;

use async_trait::async_trait;
use isonomic_audit_core::Num;
use isonomic_audit_core::clock::{Clock, iso_from_ms};
use isonomic_audit_core::registry::Ownership;
use isonomic_audit_core::types::{
    EscalationManager, EscalationOncall, OwnershipApprover, OwnershipContributor, OwnershipData,
    OwnershipEscalationTeam,
};
use regex::Regex;

/// Where the file is looked for, in order.
pub const CODEOWNERS_LOCATIONS: [&str; 3] = [".github/CODEOWNERS", "CODEOWNERS", "docs/CODEOWNERS"];

/// Larger files are ignored (the hosted limit is 3 MB).
const MAX_BYTES: u64 = 3 * 1024 * 1024;

#[derive(Clone, Debug)]
pub struct CodeOwnersRule {
    pub pattern: String,
    pub owners: Vec<String>,
    re: Regex,
}

impl CodeOwnersRule {
    pub fn matches(&self, path: &str) -> bool {
        self.re.is_match(path.trim_start_matches('/'))
    }
}

pub struct CodeOwners {
    rules: Vec<CodeOwnersRule>,
    source: Option<String>,
    clock: Arc<dyn Clock>,
}

impl CodeOwners {
    /// Reads the first CODEOWNERS file under `root`. A missing, oversized
    /// or symlinked file gives a provider with no rules.
    pub fn load(root: &Path, clock: Arc<dyn Clock>) -> Self {
        for loc in CODEOWNERS_LOCATIONS {
            let p = root.join(loc);
            let Ok(meta) = std::fs::symlink_metadata(&p) else { continue };
            if !meta.is_file() || meta.len() > MAX_BYTES {
                continue;
            }
            if let Ok(text) = std::fs::read_to_string(&p) {
                return CodeOwners { rules: parse(&text), source: Some(loc.to_owned()), clock };
            }
        }
        CodeOwners { rules: Vec::new(), source: None, clock }
    }

    pub fn from_text(text: &str, clock: Arc<dyn Clock>) -> Self {
        CodeOwners { rules: parse(text), source: Some("CODEOWNERS".to_owned()), clock }
    }

    /// The file that was read, relative to the root.
    pub fn source(&self) -> Option<&str> {
        self.source.as_deref()
    }

    pub fn rules(&self) -> &[CodeOwnersRule] {
        &self.rules
    }

    /// The last rule matching `path`.
    pub fn rule_for(&self, path: &str) -> Option<&CodeOwnersRule> {
        self.rules.iter().rev().find(|r| r.matches(path))
    }

    pub fn ownership_for(&self, path: &str) -> Option<OwnershipData> {
        let rule = self.rule_for(path)?;
        if rule.owners.is_empty() {
            return None;
        }
        let mut data = OwnershipData {
            contributors: Vec::new(),
            escalation_teams: Vec::new(),
            approvers: Vec::new(),
            fetched_at: iso_from_ms(self.clock.now_ms()),
            extra: Default::default(),
        };
        for (i, owner) in rule.owners.iter().enumerate() {
            let kind = owner_type(owner);
            data.approvers.push(OwnershipApprover {
                owner: owner.clone(),
                owner_type: kind.to_owned(),
                pattern: Some(rule.pattern.clone()),
                is_primary: i == 0,
                is_direct: true,
                extra: Default::default(),
            });
            let bare = owner.trim_start_matches('@');
            match kind {
                "team" => data.escalation_teams.push(OwnershipEscalationTeam {
                    name: bare.to_owned(),
                    slug: bare.rsplit('/').next().unwrap_or(bare).to_owned(),
                    source: "CODEOWNERS".to_owned(),
                    escalation_path_id: String::new(),
                    slack_channel_id: None,
                    manager: EscalationManager {
                        email: String::new(),
                        slack_user_id: String::new(),
                        extra: Default::default(),
                    },
                    current_oncall: EscalationOncall {
                        name: String::new(),
                        email: String::new(),
                        slack_user_id: String::new(),
                        github_username: String::new(),
                        extra: Default::default(),
                    },
                    extra: Default::default(),
                }),
                _ => data.contributors.push(OwnershipContributor {
                    email: if kind == "email" { bare.to_owned() } else { String::new() },
                    name: bare.to_owned(),
                    github_username: if kind == "user" { bare.to_owned() } else { String::new() },
                    score: Num::from(1u32),
                    context: format!("CODEOWNERS {}", rule.pattern),
                    last_contrib: String::new(),
                    extra: Default::default(),
                }),
            }
        }
        Some(data)
    }
}

#[async_trait]
impl Ownership for CodeOwners {
    fn name(&self) -> &str {
        "CODEOWNERS"
    }

    async fn fetch_ownership(&self, file_path: &str, _repo: &str) -> Option<OwnershipData> {
        self.ownership_for(file_path)
    }

    fn needs_repo(&self) -> bool {
        false
    }
}

fn owner_type(owner: &str) -> &'static str {
    match owner.strip_prefix('@') {
        Some(rest) if rest.contains('/') => "team",
        Some(_) => "user",
        None => "email",
    }
}

fn parse(text: &str) -> Vec<CodeOwnersRule> {
    let mut rules = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut words = line.split_whitespace();
        let Some(pattern) = words.next() else { continue };
        let owners: Vec<String> = words
            .take_while(|w| !w.starts_with('#'))
            .filter(|w| w.starts_with('@') || w.contains('@'))
            .map(str::to_owned)
            .collect();
        let Some(re) = compile(pattern) else { continue };
        rules.push(CodeOwnersRule { pattern: pattern.to_owned(), owners, re });
    }
    rules
}

/// A gitignore-style pattern as an anchored regex over a root-relative
/// path. A leading or inner `/` anchors to the root; otherwise the
/// pattern matches at any depth. A trailing `/`, or a last segment with no
/// `*`, also matches everything below; `docs/*` does not reach into
/// subdirectories.
fn compile(pattern: &str) -> Option<Regex> {
    let dir_only = pattern.ends_with('/');
    let body = pattern.trim_end_matches('/');
    let anchored = body.contains('/');
    let body = body.trim_start_matches('/');
    if body.is_empty() {
        return None;
    }
    let mut re = String::from(if anchored { "^" } else { "^(?:.*/)?" });
    let chars: Vec<char> = body.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        match chars[i] {
            '*' if chars.get(i + 1) == Some(&'*') => {
                if chars.get(i + 2) == Some(&'/') {
                    re.push_str("(?:.*/)?");
                    i += 3;
                } else {
                    re.push_str(".*");
                    i += 2;
                }
                continue;
            }
            '*' => re.push_str("[^/]*"),
            '?' => re.push_str("[^/]"),
            '\\' if i + 1 < chars.len() => {
                i += 1;
                re.push_str(&regex::escape(&chars[i].to_string()));
            }
            c => re.push_str(&regex::escape(&c.to_string())),
        }
        i += 1;
    }
    let last = body.rsplit('/').next().unwrap_or(body);
    if dir_only {
        re.push_str("/.*");
    } else if !last.contains('*') {
        re.push_str("(?:/.*)?");
    }
    re.push('$');
    Regex::new(&re).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use isonomic_audit_core::clock::FixedClock;

    fn owners(text: &str, path: &str) -> Option<Vec<String>> {
        let c = CodeOwners::from_text(text, Arc::new(FixedClock::new(0)));
        c.rule_for(path).map(|r| r.owners.clone())
    }

    #[test]
    fn hosted_examples() {
        let file = "\
# comment
*       @global-owner1 @global-owner2
*.js    @js-owner #inline comment
*.go docs@example.com
/build/logs/ @doctocat
docs/*  docs@example.com
apps/ @octocat
/docs/ @doctocat
/scripts/ @doctocat @octocat
**/logs @octocat
/apps/github
";
        let o = |p| owners(file, p);
        assert_eq!(o("README.md").unwrap(), ["@global-owner1", "@global-owner2"]);
        assert_eq!(o("src/a.js").unwrap(), ["@js-owner"]);
        assert_eq!(o("main.go").unwrap(), ["docs@example.com"]);
        assert_eq!(o("build/logs/x/y.txt").unwrap(), ["@octocat"]); // **/logs is later
        assert_eq!(o("docs/getting-started.md").unwrap(), ["@doctocat"]);
        assert_eq!(o("apps/web/index.ts").unwrap(), ["@octocat"]);
        assert_eq!(o("x/apps/y.ts").unwrap(), ["@octocat"]);
        assert_eq!(o("scripts/run.sh").unwrap(), ["@doctocat", "@octocat"]);
        assert_eq!(o("deep/a/logs/z").unwrap(), ["@octocat"]);
        // A rule with no owners leaves the path unowned.
        assert!(o("apps/github/x.rb").unwrap().is_empty());
    }

    #[test]
    fn star_segment_does_not_nest() {
        let f = "* @a\ndocs/* @b\n";
        assert_eq!(owners(f, "docs/a.md").unwrap(), ["@b"]);
        assert_eq!(owners(f, "docs/sub/a.md").unwrap(), ["@a"]);
    }

    #[test]
    fn ownership_shape() {
        let c = CodeOwners::from_text(
            "/src/ @org/sec @alice bob@example.com\n",
            Arc::new(FixedClock::new(0)),
        );
        let d = c.ownership_for("src/lib.rs").unwrap();
        assert_eq!(d.approvers.len(), 3);
        assert!(d.approvers[0].is_primary && !d.approvers[1].is_primary);
        assert_eq!(d.approvers[0].owner_type, "team");
        assert_eq!(d.escalation_teams[0].name, "org/sec");
        assert_eq!(d.escalation_teams[0].slug, "sec");
        assert_eq!(d.contributors.len(), 2);
        assert_eq!(d.contributors[0].github_username, "alice");
        assert_eq!(d.contributors[1].email, "bob@example.com");
        assert_eq!(d.fetched_at, "1970-01-01T00:00:00.000Z");
        assert!(c.ownership_for("README.md").is_none());
    }
}
