// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! R1's `summarizeOwners`, `makeGithubLink` and `buildDescription`.

use isonomic_audit_core::Num;
use isonomic_audit_core::types::{Committer, FileRecord, Finding};
use serde_json::{Map, Value, json};

use super::confidence;

#[derive(Clone, Debug, Default)]
pub struct OwnerSummary {
    pub assignee: Option<String>,
    pub assignee_source: Option<&'static str>,
    /// (name, slug)
    pub teams: Vec<(String, String)>,
    /// (name, email, slack_user_id, github_username)
    pub oncall: Vec<(String, String, String, String)>,
    /// (email, slack_user_id)
    pub managers: Vec<(String, String)>,
    /// (name, email, github_username, score)
    pub contributors: Vec<(String, String, String, Num)>,
    pub recent_committers: Vec<Committer>,
}

impl OwnerSummary {
    pub fn has_owner(&self) -> bool {
        self.assignee.is_some() || !self.teams.is_empty() || !self.oncall.is_empty()
    }

    pub fn to_json(&self) -> Value {
        let mut m = Map::new();
        if let Some(a) = &self.assignee {
            m.insert("assignee".into(), json!(a));
        }
        if let Some(s) = self.assignee_source {
            m.insert("assigneeSource".into(), json!(s));
        }
        m.insert(
            "teams".into(),
            self.teams.iter().map(|(n, s)| json!({"name": n, "slug": s})).collect(),
        );
        m.insert(
            "oncall".into(),
            self.oncall
                .iter()
                .map(|(n, e, s, g)| {
                    json!({"name": n, "email": e, "slack_user_id": s, "github_username": g})
                })
                .collect(),
        );
        m.insert(
            "managers".into(),
            self.managers.iter().map(|(e, s)| json!({"email": e, "slack_user_id": s})).collect(),
        );
        m.insert(
            "contributors".into(),
            self.contributors
                .iter()
                .map(
                    |(n, e, g, s)| json!({"name": n, "email": e, "github_username": g, "score": s}),
                )
                .collect(),
        );
        m.insert("recentCommitters".into(), json!(self.recent_committers));
        Value::Object(m)
    }
}

pub fn summarize_owners(record: &FileRecord) -> OwnerSummary {
    let own = record.git_info.as_ref().and_then(|g| g.ownership.as_ref());
    let teams_src = own.map(|o| o.escalation_teams.as_slice()).unwrap_or(&[]);
    let teams = teams_src.iter().map(|t| (t.name.clone(), t.slug.clone())).collect();
    let oncall: Vec<_> = teams_src
        .iter()
        .map(|t| &t.current_oncall)
        .filter(|o| !o.email.is_empty())
        .map(|o| {
            (o.name.clone(), o.email.clone(), o.slack_user_id.clone(), o.github_username.clone())
        })
        .collect();
    let managers: Vec<_> = teams_src
        .iter()
        .map(|t| &t.manager)
        .filter(|m| !m.email.is_empty())
        .map(|m| (m.email.clone(), m.slack_user_id.clone()))
        .collect();
    let contributors: Vec<_> = own
        .map(|o| o.contributors.as_slice())
        .unwrap_or(&[])
        .iter()
        .take(5)
        .map(|c| (c.name.clone(), c.email.clone(), c.github_username.clone(), c.score))
        .collect();
    let recent: Vec<Committer> = record
        .git_info
        .as_ref()
        .map(|g| g.recent_committers.iter().take(5).cloned().collect())
        .unwrap_or_default();
    let (assignee, source) = if let Some(o) = oncall.first() {
        (Some(o.1.clone()), Some("oncall"))
    } else if let Some(m) = managers.first() {
        (Some(m.0.clone()), Some("manager"))
    } else if let Some(c) = contributors.first().filter(|c| !c.1.is_empty()) {
        (Some(c.1.clone()), Some("top-contributor"))
    } else if let Some(c) = recent.first().filter(|c| !c.email.is_empty()) {
        (Some(c.email.clone()), Some("last-committer"))
    } else {
        (None, None)
    };
    OwnerSummary {
        assignee,
        assignee_source: source,
        teams,
        oncall,
        managers,
        contributors,
        recent_committers: recent,
    }
}

/// R1's `makeGithubLink` over `project.json`'s `githubUrl`.
pub fn github_link(repo_url: Option<&str>, file_path: &str, lines: &[String]) -> Option<String> {
    let url = repo_url?;
    let trimmed = url.trim_end_matches('/');
    let base = match trimmed.rfind("/blob/") {
        Some(i) if !trimmed[i + 6..].contains('/') => &trimmed[..i],
        _ => trimmed,
    };
    let branch = url
        .find("/blob/")
        .map(|i| &url[i + 6..])
        .map(|rest| rest.split('/').next().unwrap_or(""))
        .filter(|b| !b.is_empty())
        .unwrap_or("main");
    let first = lines.first().map_or("undefined", String::as_str);
    let last = lines.last().map_or("undefined", String::as_str);
    let anchor = if first == last { format!("#L{first}") } else { format!("#L{first}-L{last}") };
    Some(format!("{base}/blob/{branch}/{file_path}{anchor}"))
}

/// JavaScript's `toFixed(2)` for the scores R1 prints.
fn fixed2(v: f64) -> String {
    format!("{v:.2}")
}

pub fn build_description(
    f: &Finding,
    record: &FileRecord,
    project_id: &str,
    owners: &OwnerSummary,
    github_url: Option<&str>,
) -> String {
    let lines: Vec<String> = f.line_numbers.iter().map(ToString::to_string).collect();
    let lines = lines.join(", ");
    let head = match github_url {
        Some(u) => format!("**File:** [`{}`]({u}) (lines {lines})", record.file_path),
        None => format!("**File:** `{}` (lines {lines})", record.file_path),
    };
    let mut p: Vec<String> = vec![
        head,
        format!("**Project:** {project_id}"),
        format!(
            "**Severity:** {}  •  **Confidence:** {}  •  **Slug:** `{}`",
            f.severity.as_str(),
            confidence(f),
            f.vuln_slug
        ),
    ];
    if owners.has_owner() {
        p.extend(["".into(), "## Owners".into()]);
        if let Some(a) = &owners.assignee {
            p.push(String::new());
            p.push(format!(
                "**Suggested assignee:** `{a}` _(via {})_",
                owners.assignee_source.unwrap_or("")
            ));
        }
        if !owners.teams.is_empty() {
            p.extend(["".into(), "**Teams:**".into()]);
            p.extend(owners.teams.iter().take(3).map(|(n, s)| format!("- {n} (`{s}`)")));
        }
        if !owners.oncall.is_empty() {
            p.extend(["".into(), "**Current on-call:**".into()]);
            p.extend(owners.oncall.iter().take(3).map(|(n, e, _, g)| {
                let gh = if g.is_empty() {
                    String::new()
                } else {
                    format!(" • [@{g}](https://github.com/{g})")
                };
                format!("- {n} <{e}>{gh}")
            }));
        }
        if !owners.managers.is_empty() {
            p.extend(["".into(), "**Managers:**".into()]);
            p.extend(owners.managers.iter().take(3).map(|(e, _)| format!("- <{e}>")));
        }
    }
    p.extend([
        "".into(),
        "## Finding".into(),
        "".into(),
        f.description.clone(),
        "".into(),
        "## Recommendation".into(),
        "".into(),
        f.recommendation.clone(),
    ]);
    if let Some(r) = &f.revalidation {
        p.extend([
            "".into(),
            "## Revalidation".into(),
            "".into(),
            format!("**Verdict:** {}", r.verdict.as_str()),
            "".into(),
            r.reasoning.clone(),
        ]);
    }
    if !owners.contributors.is_empty() {
        p.extend(["".into(), "## Top contributors".into(), "".into()]);
        p.extend(
            owners
                .contributors
                .iter()
                .map(|(n, e, _, s)| format!("- {n} <{e}> (score: {})", fixed2(s.get()))),
        );
    }
    if !owners.recent_committers.is_empty() {
        p.extend(["".into(), "## Recent committers (`git log`)".into(), "".into()]);
        p.extend(owners.recent_committers.iter().map(|c| {
            let day: String = c.date.chars().take(10).collect();
            format!("- {} <{}> ({day})", c.name, c.email)
        }));
    }
    p.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn links() {
        let l = |u, ls: &[&str]| {
            github_link(Some(u), "src/a.ts", &ls.iter().map(|s| s.to_string()).collect::<Vec<_>>())
        };
        assert_eq!(
            l("https://github.com/o/r", &["3", "8"]).unwrap(),
            "https://github.com/o/r/blob/main/src/a.ts#L3-L8"
        );
        assert_eq!(
            l("https://github.com/o/r/blob/dev/", &["4"]).unwrap(),
            "https://github.com/o/r/blob/dev/src/a.ts#L4"
        );
        assert!(github_link(None, "a", &[]).is_none());
    }
}
