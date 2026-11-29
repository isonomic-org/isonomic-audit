// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The code-maturity pass's answer (`report --maturity`), checked against
//! C6's categories and rating scale. What can be kept is kept: an entry
//! with an unknown category or rating goes, with a note; a category the
//! answer leaves out is reported missing; text is trimmed and capped. An
//! answer over [`MAX_MATURITY_ANSWER_BYTES`], with no JSON object, or with
//! no usable category at all is refused.

use std::sync::LazyLock;

use crate::js::js_trim;
use crate::prompt::maturity::{
    CATEGORIES, Category, MAX_ITEM_CHARS, MAX_ITEMS, MAX_JUSTIFICATION_CHARS,
    MAX_MATURITY_ANSWER_BYTES, Rating,
};
use regex::Regex;
use serde_json::Value;

/// One category as the answer rated it.
#[derive(Clone, Debug, PartialEq)]
pub struct CategoryRating {
    pub category: Category,
    pub rating: Rating,
    pub justification: String,
    pub evidence: Vec<String>,
    pub gaps: Vec<String>,
}

/// The answer, as kept.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct MaturityAnswer {
    pub summary: String,
    /// In C6's order; only the categories rated.
    pub ratings: Vec<CategoryRating>,
    /// The categories the answer did not rate usably.
    pub unrated: Vec<Category>,
    /// What was dropped or changed, one line each.
    pub notes: Vec<String>,
}

/// `s` trimmed, on one line, at most `max` characters.
fn clip(s: &str, max: usize) -> String {
    let one: String = js_trim(s).split_whitespace().collect::<Vec<_>>().join(" ");
    if one.chars().count() <= max {
        return one;
    }
    let head: String = one.chars().take(max.saturating_sub(1)).collect();
    format!("{}…", head.trim_end())
}

/// A category by its ID or title, ignoring case and punctuation.
fn category(s: &str) -> Option<Category> {
    let key = |t: &str| t.chars().filter(char::is_ascii_alphanumeric).collect::<String>();
    let k = key(&s.to_lowercase());
    CATEGORIES.into_iter().find(|c| {
        let title = key(&c.title.to_lowercase());
        let id = key(c.id);
        k == id || k == title || (k.len() >= 6 && title.starts_with(&k)) || k.starts_with(&id)
    })
}

fn list(v: Option<&Value>, what: &str, id: &str, notes: &mut Vec<String>) -> Vec<String> {
    let items: Vec<String> = match v {
        Some(Value::Array(a)) => a.iter().filter_map(Value::as_str).map(str::to_owned).collect(),
        Some(Value::String(s)) => vec![s.clone()],
        _ => Vec::new(),
    };
    let mut out: Vec<String> =
        items.iter().map(|s| clip(s, MAX_ITEM_CHARS)).filter(|s| !s.is_empty()).collect();
    if out.len() > MAX_ITEMS {
        notes.push(format!("{id}: {} {what} entries, {MAX_ITEMS} kept", out.len()));
        out.truncate(MAX_ITEMS);
    }
    out
}

/// A fence that starts a line, with its body up to a closing fence that
/// starts a line: backticks inside a JSON string do not end it.
static LINE_FENCE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?ms)^[ \t]*```[a-zA-Z]*[ \t]*\n(.*?)\n[ \t]*```[ \t]*$").expect("static regex")
});

/// The JSON value in `text`: the whole text, else the first line-started
/// fence that parses, else from the first `{` to the last `}`.
fn object(text: &str) -> Result<Value, String> {
    if let Ok(v) = serde_json::from_str::<Value>(js_trim(text)) {
        return Ok(v);
    }
    for c in LINE_FENCE.captures_iter(text) {
        if let Ok(v) = serde_json::from_str::<Value>(&c[1]) {
            return Ok(v);
        }
    }
    let (Some(a), Some(b)) = (text.find('{'), text.rfind('}')) else {
        return Err("the answer has no JSON object".to_owned());
    };
    if b < a {
        return Err("the answer has no JSON object".to_owned());
    }
    serde_json::from_str(&text[a..=b]).map_err(|e| format!("the answer is not JSON: {e}"))
}

/// Reads the pass's answer.
pub fn parse_maturity(text: &str) -> Result<MaturityAnswer, String> {
    if text.len() > MAX_MATURITY_ANSWER_BYTES {
        return Err(format!(
            "the answer is {} bytes; at most {MAX_MATURITY_ANSWER_BYTES} are read",
            text.len()
        ));
    }
    let v = object(text)?;
    let entries = match &v {
        Value::Array(a) => a.clone(),
        Value::Object(o) => match o.get("categories") {
            Some(Value::Array(a)) => a.clone(),
            _ => return Err("the answer has no `categories` array".to_owned()),
        },
        _ => return Err("the answer is not a JSON object".to_owned()),
    };
    let mut out = MaturityAnswer {
        summary: clip(
            v.get("summary").and_then(Value::as_str).unwrap_or(""),
            MAX_JUSTIFICATION_CHARS,
        ),
        ..MaturityAnswer::default()
    };
    let mut found: Vec<CategoryRating> = Vec::new();
    for (i, e) in entries.iter().enumerate() {
        let id = e.get("id").or_else(|| e.get("category")).and_then(Value::as_str).unwrap_or("");
        let Some(cat) = category(id) else {
            out.notes.push(format!("entry {}: unknown category {:?}", i + 1, clip(id, 40)));
            continue;
        };
        let raw = e.get("rating").or_else(|| e.get("score"));
        let rating = match raw {
            Some(Value::String(s)) => Rating::parse(s),
            Some(Value::Number(n)) => n.as_u64().and_then(|n| Rating::parse(&n.to_string())),
            _ => None,
        };
        let Some(rating) = rating else {
            out.notes.push(format!("{}: no rating on C6's scale", cat.id));
            continue;
        };
        if found.iter().any(|r| r.category == cat) {
            out.notes.push(format!("{}: rated twice, the first kept", cat.id));
            continue;
        }
        let just = e.get("justification").and_then(Value::as_str).unwrap_or("");
        let evidence = list(e.get("evidence"), "evidence", cat.id, &mut out.notes);
        let gaps = list(e.get("gaps"), "gap", cat.id, &mut out.notes);
        if rating > Rating::Missing && evidence.is_empty() {
            out.notes.push(format!("{}: rated {} with no evidence cited", cat.id, rating.as_str()));
        }
        found.push(CategoryRating {
            category: cat,
            rating,
            justification: clip(just, MAX_JUSTIFICATION_CHARS),
            evidence,
            gaps,
        });
    }
    if found.is_empty() {
        let why =
            if out.notes.is_empty() { "it is empty".to_owned() } else { out.notes.join("; ") };
        return Err(format!("the answer rates no category usably: {why}"));
    }
    for c in CATEGORIES {
        match found.iter().position(|r| r.category == c) {
            Some(i) => out.ratings.push(found.swap_remove(i)),
            None => out.unrated.push(c),
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn categories_match_by_id_or_title() {
        assert_eq!(category("access-controls").unwrap().id, "access-controls");
        assert_eq!(category("Testing & Verification").unwrap().id, "testing");
        assert_eq!(category("TRANSACTION ORDERING RISKS").unwrap().id, "transaction-ordering");
        assert_eq!(category("Low-level manipulation").unwrap().id, "low-level");
        assert_eq!(category("authentication").unwrap().id, "access-controls");
        assert_eq!(category("art"), None, "too short to stand for a title");
        assert_eq!(category("gas"), None);
    }

    #[test]
    fn backticks_inside_json_strings_do_not_break_it() {
        let body = r#"{"categories": [{"id": "testing", "rating": "weak",
            "justification": "run ```make test``` x", "evidence": ["`a` ```b```"]}]}"#;
        let a = parse_maturity(body).unwrap();
        assert_eq!(a.ratings[0].justification, "run ```make test``` x");
        let fenced = format!("Prose with ``` inline.\n\n```json\n{body}\n```\n");
        let a = parse_maturity(&fenced).unwrap();
        assert_eq!(a.ratings[0].evidence, ["`a` ```b```"]);
        // The whole text first: a bare array would not survive the
        // first-brace fallback.
        let array = r#"[{"id": "testing", "rating": "weak", "evidence": ["```x```"]}]"#;
        assert_eq!(parse_maturity(array).unwrap().ratings.len(), 1);
        // Only a fence that starts a line opens one: the inline one here
        // would swallow the real fence, and the brace fallback fails.
        let prose = format!("Use {{braces}} and ```\nthis``` style.\n```json\n{body}\n```\nDone.");
        assert_eq!(parse_maturity(&prose).unwrap().ratings.len(), 1);
        let indented = format!("Answer:\n  ```\n{body}\n  ```");
        assert_eq!(parse_maturity(&indented).unwrap().ratings.len(), 1);
    }

    #[test]
    fn clip_keeps_one_line_and_caps() {
        assert_eq!(clip("  a\n  b ", 10), "a b");
        assert_eq!(clip(&"x".repeat(20), 5), "xxxx…");
    }
}
