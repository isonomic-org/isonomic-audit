// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Lenses (spec 5.10, Isonomic addition): a lens is a prompt fragment
//! appended to the investigation prompt for one extra pass over a file.
//! `process` runs the default pass on every file and, on top of it, one
//! pass per lens that applies to the file's tech.
//!
//! The built-in lenses are data: `prompts/lenses/catalog.json` lists each
//! one with the file under `prompts/lenses/` that holds its text, and
//! [`LENS_FILES`] embeds those files.

use std::collections::HashSet;
use std::sync::LazyLock;

use serde::Deserialize;

use super::language::language_for_file;
use crate::js::js_trim;

const CATALOG: &str = include_str!("../../prompts/lenses/catalog.json");

/// The text files the catalog names, by file name.
const LENS_FILES: &[(&str, &str)] = &[];

/// One lens.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lens {
    /// Kebab-case and unique; recorded as `modelConfig.lens`.
    pub name: String,
    /// The heading the fragment goes under.
    pub title: String,
    /// Project tech tags, any of which selects the lens. Empty: any project.
    pub tags: Vec<String>,
    /// File languages (as [`language_for_file`] names them), any of which
    /// selects the lens for a file. Empty: any file.
    pub languages: Vec<String>,
    /// The fragment.
    pub prompt: String,
}

/// A catalog entry: a lens with its text in a file.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LensEntry {
    pub name: String,
    pub title: String,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub languages: Vec<String>,
    pub file: String,
}

impl Lens {
    /// Whether this lens runs on `file_path` in a project with these tags.
    pub fn applies(&self, detected_tags: &[String], file_path: &str) -> bool {
        let tag_ok = self.tags.is_empty() || self.tags.iter().any(|t| detected_tags.contains(t));
        let lang_ok = self.languages.is_empty()
            || language_for_file(file_path).is_some_and(|l| self.languages.iter().any(|x| x == l));
        tag_ok && lang_ok
    }
}

/// Builds a catalog from its JSON and the lens files, checking it.
pub fn load_lenses(catalog: &str, files: &[(&str, &str)]) -> Result<Vec<Lens>, String> {
    let entries: Vec<LensEntry> =
        serde_json::from_str(catalog).map_err(|e| format!("lens catalog: {e}"))?;
    let lenses = entries
        .into_iter()
        .map(|e| {
            let text = files
                .iter()
                .find(|(f, _)| *f == e.file)
                .map(|(_, t)| *t)
                .ok_or_else(|| format!("lens {}: no file {}", e.name, e.file))?;
            Ok(Lens {
                name: e.name,
                title: e.title,
                tags: e.tags,
                languages: e.languages,
                prompt: text.to_owned(),
            })
        })
        .collect::<Result<Vec<Lens>, String>>()?;
    validate_lenses(&lenses)?;
    Ok(lenses)
}

/// Names are unique kebab-case; titles and fragments are not blank.
pub fn validate_lenses(lenses: &[Lens]) -> Result<(), String> {
    let mut seen = HashSet::new();
    for l in lenses {
        let kebab = !l.name.is_empty()
            && l.name.split('-').all(|w| {
                !w.is_empty() && w.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
            });
        if !kebab {
            return Err(format!("lens name {:?} is not kebab-case", l.name));
        }
        if !seen.insert(l.name.as_str()) {
            return Err(format!("lens {} is listed twice", l.name));
        }
        if js_trim(&l.title).is_empty() || js_trim(&l.prompt).is_empty() {
            return Err(format!("lens {} has an empty title or text", l.name));
        }
    }
    Ok(())
}

static BUILTIN: LazyLock<Vec<Lens>> =
    LazyLock::new(|| load_lenses(CATALOG, LENS_FILES).expect("built-in lens catalog"));

/// The built-in lenses, in catalog order.
pub fn builtin_lenses() -> &'static [Lens] {
    &BUILTIN
}

/// The prompt for one lens pass: the pass's investigation prompt with the
/// lens fragment appended under its own heading.
pub fn lens_prompt(base: &str, lens: &Lens) -> String {
    format!("{base}\n\n## Lens: {}\n\n{}", js_trim(&lens.title), js_trim(&lens.prompt))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lens(name: &str) -> Lens {
        Lens {
            name: name.into(),
            title: "T".into(),
            tags: vec![],
            languages: vec![],
            prompt: "p".into(),
        }
    }

    #[test]
    fn builtin_catalog_loads() {
        assert!(validate_lenses(builtin_lenses()).is_ok());
    }

    #[test]
    fn catalog_errors() {
        let one = r#"[{"name":"a","title":"A","file":"a.md"}]"#;
        assert!(load_lenses(one, &[]).unwrap_err().contains("no file a.md"));
        assert_eq!(load_lenses(one, &[("a.md", "text")]).unwrap()[0].prompt, "text");
        assert!(load_lenses(r#"[{"name":"a","title":"A","file":"a.md","x":1}]"#, &[]).is_err());
        let twice =
            r#"[{"name":"a","title":"A","file":"a.md"},{"name":"a","title":"B","file":"a.md"}]"#;
        assert!(load_lenses(twice, &[("a.md", "t")]).unwrap_err().contains("twice"));
        for bad in ["", "A", "a_b", "-a", "a--b", "a b"] {
            assert!(validate_lenses(&[lens(bad)]).is_err(), "{bad:?}");
        }
        let mut blank = lens("a");
        blank.prompt = " \n".into();
        assert!(validate_lenses(&[blank]).is_err());
    }

    #[test]
    fn selection_by_tag_and_language() {
        let mut l = lens("sol-only");
        l.tags = vec!["solidity".into()];
        l.languages = vec!["solidity".into()];
        let sol = vec!["solidity".to_owned()];
        assert!(l.applies(&sol, "contracts/Sale.sol"));
        assert!(!l.applies(&sol, "script/deploy.ts"), "language filters the file");
        assert!(!l.applies(&[], "contracts/Sale.sol"), "tag filters the project");
        assert!(lens("any").applies(&[], "README"));
    }
}
