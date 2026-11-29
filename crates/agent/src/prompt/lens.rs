// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Lenses (spec 5.10, Isonomic addition): a lens is a prompt fragment
//! appended to the investigation prompt for one extra pass over a file.
//! `process` runs the default pass on every file and, on top of it, one
//! pass per lens that applies to the file's tech.
//!
//! The built-in lenses are data: `prompts/lenses/catalog.json` lists each
//! one with the file under `prompts/lenses/` that holds its text and the
//! shared files appended after it, and [`LENS_FILES`] embeds those files.
//! The Solidity set is C5's twelve attack lenses with its shared rules
//! (`xtask/c5/lenses.py`).

use std::collections::HashSet;
use std::sync::LazyLock;

use serde::Deserialize;

use super::language::language_for_file;
use crate::js::js_trim;

const CATALOG: &str = include_str!("../../prompts/lenses/catalog.json");

macro_rules! lens_files {
    ($($name:literal),* $(,)?) => {
        &[$(($name, include_str!(concat!("../../prompts/lenses/", $name)))),*]
    };
}

/// The text files the catalog names, by file name.
const LENS_FILES: &[(&str, &str)] = lens_files![
    "sol-shared-rules.md",
    "sol-execution-trace.md",
    "sol-flow-gap.md",
    "sol-economic-security.md",
    "sol-trust-gap.md",
    "sol-boundary.md",
    "sol-first-principles.md",
    "sol-asymmetry.md",
    "sol-periphery.md",
    "sol-math-precision.md",
    "sol-numerical-gap.md",
    "sol-access-control.md",
    "sol-invariant.md",
];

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
    /// Files appended after the lens's own text, in order, each after a
    /// blank line: rules several lenses share.
    #[serde(default)]
    pub shared: Vec<String>,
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
            let text = |file: &str| {
                files
                    .iter()
                    .find(|(f, _)| *f == file)
                    .map(|(_, t)| js_trim(t))
                    .ok_or_else(|| format!("lens {}: no file {file}", e.name))
            };
            let mut prompt = text(&e.file)?.to_owned();
            for shared in &e.shared {
                prompt.push_str("\n\n");
                prompt.push_str(text(shared)?);
            }
            Ok(Lens { name: e.name, title: e.title, tags: e.tags, languages: e.languages, prompt })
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

    /// C5's twelve attack lenses, in the spec's order, each Solidity-only
    /// and carrying the shared rules; every embedded file is used.
    #[test]
    fn builtin_solidity_set() {
        let names: Vec<&str> = builtin_lenses().iter().map(|l| l.name.as_str()).collect();
        assert_eq!(names.len(), 12);
        assert_eq!(names[0], "sol-execution-trace");
        assert_eq!(names[11], "sol-invariant");
        let sol = vec!["solidity".to_owned()];
        for l in builtin_lenses() {
            assert!(
                l.applies(&sol, "src/Sale.sol") && !l.applies(&sol, "src/app.ts"),
                "{}",
                l.name
            );
            assert!(l.prompt.contains("#### Cross-contract patterns"), "{}", l.name);
            assert!(!l.prompt.contains("\n# ") && !l.prompt.contains("\n## "), "{}", l.name);
        }
        let entries: Vec<LensEntry> = serde_json::from_str(CATALOG).unwrap();
        for (file, _) in LENS_FILES {
            assert!(
                entries.iter().any(|e| e.file == *file || e.shared.iter().any(|s| s == file)),
                "{file} is embedded but unused"
            );
        }
    }

    #[test]
    fn catalog_errors() {
        let one = r#"[{"name":"a","title":"A","file":"a.md"}]"#;
        assert!(load_lenses(one, &[]).unwrap_err().contains("no file a.md"));
        assert_eq!(load_lenses(one, &[("a.md", "text")]).unwrap()[0].prompt, "text");
        let shared = r#"[{"name":"a","title":"A","file":"a.md","shared":["s.md"]}]"#;
        let both = [("a.md", "text\n"), ("s.md", "\nrules\n")];
        assert_eq!(load_lenses(shared, &both).unwrap()[0].prompt, "text\n\nrules");
        assert!(load_lenses(shared, &both[..1]).unwrap_err().contains("no file s.md"));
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
