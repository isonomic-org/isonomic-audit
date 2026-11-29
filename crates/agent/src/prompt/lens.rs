// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Lenses (spec 5.10, Isonomic addition): a lens is a prompt fragment
//! appended to the investigation prompt for one extra pass over a file.
//! `process` runs the default pass on every file and, on top of it, one
//! pass per lens that applies to the file's tech.
//!
//! The built-in lenses are data: each catalog under `prompts/lenses/`
//! lists its lenses with the file that holds each one's text, the files
//! appended after it, and what the lens requires of a file beyond its
//! language ([`super::lens_facts`]); [`LENS_FILES`] embeds the files. The
//! Solidity set is C5's twelve attack lenses with its shared rules
//! (`catalog.json`, `xtask/c5/lenses.py`), then C7's Solidity slugs
//! (`sol-slugs.md`, `xtask/c7/slugs.py`). C6's catalog (`c6/catalog.json`,
//! `xtask/c6/lenses.py`) holds the Rust set (its fifteen review clusters),
//! the two key-material lenses, the token-integration lens and the three
//! whole-contract Solidity lenses: units and decimals, specification
//! compliance (`spec-docs`) and differential review (`changed-contract`).

use std::collections::HashSet;
use std::sync::LazyLock;

use serde::Deserialize;

use super::language::language_for_file;
use super::lens_facts::lens_requirements;
use crate::js::js_trim;

/// The built-in catalogs, in order.
const CATALOGS: &[&str] = &[
    include_str!("../../prompts/lenses/catalog.json"),
    include_str!("../../prompts/lenses/c6/catalog.json"),
];

macro_rules! lens_files {
    ($($name:literal),* $(,)?) => {
        &[$(($name, include_str!(concat!("../../prompts/lenses/", $name)))),*]
    };
}

/// The text files the catalog names, by file name.
const LENS_FILES: &[(&str, &str)] = lens_files![
    "sol-shared-rules.md",
    "sol-slugs.md",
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
    "c6/rs-async-runtime.md",
    "c6/rs-class-abi-mismatch.md",
    "c6/rs-class-adversarial-trait.md",
    "c6/rs-class-arithmetic-overflow.md",
    "c6/rs-class-assertion-reachable.md",
    "c6/rs-class-async-blocking.md",
    "c6/rs-class-atomic-race.md",
    "c6/rs-class-buffer-overflow-unsafe.md",
    "c6/rs-class-bufwriter-unflushed.md",
    "c6/rs-class-cancel-safety.md",
    "c6/rs-class-cargo-lint-config.md",
    "c6/rs-class-closure-ffi.md",
    "c6/rs-class-closure-panic.md",
    "c6/rs-class-collection-key-mutation.md",
    "c6/rs-class-cstring-dangling.md",
    "c6/rs-class-deprecated-api.md",
    "c6/rs-class-destructor-skip.md",
    "c6/rs-class-double-free.md",
    "c6/rs-class-drop-panic.md",
    "c6/rs-class-dyn-trait-ffi.md",
    "c6/rs-class-float-edge.md",
    "c6/rs-class-foreign-drop.md",
    "c6/rs-class-invalid-free.md",
    "c6/rs-class-lossy-from-into.md",
    "c6/rs-class-lossy-str-conversion.md",
    "c6/rs-class-msrv-mismatch.md",
    "c6/rs-class-nondeterminism.md",
    "c6/rs-class-opaque-pointer.md",
    "c6/rs-class-ord-eq-hash.md",
    "c6/rs-class-out-of-bounds-index.md",
    "c6/rs-class-packed-field-ref.md",
    "c6/rs-class-panic-unwind-unsafe.md",
    "c6/rs-class-path-traversal-join.md",
    "c6/rs-class-pointer-exposure.md",
    "c6/rs-class-raw-fd-lifecycle.md",
    "c6/rs-class-recursive-deserialize-stack-overflow.md",
    "c6/rs-class-recursive-drop-stack-overflow.md",
    "c6/rs-class-recursive-format-stack-overflow.md",
    "c6/rs-class-refcell-borrow-panic.md",
    "c6/rs-class-repr-c-padding.md",
    "c6/rs-class-resource-exhaustion.md",
    "c6/rs-class-result-discarded.md",
    "c6/rs-class-select-bias.md",
    "c6/rs-class-send-sync-bounds.md",
    "c6/rs-class-serialize-struct-mismatch.md",
    "c6/rs-class-shared-memory-race.md",
    "c6/rs-class-static-mut-race.md",
    "c6/rs-class-str-slice-boundary.md",
    "c6/rs-class-string-comparison.md",
    "c6/rs-class-toctou.md",
    "c6/rs-class-uninitialized-read.md",
    "c6/rs-class-union-ub.md",
    "c6/rs-class-unsafe-sync-impl.md",
    "c6/rs-class-unwrap-on-untrusted.md",
    "c6/rs-class-use-after-free.md",
    "c6/rs-class-vec-set-len-uninit.md",
    "c6/rs-concurrency-data-race.md",
    "c6/rs-concurrency-locking.md",
    "c6/rs-constant-time.md",
    "c6/rs-error-handling.md",
    "c6/rs-ffi-cross-language.md",
    "c6/rs-info-disclosure.md",
    "c6/rs-input-os-safety.md",
    "c6/rs-layout-safety.md",
    "c6/rs-logic-correctness.md",
    "c6/rs-memory-safety.md",
    "c6/rs-panic-dos.md",
    "c6/rs-recursion-dos.md",
    "c6/rs-resource-handling.md",
    "c6/rs-shared-rules.md",
    "c6/rs-static-hygiene.md",
    "c6/rs-unsafe-boundary.md",
    "c6/rs-zeroization-apis.md",
    "c6/rs-zeroization-types.md",
    "c6/rs-zeroization.md",
    "c6/sol-token-integration.md",
    "c6/sol-units-decimals.md",
    "c6/sol-units-decimals-patterns.md",
    "c6/sol-spec-compliance.md",
    "c6/sol-differential-review.md",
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
    /// What the file must also have, all of it ([`super::lens_facts`]).
    pub requires: Vec<String>,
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
    /// What the file must also have ([`super::lens_facts`]).
    #[serde(default)]
    pub requires: Vec<String>,
}

impl Lens {
    /// Whether this lens runs on `file_path` in a project with these tags.
    pub fn applies(&self, detected_tags: &[String], file_path: &str) -> bool {
        let tag_ok = self.tags.is_empty() || self.tags.iter().any(|t| detected_tags.contains(t));
        let lang_ok = self.languages.is_empty()
            || language_for_file(file_path).is_some_and(|l| self.languages.iter().any(|x| x == l));
        tag_ok && lang_ok
    }

    /// Whether a file that [`Lens::applies`] to has everything the lens
    /// requires, by `has`.
    pub fn requirements_met(&self, has: impl Fn(&str) -> bool) -> bool {
        self.requires.iter().all(|r| has(r))
    }
}

/// Builds a catalog from its JSON and the lens files, checking it.
pub fn load_lenses(catalog: &str, files: &[(&str, &str)]) -> Result<Vec<Lens>, String> {
    load_catalogs(&[catalog], files)
}

/// Builds one lens list from several catalogs, in order, checking it.
pub fn load_catalogs(catalogs: &[&str], files: &[(&str, &str)]) -> Result<Vec<Lens>, String> {
    let mut entries = Vec::new();
    for catalog in catalogs {
        let more: Vec<LensEntry> =
            serde_json::from_str(catalog).map_err(|e| format!("lens catalog: {e}"))?;
        entries.extend(more);
    }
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
            Ok(Lens {
                name: e.name,
                title: e.title,
                tags: e.tags,
                languages: e.languages,
                requires: e.requires,
                prompt,
            })
        })
        .collect::<Result<Vec<Lens>, String>>()?;
    validate_lenses(&lenses)?;
    Ok(lenses)
}

/// Names are unique kebab-case; titles and fragments are not blank; every
/// requirement is one [`lens_requirements`] knows.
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
        if let Some(r) = l.requires.iter().find(|r| !lens_requirements().any(|k| k == r.as_str())) {
            return Err(format!(
                "lens {} requires {r:?}, which is not a known requirement",
                l.name
            ));
        }
    }
    Ok(())
}

static BUILTIN: LazyLock<Vec<Lens>> =
    LazyLock::new(|| load_catalogs(CATALOGS, LENS_FILES).expect("built-in lens catalog"));

/// The built-in lenses, in catalog order.
pub fn builtin_lenses() -> &'static [Lens] {
    &BUILTIN
}

/// The prompt for one lens pass: the pass's investigation prompt with the
/// lens fragment appended under its own heading, and nothing attached
/// ([`super::lens_prompt_with`]).
pub fn lens_prompt(base: &str, lens: &Lens) -> String {
    super::lens_prompt_with(base, lens, &Default::default())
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
            requires: vec![],
            prompt: "p".into(),
        }
    }

    #[test]
    fn builtin_catalog_loads() {
        assert!(validate_lenses(builtin_lenses()).is_ok());
    }

    fn names(from: usize, to: usize) -> Vec<&'static str> {
        builtin_lenses()[from..to].iter().map(|l| l.name.as_str()).collect()
    }

    /// C5's twelve attack lenses, in the spec's order, each Solidity-only
    /// and carrying the shared rules.
    #[test]
    fn builtin_solidity_set() {
        assert_eq!(builtin_lenses().len(), 33);
        let sol = names(0, 12);
        assert_eq!((sol[0], sol[11]), ("sol-execution-trace", "sol-invariant"));
        let tags = vec!["solidity".to_owned()];
        for l in &builtin_lenses()[..12] {
            assert!(
                l.applies(&tags, "src/Sale.sol") && !l.applies(&tags, "src/app.ts"),
                "{}",
                l.name
            );
            assert!(l.requires.is_empty(), "{}", l.name);
            assert!(l.prompt.contains("#### Cross-contract patterns"), "{}", l.name);
            assert!(!l.prompt.contains("\n# ") && !l.prompt.contains("\n## "), "{}", l.name);
        }
    }

    /// C6's fifteen review clusters, in its manifest's order, then the two
    /// key-material lenses: Rust files of `rust-chain` crates only, each
    /// carrying the Rust shared rules; the gated clusters also require the
    /// crate's capability. Then the token-integration lens.
    #[test]
    fn builtin_rust_and_token_sets() {
        let rs = names(12, 29);
        assert_eq!(rs.len(), 17);
        assert_eq!((rs[0], rs[14]), ("rs-unsafe-boundary", "rs-info-disclosure"));
        assert_eq!((rs[15], rs[16]), ("rs-zeroization", "rs-constant-time"));
        let tags = vec!["rust-chain".to_owned()];
        for l in &builtin_lenses()[12..29] {
            assert!(
                l.applies(&tags, "src/keys.rs") && !l.applies(&tags, "src/Sale.sol"),
                "{}",
                l.name
            );
            assert!(!l.applies(&["rust".to_owned()], "src/keys.rs"), "{}", l.name);
            assert_eq!(l.requires[0], "rust-chain-crate", "{}", l.name);
            assert!(l.prompt.ends_with("revalidation decides."), "{}", l.name);
            assert!(!l.prompt.contains("\n# ") && !l.prompt.contains("\n## "), "{}", l.name);
        }
        let gated: Vec<(&str, &[String])> = builtin_lenses()[12..27]
            .iter()
            .filter(|l| l.requires.len() > 1)
            .map(|l| (l.name.as_str(), &l.requires[1..]))
            .collect();
        let want: Vec<(&str, Vec<String>)> = [
            ("rs-memory-safety", "has-unsafe"),
            ("rs-concurrency-locking", "has-concurrency"),
            ("rs-concurrency-data-race", "has-concurrency"),
            ("rs-ffi-cross-language", "has-ffi"),
            ("rs-layout-safety", "has-packed-repr"),
            ("rs-async-runtime", "has-async"),
            ("rs-input-os-safety", "has-fs-io"),
        ]
        .into_iter()
        .map(|(n, r)| (n, vec![r.to_owned()]))
        .collect();
        let got: Vec<(&str, Vec<String>)> =
            gated.into_iter().map(|(n, r)| (n, r.to_vec())).collect();
        assert_eq!(got, want);
        let token = &builtin_lenses()[29];
        assert_eq!(token.name, "sol-token-integration");
        assert_eq!(token.requires, ["external-erc20-call"]);
        assert!(token.applies(&["solidity".to_owned()], "src/Sale.sol"));
        assert!(token.prompt.contains("#### Cross-contract patterns"), "C5's shared rules follow");
        assert!(!token.requirements_met(|_| false) && token.requirements_met(|_| true));
    }

    /// The whole-contract Solidity lenses from C6: units and decimals on
    /// every Solidity file, specification compliance only with spec
    /// documents, differential review only on a diff's changed contracts.
    #[test]
    fn builtin_whole_contract_set() {
        let got: Vec<(&str, &[String])> =
            builtin_lenses()[30..].iter().map(|l| (l.name.as_str(), &l.requires[..])).collect();
        let want: [(&str, &[&str]); 3] = [
            ("sol-units-decimals", &[]),
            ("sol-spec-compliance", &["spec-docs"]),
            ("sol-differential-review", &["changed-contract"]),
        ];
        assert_eq!(got.len(), 3);
        for ((n, r), (wn, wr)) in got.iter().zip(want) {
            assert_eq!((*n, r.to_vec()), (wn, wr.iter().map(|s| (*s).to_owned()).collect()));
        }
        for l in &builtin_lenses()[30..] {
            assert!(l.applies(&["solidity".to_owned()], "src/Sale.sol"), "{}", l.name);
            assert!(!l.applies(&["solidity".to_owned()], "src/app.ts"), "{}", l.name);
            assert!(l.prompt.contains("#### Cross-contract patterns"), "{}", l.name);
            assert!(!l.prompt.contains("\n# ") && !l.prompt.contains("\n## "), "{}", l.name);
        }
        assert!(builtin_lenses()[30].prompt.contains("##### Pattern 1: Unit Mismatch"));
    }

    /// Every embedded file is used by some catalog.
    #[test]
    fn every_file_is_used() {
        let mut entries: Vec<LensEntry> = Vec::new();
        for c in CATALOGS {
            entries.extend(serde_json::from_str::<Vec<LensEntry>>(c).unwrap());
        }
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
        let mut unknown = lens("a");
        unknown.requires = vec!["has-magic".into()];
        assert!(validate_lenses(&[unknown]).unwrap_err().contains("has-magic"));
        let req = r#"[{"name":"a","title":"A","file":"a.md","requires":["has-unsafe"]}]"#;
        assert_eq!(load_lenses(req, &[("a.md", "t")]).unwrap()[0].requires, ["has-unsafe"]);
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
