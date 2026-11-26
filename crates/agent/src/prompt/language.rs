// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1's `prompt/file-language.ts`, with `.sol` added.

use std::collections::BTreeSet;
use std::path::Path;

/// R1's `EXT_TO_LANGUAGE`, plus Solidity (Isonomic change).
const EXT_TO_LANGUAGE: &[(&str, &str)] = &[
    ("ts", "typescript"),
    ("tsx", "typescript"),
    ("cts", "typescript"),
    ("mts", "typescript"),
    ("js", "javascript"),
    ("jsx", "javascript"),
    ("cjs", "javascript"),
    ("mjs", "javascript"),
    ("py", "python"),
    ("rb", "ruby"),
    ("php", "php"),
    ("go", "go"),
    ("rs", "rust"),
    ("java", "java"),
    ("kt", "kotlin"),
    ("kts", "kotlin"),
    ("cs", "csharp"),
    ("lua", "lua"),
    ("tf", "terraform"),
    ("sol", "solidity"),
];

/// The canonical language of a path, from its extension.
pub fn language_for_file(file_path: &str) -> Option<&'static str> {
    let ext = Path::new(file_path).extension()?.to_str()?.to_lowercase();
    EXT_TO_LANGUAGE.iter().find(|(e, _)| *e == ext).map(|(_, l)| *l)
}

/// R1's `languagesForBatch`: sorted and deduplicated.
pub fn languages_for_batch<S: AsRef<str>>(file_paths: &[S]) -> Vec<String> {
    let set: BTreeSet<&str> =
        file_paths.iter().filter_map(|p| language_for_file(p.as_ref())).collect();
    set.into_iter().map(str::to_owned).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn language_table() {
        assert_eq!(language_for_file("a/b.TSX"), Some("typescript"));
        assert_eq!(language_for_file("x.d.ts"), Some("typescript"));
        assert_eq!(language_for_file(".ts"), None, "a dot file has no extension");
        assert_eq!(language_for_file("Dockerfile"), None);
        assert_eq!(language_for_file("c/Token.sol"), Some("solidity"));
        assert_eq!(
            languages_for_batch(&["b.py", "a.ts", "c.py", "README"]),
            ["python", "typescript"]
        );
    }
}
