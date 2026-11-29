// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The chains a project's `foundry.toml` names (Isonomic addition, spec
//! 5.10, "L2 highlights"), for when `audit.toml` has no `[sol] chains`.
//!
//! Read: the `foundry.toml` of the scan root and of each project a
//! contract belongs to (the nearest directory above it with one, as for
//! linting; never one under a library directory), at most
//! [`MAX_FOUNDRY_FILES`], each through the same jail and size cap as the
//! rest of the project config. A file that cannot be read or parsed names
//! nothing. In each, only these keys:
//!
//! - the key names of `[rpc_endpoints]` and of `[etherscan]`, at the top
//!   and in each `[profile.*]`, matched word by word against the aliases
//!   in `crates/core/data/l2-chains.json` (`<alias>_testnet` and
//!   `<alias>Testnet` name that chain; any alias word counts, so a key
//!   that holds one for another reason names the chain too);
//! - `chain` in each `[etherscan]` entry, and `chain_id` and `chain` in
//!   each `[profile.*]`: a chain ID, or a name matched the same way.
//!
//! At most [`MAX_DIRS`] directories of Solidity files are looked up.
//!
//! Values are never followed: an endpoint URL or an environment variable
//! says nothing here.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use isonomic_audit_core::chains::{chain_for_id, chains_for_key};
use toml::{Table, Value};

use crate::project::{project_root, read_config};

/// The most `foundry.toml` files read for one run.
pub const MAX_FOUNDRY_FILES: usize = 32;

/// The most directories of Solidity files looked up for their project, in
/// path order; each lookup reads the project config of every directory
/// above it that has one.
pub const MAX_DIRS: usize = 256;

/// The chain names the project's `foundry.toml` files name, sorted, for
/// `sol_files`, the root-relative Solidity files of the run.
pub fn foundry_chains<S: AsRef<str>>(root: &Path, sol_files: &[S]) -> Vec<String> {
    let mut dirs: Vec<PathBuf> = vec![root.to_owned()];
    let parents: BTreeSet<&Path> =
        sol_files.iter().filter_map(|f| Path::new(f.as_ref()).parent()).collect();
    for parent in parents.into_iter().take(MAX_DIRS) {
        if dirs.len() >= MAX_FOUNDRY_FILES {
            break;
        }
        // Every file of a directory belongs to the same project.
        if let Some(dir) = project_root(root, &parent.join("_.sol"))
            && !dirs.contains(&dir)
            && dir.join("foundry.toml").is_file()
        {
            dirs.push(dir);
        }
    }
    let mut names = BTreeSet::new();
    for dir in dirs {
        let Some(table) = read_config(root, &dir.join("foundry.toml"))
            .and_then(|text| text.parse::<Table>().ok())
        else {
            continue;
        };
        named(&table, &mut names);
    }
    names.into_iter().map(str::to_owned).collect()
}

fn named(table: &Table, out: &mut BTreeSet<&'static str>) {
    endpoints(table, out);
    let profiles = table.get("profile").and_then(Value::as_table).into_iter().flatten();
    for (_, profile) in profiles {
        let Some(profile) = profile.as_table() else { continue };
        value(profile.get("chain_id"), out);
        value(profile.get("chain"), out);
        endpoints(profile, out);
    }
}

/// `rpc_endpoints` and `etherscan`, at the top or in a profile.
fn endpoints(table: &Table, out: &mut BTreeSet<&'static str>) {
    let tables = |key: &str| table.get(key).and_then(Value::as_table).into_iter().flatten();
    for (key, _) in tables("rpc_endpoints") {
        out.extend(chains_for_key(key));
    }
    for (key, entry) in tables("etherscan") {
        out.extend(chains_for_key(key));
        value(entry.get("chain"), out);
    }
}

/// A chain ID, as a number or a string of digits, or a chain name.
fn value(v: Option<&Value>, out: &mut BTreeSet<&'static str>) {
    match v {
        Some(Value::Integer(id)) => out.extend(u64::try_from(*id).ok().and_then(chain_for_id)),
        Some(Value::String(s)) => match s.parse::<u64>() {
            Ok(id) => out.extend(chain_for_id(id)),
            Err(_) => out.extend(chains_for_key(s)),
        },
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use std::fs;

    use isonomic_audit_core::chains::{Chain, known_chains};

    use super::*;

    fn write(root: &Path, rel: &str, text: &str) {
        let path = root.join(rel);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    }

    /// An L2 with an alias and a chain ID, and another, from the table.
    fn l2s() -> (&'static Chain, &'static Chain) {
        let mut it = known_chains().iter().filter(|c| c.l2 && !c.aliases.is_empty());
        (it.next().unwrap(), it.next().unwrap())
    }

    fn detect(root: &Path, files: &[&str]) -> Vec<String> {
        foundry_chains(root, files)
    }

    #[test]
    fn reads_rpc_and_explorer_keys() {
        let (a, b) = l2s();
        let d = tempfile::tempdir().unwrap();
        let text = format!(
            "[rpc_endpoints]\n{}_testnet = \"${{RPC}}\"\nlocal = \"http://{}.example\"\n\
             [etherscan]\n{}-one = {{ key = \"k\" }}\n",
            a.aliases[0], b.aliases[0], a.aliases[0]
        );
        write(d.path(), "foundry.toml", &text);
        assert_eq!(detect(d.path(), &["src/A.sol"]), [a.name.as_str()], "keys only, not values");
        let text = format!("[etherscan]\nx = {{ key = \"k\", chain = {} }}\n", b.chain_ids[0]);
        write(d.path(), "foundry.toml", &text);
        assert_eq!(detect(d.path(), &[] as &[&str]), [b.name.as_str()]);
        let text = format!("[etherscan]\nx = {{ key = \"k\", chain = \"{}\" }}\n", b.aliases[0]);
        write(d.path(), "foundry.toml", &text);
        assert_eq!(detect(d.path(), &[] as &[&str]), [b.name.as_str()]);
    }

    #[test]
    fn reads_profile_tables_and_camel_case_keys() {
        let (a, b) = l2s();
        let d = tempfile::tempdir().unwrap();
        let camel = |w: &str| {
            let mut c = w.chars();
            c.next().unwrap().to_ascii_uppercase().to_string() + c.as_str()
        };
        let text = format!(
            "[profile.ci.rpc_endpoints]\n{}Testnet = \"x\"\n\
             [profile.default.etherscan]\nlocalOne = {{ key = \"k\", chain = \"{}\" }}\n",
            a.aliases[0],
            camel(&b.aliases[0])
        );
        write(d.path(), "foundry.toml", &text);
        let mut want = vec![a.name.clone(), b.name.clone()];
        want.sort();
        assert_eq!(detect(d.path(), &[] as &[&str]), want);
    }

    #[test]
    fn reads_profile_chain_ids() {
        let (a, b) = l2s();
        let d = tempfile::tempdir().unwrap();
        let text = format!(
            "[profile.default]\nchain_id = {}\n[profile.ci]\nchain = \"{}\"\n",
            a.chain_ids[0], b.chain_ids[0]
        );
        write(d.path(), "foundry.toml", &text);
        let mut want = vec![a.name.clone(), b.name.clone()];
        want.sort();
        assert_eq!(detect(d.path(), &[] as &[&str]), want);
        write(d.path(), "foundry.toml", "[profile.default]\nchain_id = -1\nchain = 0\n");
        assert!(detect(d.path(), &[] as &[&str]).is_empty());
    }

    #[test]
    fn nested_projects_but_not_libraries() {
        let (a, b) = l2s();
        let d = tempfile::tempdir().unwrap();
        let rpc = |c: &Chain| format!("[rpc_endpoints]\n{} = \"x\"\n", c.aliases[0]);
        write(d.path(), "contracts/foundry.toml", &rpc(a));
        write(d.path(), "contracts/lib/dep/foundry.toml", &rpc(b));
        let files = ["contracts/src/A.sol", "contracts/lib/dep/src/B.sol"];
        assert_eq!(detect(d.path(), &files), [a.name.as_str()]);
        assert!(detect(d.path(), &["other/C.sol"]).is_empty(), "no project for that file");
    }

    #[test]
    fn unreadable_or_unparsable_names_nothing() {
        let (a, _) = l2s();
        let d = tempfile::tempdir().unwrap();
        let good = format!("[rpc_endpoints]\n{} = \"x\"\n", a.aliases[0]);
        write(d.path(), "foundry.toml", &format!("{good}[[[broken"));
        assert!(detect(d.path(), &[] as &[&str]).is_empty(), "a parse failure detects nothing");
        let big = format!("{good}# {}\n", "x".repeat(1024 * 1024));
        write(d.path(), "foundry.toml", &big);
        assert!(detect(d.path(), &[] as &[&str]).is_empty(), "over the size cap");
        write(d.path(), "foundry.toml", "[rpc_endpoints]\nnowhere = \"x\"\n");
        assert!(detect(d.path(), &[] as &[&str]).is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn a_link_out_of_the_root_is_not_read() {
        let (a, _) = l2s();
        let d = tempfile::tempdir().unwrap();
        let (repo, outside) = (d.path().join("repo"), d.path().join("outside"));
        write(&outside, "foundry.toml", &format!("[rpc_endpoints]\n{} = \"x\"\n", a.aliases[0]));
        fs::create_dir_all(&repo).unwrap();
        std::os::unix::fs::symlink(outside.join("foundry.toml"), repo.join("foundry.toml"))
            .unwrap();
        assert!(detect(&repo, &["src/A.sol"]).is_empty());
    }

    #[test]
    fn at_most_max_dirs_are_looked_up() {
        let (a, _) = l2s();
        let d = tempfile::tempdir().unwrap();
        // Directories in path order: the project is past the limit.
        let mut files: Vec<String> = (0..MAX_DIRS).map(|i| format!("a/d{i:04}/A.sol")).collect();
        files.push("z/src/A.sol".into());
        write(d.path(), "z/foundry.toml", &format!("[rpc_endpoints]\n{} = \"x\"\n", a.aliases[0]));
        assert!(foundry_chains(d.path(), &files).is_empty());
        files.remove(0);
        assert_eq!(foundry_chains(d.path(), &files), [a.name.as_str()]);
    }

    #[test]
    fn at_most_the_cap() {
        let (a, _) = l2s();
        let d = tempfile::tempdir().unwrap();
        let files: Vec<String> =
            (0..=MAX_FOUNDRY_FILES).map(|i| format!("p{i:02}/src/A.sol")).collect();
        for i in 0..MAX_FOUNDRY_FILES {
            write(d.path(), &format!("p{i:02}/foundry.toml"), "");
        }
        let last = format!("p{MAX_FOUNDRY_FILES:02}/foundry.toml");
        write(d.path(), &last, &format!("[rpc_endpoints]\n{} = \"x\"\n", a.aliases[0]));
        assert!(foundry_chains(d.path(), &files).is_empty(), "the file past the cap is not read");
    }
}
