// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Solidity analysis from the command line (spec 5.10 and 8): lints land
//! in the records as candidates, and a high-severity lint on a changed
//! contract fails the direct-mode scan with its lint ID and line.

use std::fs;
use std::path::{Path, PathBuf};

use assert_cmd::Command;

fn bin(cwd: &Path) -> Command {
    let mut c = Command::cargo_bin("isonomic-audit").unwrap();
    c.current_dir(cwd).env_remove("ISONOMIC_AUDIT_DATA_ROOT").env("NO_COLOR", "1");
    c
}

fn run(c: &mut Command) -> (i32, String) {
    let o = c.output().unwrap();
    let s = String::from_utf8_lossy(&o.stdout).into_owned() + &String::from_utf8_lossy(&o.stderr);
    (o.status.code().unwrap_or(-1), s)
}

const VAULT: &str = "\
// SPDX-License-Identifier: GPL-3.0-or-later
pragma solidity ^0.8.20;

import {Owned} from \"dep/Owned.sol\";

contract Vault is Owned {
    function sweep(address payable to) external {
        require(tx.origin == owner, \"not owner\");
        to.call{value: address(this).balance}(\"\");
    }
}
";

const OWNED: &str = "\
pragma solidity ^0.8.20;

contract Owned {
    address public owner = msg.sender;
}
";

fn write(root: &Path, rel: &str, text: &str) {
    let path = root.join(rel);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, text).unwrap();
}

/// A repository whose contracts live in `contracts/`, as in the launch
/// repositories.
fn make_repo(vault: &str) -> (tempfile::TempDir, PathBuf) {
    let d = tempfile::tempdir().unwrap();
    let repo = d.path().join("hub");
    write(&repo, "contracts/foundry.toml", "[profile.default]\nsrc = \"src\"\n");
    write(&repo, "contracts/src/Vault.sol", vault);
    write(&repo, "contracts/lib/dep/src/Owned.sol", OWNED);
    write(&repo, "site/index.ts", "export const x = 1;\n");
    (d, repo)
}

fn record(repo: &Path, rel: &str) -> serde_json::Value {
    let path = repo.join(".isonomic-audit/data/hub/files").join(format!("{rel}.json"));
    serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap()
}

#[test]
fn a_full_scan_records_lints_as_candidates() {
    let (_d, repo) = make_repo(VAULT);
    let (code, s) = run(bin(&repo).args(["scan", "--project-id", "hub", "--root", "."]));
    assert_eq!(code, 0, "{s}");
    assert!(s.contains("solidity"), "{s}");
    let rec = record(&repo, "contracts/src/Vault.sol");
    let found: Vec<(&str, u64, &str)> = rec["candidates"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| {
            (
                c["vulnSlug"].as_str().unwrap(),
                c["lineNumbers"][0].as_u64().unwrap(),
                c["matchedPattern"].as_str().unwrap(),
            )
        })
        .collect();
    assert!(
        found.contains(&("sol-tx-origin", 8, "`tx.origin` is used for authorization")),
        "{found:?}"
    );
    assert!(found.iter().any(|f| f.0 == "sol-unchecked-call" && f.1 == 9), "{found:?}");
    // The dependency was read for the import and not linted.
    assert!(!repo.join(".isonomic-audit/data/hub/files/contracts/lib").exists());
    // The run names the analyzer beside the matchers.
    let tech = fs::read_to_string(repo.join(".isonomic-audit/data/hub/tech.json")).unwrap();
    assert!(tech.contains("\"solidity\""), "{tech}");
}

#[test]
fn a_high_severity_lint_on_a_changed_contract_fails_the_direct_scan() {
    let (_d, repo) = make_repo(VAULT);
    let (code, s) = run(bin(&repo).args([
        "scan",
        "--files",
        "contracts/src/Vault.sol,site/index.ts",
        "--summary-out",
        "out/s.md",
    ]));
    assert_eq!(code, 1, "{s}");
    assert!(s.contains("contracts/src/Vault.sol:9 unchecked-call"), "{s}");
    assert!(s.contains("high-severity Solidity lint(s) on changed contracts"), "{s}");
    // Medium severity is a candidate, not a failure.
    assert!(!s.contains("Vault.sol:8 tx-origin"), "{s}");
    let md = fs::read_to_string(repo.join("out/s.md")).unwrap();
    assert!(md.contains("- `contracts/src/Vault.sol:9 unchecked-call`"), "{md}");
    assert!(md.contains("| `sol-tx-origin` | 1 |"), "{md}");
}

#[test]
fn a_reviewed_suppression_or_a_fix_passes_the_direct_scan() {
    let marker = concat!("forge", "-lint:");
    let suppressed = VAULT.replace(
        "        to.call{",
        &format!("        // {marker} disable-next-line(unchecked-call, arbitrary-send-eth)\n        to.call{{"),
    );
    let (_d, repo) = make_repo(&suppressed);
    let (code, s) = run(bin(&repo).args(["scan", "--files", "contracts/src/Vault.sol"]));
    assert_eq!(code, 0, "{s}");
    assert!(s.contains("1 inline lint suppression comment(s) were honoured"), "{s}");

    let fixed = VAULT
        .replace("tx.origin == owner", "msg.sender == owner")
        .replace(
            "        to.call{value: address(this).balance}(\"\");",
            "        (bool ok,) = to.call{value: address(this).balance}(\"\");\n        require(ok, \"send failed\");",
        );
    let (_d, repo) = make_repo(&fixed);
    let (code, s) = run(bin(&repo).args(["scan", "--files", "contracts/src/Vault.sol"]));
    assert_eq!(code, 0, "{s}");
}

#[test]
fn an_unresolved_import_never_fails_a_scan() {
    let orphan = VAULT.replace("dep/Owned.sol", "nowhere/Owned.sol");
    let (_d, repo) = make_repo(&orphan);
    let (code, s) = run(bin(&repo).args(["scan", "--project-id", "hub", "--root", "."]));
    assert_eq!(code, 0, "{s}");
    assert!(s.contains("only the syntax-level lints ran on them"), "{s}");
    assert!(s.contains("are missing: contracts/src/Vault.sol"), "{s}");
    let rec = record(&repo, "contracts/src/Vault.sol");
    let slugs: Vec<&str> = rec["candidates"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["vulnSlug"].as_str().unwrap())
        .collect();
    assert!(slugs.contains(&"sol-unchecked-call"), "{slugs:?}");
}

#[test]
fn severities_come_from_the_config() {
    let (_d, repo) = make_repo(VAULT);
    write(
        &repo,
        ".isonomic-audit/audit.toml",
        "[[projects]]\nid = \"hub\"\nroot = \"..\"\n\n[sol]\nseverities = [\"high\"]\n",
    );
    let (code, s) = run(bin(&repo).args(["scan"]));
    assert_eq!(code, 0, "{s}");
    let rec = record(&repo, "contracts/src/Vault.sol");
    let slugs: Vec<&str> = rec["candidates"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["vulnSlug"].as_str().unwrap())
        .collect();
    assert!(
        slugs.contains(&"sol-unchecked-call") && !slugs.contains(&"sol-tx-origin"),
        "{slugs:?}"
    );

    write(
        &repo,
        ".isonomic-audit/audit.toml",
        "[[projects]]\nid = \"hub\"\nroot = \"..\"\n\n[sol]\nseverities = [\"severe\"]\n",
    );
    let (code, s) = run(bin(&repo).args(["scan"]));
    assert_eq!(code, 1, "{s}");
    assert!(s.contains("unknown Solidity severity `severe`"), "{s}");
}

#[test]
fn a_file_that_ends_its_lint_run_costs_only_itself() {
    let (_d, repo) = make_repo(VAULT);
    // Each of these ends the process that parses it; none trips the
    // nesting check on the way in.
    let chain = "[(1)]".repeat(50_000);
    write(&repo, "contracts/src/Deep.sol", &format!("contract R {{ uint{chain} x; }}\n"));
    let slots = ".slot".repeat(20_000);
    write(
        &repo,
        "contracts/src/Yul.sol",
        &format!(
            "contract Y {{ function f() external {{ uint x; assembly {{ x := x{slots} }} }} }}\n"
        ),
    );
    let (code, s) = run(bin(&repo).args(["scan", "--project-id", "hub", "--root", "."]));
    assert_eq!(code, 0, "{s}");
    assert!(!s.contains("overflow"), "{s}");
    assert!(s.contains("could not be read or parsed and were not linted"), "{s}");
    // The contract beside them still gets its full run.
    let rec = record(&repo, "contracts/src/Vault.sol");
    let slugs: Vec<&str> = rec["candidates"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|c| c["vulnSlug"].as_str())
        .collect();
    assert!(slugs.contains(&"sol-arbitrary-send-eth"), "{slugs:?}");
}

#[test]
fn a_zero_time_budget_is_refused() {
    let (_d, repo) = make_repo(VAULT);
    write(&repo, ".isonomic-audit/audit.toml", "[sol]\ntimeBudgetSeconds = 0\n");
    let (code, s) = run(bin(&repo).args(["scan", "--project-id", "hub", "--root", "."]));
    assert_ne!(code, 0, "{s}");
    assert!(s.contains("timeBudgetSeconds must be at least 1"), "{s}");
}
