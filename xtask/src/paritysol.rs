// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! `cargo xtask parity-sol [--c2=<C2 checkout>] [--c3=<C3 checkout>]
//! [--toolchain=<name>] [--check]` (docs/parity.md, the Solidity parity run).
//!
//! Builds each named reference from its checkout at its pin, runs it over a
//! copy of the fixture corpus in `fixtures/sol/`, and writes what it reports,
//! per detector, to `crates/sol/testdata-parity/<reference>.json`; with
//! `--check` it compares instead of writing. `crates/sol/tests/parity_sol.rs`
//! compares that output with ours and needs neither the references nor the
//! network.
//!
//! This is a local command, run by hand when the corpus or a pin changes;
//! CI does not run it. A reference is built with its own toolchain file
//! unless `--toolchain` names one, into `target/parity-sol/`, so its
//! checkout is not written to. Building and running C3 needs what C3 needs:
//! its dependencies and a compiler release for the corpus's pragmas, which
//! it installs itself when the network allows; C3's toolchain file names a
//! nightly toolchain, which the toolchain manager may download unless
//! `--toolchain` names an installed one. C2 runs no compiler, but its build
//! embeds a list of compiler releases, fetched at build time, and its run
//! resolves the corpus's pragmas against it to pick the sources to lint.
//! C2's lint command never installs a compiler: it picks among the
//! installed releases and those on the list. C2 is always built with the
//! stand-in list in `release_list`, so that it builds offline; the list
//! holds no download. C2's own offline option cannot be used: it resolves
//! against installed compilers only and then refuses the corpus. C2 runs
//! with an empty environment apart from `PATH`, `NO_COLOR` and a home
//! directory of its own under `target/parity-sol/`, so no compiler or
//! setting of the user's is read. Builds keep only `BUILD_ENV`: the tool
//! and cache locations cargo needs (`HOME`, `CARGO_HOME`, `RUSTUP_HOME`,
//! `PATH`) and the proxy and certificate variables. Cargo also reads its
//! configuration files, so the command refuses to build while one exists
//! anywhere but in the checkout itself (`foreign_cargo_config`). The C3
//! run inherits the whole environment, since it needs the network to
//! install its compiler.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::Value;

const CORPUS: &str = "fixtures/sol";
const OUT: &str = "crates/sol/testdata-parity";
const WORK: &str = "target/parity-sol";

/// detector -> sorted (file under the corpus, line); a repeat is kept.
type Instances = BTreeMap<String, Vec<(String, u64)>>;

struct Reference {
    id: &'static str,
    pin: &'static str,
    /// Finds, in the checkout's workspace, the package that holds the
    /// detectors; the binary run is the one that reaches it in the fewest
    /// path dependencies.
    holds_detectors: fn(&Path) -> bool,
    run: fn(&Path, &Path, &Path) -> Result<Instances, String>,
}

const REFERENCES: &[Reference] = &[
    Reference {
        id: "c2",
        pin: "4be7c860532ece6069edfd459ec55f3a10b46a3b",
        // The directory `xtask/c2/vendor.py` copies.
        holds_detectors: |dir| dir.ends_with("crates/lint"),
        run: run_c2,
    },
    Reference {
        id: "c3",
        pin: "a902831fcb31a83e97c62e0b7c3a2794f2f2f9a2",
        // The crate with the detector registry (docs/sol-c3-gap.md).
        holds_detectors: |dir| dir.join("src/detect/detector.rs").is_file(),
        run: run_c3,
    },
];

pub fn run(args: &[String]) -> Result<(), String> {
    let usage = "usage: cargo xtask parity-sol [--c2=<C2 checkout>] [--c3=<C3 checkout>] \
                 [--toolchain=<name>] [--check]";
    let mut checkouts = Vec::new();
    let (mut toolchain, mut check) = (None, false);
    for arg in args {
        if arg == "--check" {
            check = true;
        } else if let Some(t) = arg.strip_prefix("--toolchain=") {
            toolchain = Some(t.to_owned());
        } else if let Some((name, path)) = arg.strip_prefix("--").and_then(|a| a.split_once('='))
            && let Some(r) = REFERENCES.iter().find(|r| r.id == name)
        {
            checkouts.push((r, absolute(Path::new(path))?));
        } else {
            return Err(usage.into());
        }
    }
    if checkouts.is_empty() {
        return Err(usage.into());
    }
    let work = absolute(Path::new(WORK))?;
    std::fs::create_dir_all(&work).map_err(|e| e.to_string())?;
    let mut problems = Vec::new();
    for (r, checkout) in checkouts {
        let head = git(&checkout, &["rev-parse", "HEAD"])?;
        if head.trim() != r.pin {
            return Err(format!("{} is at {head}, not at the pin {}", checkout.display(), r.pin));
        }
        let changes = git(&checkout, &["status", "--porcelain", "--untracked-files=all"])?;
        if !changes.trim().is_empty() {
            return Err(format!("{} has local changes:\n{changes}", checkout.display()));
        }
        if let Some(file) = foreign_cargo_config(&checkout) {
            return Err(format!(
                "{} would change the build of {}; move it away and run again",
                file.display(),
                r.id
            ));
        }
        let binary = build(r, &checkout, &work, toolchain.as_deref())?;
        let corpus = work.join(format!("{}-corpus", r.id));
        let _ = std::fs::remove_dir_all(&corpus);
        copy_dir(Path::new(CORPUS), &corpus)?;
        let found = (r.run)(&binary, &corpus, &work)?;
        let body = render(r, &found);
        let path = Path::new(OUT).join(format!("{}.json", r.id));
        if check {
            if std::fs::read_to_string(&path).ok().as_deref() != Some(body.as_str()) {
                problems.push(format!("{} differs from what {} reports now", path.display(), r.id));
            }
        } else {
            std::fs::create_dir_all(OUT).map_err(|e| e.to_string())?;
            std::fs::write(&path, body).map_err(|e| e.to_string())?;
            let count: usize = found.values().map(Vec::len).sum();
            println!("{}: {count} instances of {} detectors", path.display(), found.len());
        }
    }
    if problems.is_empty() { Ok(()) } else { Err(problems.join("\n")) }
}

fn absolute(path: &Path) -> Result<PathBuf, String> {
    std::path::absolute(path).map_err(|e| format!("{}: {e}", path.display()))
}

fn git(checkout: &Path, args: &[&str]) -> Result<String, String> {
    let out = Command::new("git")
        .arg("-C")
        .arg(checkout)
        .args(args)
        .output()
        .map_err(|e| format!("git: {e}"))?;
    if !out.status.success() {
        return Err(format!("{}: git {}: not a git checkout?", checkout.display(), args.join(" ")));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// The checkout's workspace packages: (name, directory, bin targets, the
/// names of its path dependencies).
type Package = (String, PathBuf, Vec<String>, Vec<String>);

fn packages(checkout: &Path, toolchain: Option<&str>) -> Result<Vec<Package>, String> {
    let mut cmd = cargo(checkout, toolchain);
    cmd.args(["metadata", "--no-deps", "--format-version", "1"]);
    let out = cmd.output().map_err(|e| format!("cargo metadata: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "{} is not a whole workspace checkout: {}",
            checkout.display(),
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    let metadata: Value = serde_json::from_slice(&out.stdout).map_err(|e| e.to_string())?;
    let mut list = Vec::new();
    for p in metadata["packages"].as_array().into_iter().flatten() {
        let name = p["name"].as_str().unwrap_or_default().to_owned();
        let dir = Path::new(p["manifest_path"].as_str().unwrap_or_default())
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_default();
        let targets = p["targets"].as_array().into_iter().flatten();
        let bins = targets
            .filter(|t| t["kind"].as_array().is_some_and(|k| k.iter().any(|k| k == "bin")))
            .filter_map(|t| t["name"].as_str().map(str::to_owned))
            .collect();
        let deps = p["dependencies"].as_array().into_iter().flatten();
        let deps = deps
            .filter(|d| d["path"].is_string())
            .filter_map(|d| d["name"].as_str().map(str::to_owned))
            .collect();
        list.push((name, dir, bins, deps));
    }
    Ok(list)
}

/// What a build keeps of the environment: where the tools and their caches
/// are, and how to reach the network through a proxy. No other variable
/// reaches the build; cargo's configuration files are checked by
/// `foreign_cargo_config`.
const BUILD_ENV: &[&str] = &[
    "PATH",
    "HOME",
    "CARGO_HOME",
    "RUSTUP_HOME",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "NO_PROXY",
    "ALL_PROXY",
    "http_proxy",
    "https_proxy",
    "no_proxy",
    "all_proxy",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "CARGO_HTTP_CAINFO",
    "GIT_SSL_CAINFO",
    "CURL_CA_BUNDLE",
];

/// A cargo configuration file that a build in `checkout` would read and
/// that is not the checkout's own: in `CARGO_HOME`, in `$HOME/.cargo`, or
/// in `.cargo/` of a directory above the checkout. Such a file can change
/// flags, profiles, sources and variables of the build.
fn foreign_cargo_config(checkout: &Path) -> Option<PathBuf> {
    let mut dirs: Vec<PathBuf> = Vec::new();
    if let Some(home) = std::env::var_os("CARGO_HOME") {
        dirs.push(PathBuf::from(home));
    }
    if let Some(home) = std::env::var_os("HOME") {
        dirs.push(Path::new(&home).join(".cargo"));
    }
    let canonical = checkout.canonicalize().unwrap_or_else(|_| checkout.to_owned());
    for above in canonical.ancestors().skip(1) {
        dirs.push(above.join(".cargo"));
    }
    dirs.iter().flat_map(|d| [d.join("config.toml"), d.join("config")]).find(|file| file.is_file())
}

/// `cargo` in the checkout, under its own toolchain file unless one is
/// named, with only `BUILD_ENV` of the environment.
fn cargo(checkout: &Path, toolchain: Option<&str>) -> Command {
    let mut cmd = Command::new("cargo");
    cmd.current_dir(checkout).env_clear();
    for key in BUILD_ENV {
        if let Some(value) = std::env::var_os(key) {
            cmd.env(key, value);
        }
    }
    if let Some(t) = toolchain {
        cmd.arg(format!("+{t}"));
    }
    cmd
}

/// Builds the reference's binary and returns its path.
fn build(
    r: &Reference,
    checkout: &Path,
    work: &Path,
    toolchain: Option<&str>,
) -> Result<PathBuf, String> {
    let list = packages(checkout, toolchain)?;
    let holder = list
        .iter()
        .find(|p| (r.holds_detectors)(&p.1))
        .ok_or_else(|| format!("{}: no package holds the detectors", checkout.display()))?;
    // Breadth first from the detectors' package along reverse path
    // dependencies; the first level with a binary must have exactly one.
    let mut level = vec![holder.0.clone()];
    let mut seen = level.clone();
    let (package, bin) = loop {
        let next: Vec<&Package> = list
            .iter()
            .filter(|p| !seen.contains(&p.0) && p.3.iter().any(|d| level.contains(d)))
            .collect();
        if next.is_empty() {
            return Err(format!("{}: no binary reaches {}", checkout.display(), holder.0));
        }
        let bins: Vec<(&str, &str)> =
            next.iter().flat_map(|p| p.2.iter().map(|b| (p.0.as_str(), b.as_str()))).collect();
        match bins.as_slice() {
            [one] => break *one,
            [] => {}
            many => return Err(format!("{}: more than one binary: {many:?}", checkout.display())),
        }
        level = next.iter().map(|p| p.0.clone()).collect();
        seen.extend(level.iter().cloned());
    };
    let target = work.join(format!("{}-build", r.id));
    let mut cmd = cargo(checkout, toolchain);
    cmd.args(["build", "--locked", "-p", package, "--bin", bin, "--target-dir"]).arg(&target);
    if r.id == "c2" {
        let list = work.join("compiler-releases.json");
        std::fs::write(&list, release_list()).map_err(|e| e.to_string())?;
        cmd.env("SVM_RELEASES_LIST_JSON", &list);
    }
    let status = cmd.status().map_err(|e| format!("cargo build: {e}"))?;
    if !status.success() {
        return Err(format!("building {} in {} failed", r.id, checkout.display()));
    }
    Ok(target.join("debug").join(bin))
}

/// The stand-in list of compiler releases C2 is built with: every 0.8
/// release up to 0.8.30, with a checksum of zeros and no download name, so
/// that C2's version resolution, which picks the sources to lint, sees
/// releases, and the list holds no download.
fn release_list() -> String {
    let zero = "0".repeat(64);
    let versions: Vec<String> = (0..=30).map(|p| format!("0.8.{p}")).collect();
    let builds: Vec<String> =
        versions.iter().map(|v| format!(r#"{{"version":"{v}","sha256":"0x{zero}"}}"#)).collect();
    let releases: Vec<String> = versions.iter().map(|v| format!(r#""{v}":"none-v{v}""#)).collect();
    format!(r#"{{"builds":[{}],"releases":{{{}}}}}"#, builds.join(","), releases.join(","))
}

fn copy_dir(from: &Path, to: &Path) -> Result<(), String> {
    std::fs::create_dir_all(to).map_err(|e| e.to_string())?;
    for entry in std::fs::read_dir(from).map_err(|e| format!("{}: {e}", from.display()))? {
        let entry = entry.map_err(|e| e.to_string())?;
        let path = entry.path();
        let dest = to.join(entry.file_name());
        if path.is_dir() {
            copy_dir(&path, &dest)?;
        } else {
            std::fs::copy(&path, &dest).map_err(|e| format!("{}: {e}", path.display()))?;
        }
    }
    Ok(())
}

/// A path as the corpus names it: relative to its root, with `/`.
fn relative(file: &str, corpus: &Path) -> String {
    let path = Path::new(file);
    let canonical = corpus.canonicalize().unwrap_or_else(|_| corpus.to_owned());
    let rel = path.strip_prefix(corpus).or_else(|_| path.strip_prefix(&canonical)).unwrap_or(path);
    rel.to_string_lossy().replace('\\', "/")
}

/// C2's lint command with every severity, as JSON diagnostics on stdout.
fn run_c2(binary: &Path, corpus: &Path, work: &Path) -> Result<Instances, String> {
    let home = work.join("c2-home");
    let _ = std::fs::remove_dir_all(&home);
    std::fs::create_dir_all(&home).map_err(|e| e.to_string())?;
    // Nothing of the caller's environment but `PATH`: C2 reads settings
    // from variables with its own prefixes and from its home directory.
    let mut cmd = Command::new(binary);
    cmd.env_clear();
    if let Some(path) = std::env::var_os("PATH") {
        cmd.env("PATH", path);
    }
    let out = cmd
        .current_dir(corpus)
        .args(["lint", "--json", "--severity", "high", "med", "low", "info", "gas", "code-size"])
        .env("HOME", &home)
        .env("NO_COLOR", "1")
        .output()
        .map_err(|e| format!("{}: {e}", binary.display()))?;
    let stdout = String::from_utf8_lossy(&out.stdout);
    let mut found = Instances::new();
    let mut lines = 0;
    for line in stdout.lines() {
        let Ok(v) = serde_json::from_str::<Value>(line) else { continue };
        lines += 1;
        if v["level"] == "error" {
            return Err(format!("C2 reported an error: {line}"));
        }
        // Lint diagnostics carry the lint ID; anything else is not one.
        let Some(id) = v["code"]["code"].as_str() else { continue };
        let spans = v["spans"].as_array().into_iter().flatten();
        let Some(span) = spans.into_iter().find(|s| s["is_primary"] == true) else { continue };
        let file = relative(span["file_name"].as_str().unwrap_or_default(), corpus);
        let line = span["line_start"].as_u64().unwrap_or_default();
        found.entry(id.to_owned()).or_default().push((file, line));
    }
    if lines == 0 || !out.status.success() {
        return Err(format!(
            "C2 exited with {} and {lines} diagnostics: {}",
            out.status,
            String::from_utf8_lossy(&out.stderr)
        ));
    }
    sort(&mut found);
    Ok(found)
}

/// C3 over the corpus, with its JSON report.
fn run_c3(binary: &Path, corpus: &Path, work: &Path) -> Result<Instances, String> {
    let report = work.join("c3-report.json");
    let _ = std::fs::remove_file(&report);
    let out = Command::new(binary)
        .arg(corpus)
        .arg("--output")
        .arg(&report)
        .args(["--skip-update-check", "--skip-cloc", "--no-snippets"])
        .output()
        .map_err(|e| format!("{}: {e}", binary.display()))?;
    if !out.status.success() {
        return Err(format!(
            "C3 exited with {}: {}",
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    let text = std::fs::read_to_string(&report)
        .map_err(|e| format!("C3 exited with {} and wrote no report: {e}", out.status))?;
    let v: Value = serde_json::from_str(&text).map_err(|e| e.to_string())?;
    let mut found = Instances::new();
    for group in ["high_issues", "low_issues"] {
        for issue in v[group]["issues"].as_array().into_iter().flatten() {
            let id = issue["detector_name"].as_str().unwrap_or_default().to_owned();
            for i in issue["instances"].as_array().into_iter().flatten() {
                let file = relative(i["contract_path"].as_str().unwrap_or_default(), corpus);
                let line = i["line_no"].as_u64().unwrap_or_default();
                found.entry(id.clone()).or_default().push((file, line));
            }
        }
    }
    sort(&mut found);
    Ok(found)
}

fn sort(found: &mut Instances) {
    for list in found.values_mut() {
        list.sort();
    }
}

/// One detector per line, so that a change reads as a diff of detectors.
fn render(r: &Reference, found: &Instances) -> String {
    let mut out = format!(
        "{{\n  \"reference\": \"{}\",\n  \"pin\": \"{}\",\n  \"corpus\": \"{CORPUS}\",\n  \"instances\": {{\n",
        r.id.to_uppercase(),
        r.pin
    );
    let rows: Vec<String> = found
        .iter()
        .map(|(id, list)| {
            let list: Vec<Value> = list
                .iter()
                .map(|(f, l)| Value::from(vec![Value::from(f.as_str()), Value::from(*l)]))
                .collect();
            format!("    {}: {}", Value::from(id.as_str()), Value::from(list))
        })
        .collect();
    out.push_str(&rows.join(",\n"));
    out.push_str("\n  }\n}\n");
    out
}
