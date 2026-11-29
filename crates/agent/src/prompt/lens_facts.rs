// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! What a lens can require of a file beyond its language (the catalog's
//! `requires`), and the checks on source text behind them.
//!
//! - `rust-chain-crate`: the file's crate is tagged `rust-chain` (spec
//!   5.10: Rust lenses run only on such crates).
//! - `has-unsafe`, `has-ffi`, `has-concurrency`, `has-async`,
//!   `has-packed-repr`, `has-fs-io`: C6's capability flags, which gate its
//!   review clusters, true when any `.rs` file of the crate matches C6's
//!   probe (`rust_capabilities`); `has-async` also when the crate depends
//!   on an async runtime.
//! - `external-erc20-call`: a Solidity file that calls ERC-20 functions
//!   on another contract (spec 5.10, the token-integration lens); see
//!   `calls_external_erc20` for what is matched and what is missed.
//! - `spec-docs`: the project lists specification documents (`specDocs`
//!   in `audit.toml`) and at least one could be read (the specification
//!   compliance lens).
//! - `changed-contract`: the run is over a diff and the file is one of
//!   its changed Solidity files, tests aside (`is_test_path`; the
//!   differential-review lens).
//!
//! The pipeline works the facts out for each file; these functions only
//! read text.

use std::sync::LazyLock;

use regex::Regex;

pub const RUST_CHAIN_CRATE: &str = "rust-chain-crate";
pub const HAS_ASYNC: &str = "has-async";
pub const EXTERNAL_ERC20_CALL: &str = "external-erc20-call";
pub const SPEC_DOCS: &str = "spec-docs";
pub const CHANGED_CONTRACT: &str = "changed-contract";

/// C6's capability flags with their probes, as its review instructions give
/// them (`grep -E` over the crate's `.rs` files; non-empty means true).
const CAPABILITIES: &[(&str, &str)] = &[
    ("has-unsafe", r"\bunsafe\s+(extern|fn|impl|trait)\b|\bunsafe\s*\{"),
    (
        "has-ffi",
        r#"extern\s+"(C|system|stdcall|cdecl|win64|sysv64|aapcs|fastcall|thiscall|vectorcall|efiapi)(-unwind)?"|\bextern\s+fn\b|extern\s+\{|#\[repr\((C|transparent)\b|\b(CString|CStr)\b|use\s+(libc|core::ffi|std::ffi|std::os::raw|cty)|\blibc::|\b(bindgen|cbindgen)\b|\bc_void\b"#,
    ),
    (
        "has-concurrency",
        r"\b(std::(thread|sync)|parking_lot::|crossbeam|rayon::|tokio::sync|core::sync::atomic|std::sync::atomic|Atomic[A-Za-z0-9_]*|UnsafeCell|static\s+mut|unsafe\s+impl\s+(Send|Sync)|memmap2::|Mmap(Options|Mut)?|MAP_SHARED|shm_open|mmap\s*\(|memfd_create|shared_memory|raw_sync|CreateFileMapping|MapViewOfFile|once_cell|sigaction|signal_hook|nix::sys::signal|libc::signal|libc::sigaction)",
    ),
    (HAS_ASYNC, r"\basync\s+(fn|move|\{)|\.await\b|tokio::|async_std::|futures::"),
    ("has-packed-repr", r"#!?\[repr\([^\]]*packed"),
    (
        "has-fs-io",
        r"\bPathBuf\b|\bPath\b|\bfs::|\bFile::(open|create)\b|OpenOptions|\.exists\(\)|\.metadata\(|symlink_metadata|read_dir|read_to_string",
    ),
];

/// Every name a catalog may list under `requires`.
pub fn lens_requirements() -> impl Iterator<Item = &'static str> {
    [RUST_CHAIN_CRATE, EXTERNAL_ERC20_CALL, SPEC_DOCS, CHANGED_CONTRACT]
        .into_iter()
        .chain(CAPABILITIES.iter().map(|c| c.0))
}

static PROBES: LazyLock<Vec<(&'static str, Regex)>> = LazyLock::new(|| {
    CAPABILITIES.iter().map(|(n, re)| (*n, Regex::new(re).expect("static probe"))).collect()
});

/// The capability flags one Rust source shows.
pub fn rust_capabilities(text: &str) -> Vec<&'static str> {
    PROBES.iter().filter(|(_, re)| re.is_match(text)).map(|(n, _)| *n).collect()
}

/// ERC-20 functions (and the safe-transfer wrappers around them) with the
/// argument counts a call has: the token's own, or with the token first
/// when a wrapper library is called directly.
const ERC20_CALLS: &[(&str, &[usize])] = &[
    ("transfer", &[2]),
    ("transferFrom", &[3]),
    ("approve", &[2]),
    ("balanceOf", &[1]),
    ("allowance", &[2]),
    ("totalSupply", &[0]),
    ("decimals", &[0]),
    ("permit", &[7]),
    ("safeTransfer", &[2, 3]),
    ("safeTransferFrom", &[3, 4]),
    ("safeApprove", &[2, 3]),
    ("safeIncreaseAllowance", &[2, 3]),
    ("safeDecreaseAllowance", &[2, 3]),
    ("forceApprove", &[2, 3]),
    ("safePermit", &[7, 8]),
];

static MEMBER_CALL: LazyLock<Regex> = LazyLock::new(|| {
    let names: Vec<&str> = ERC20_CALLS.iter().map(|c| c.0).collect();
    Regex::new(&format!(
        r"([A-Za-z_$][A-Za-z0-9_$]*|[)\]])\s*\.\s*({})\s*(\{{[^{{}}]{{0,256}}\}}\s*)?\(",
        names.join("|")
    ))
    .expect("static pattern")
});

/// Solidity source with comments and string literals blanked out, so a
/// call in either does not count. Lengths and newlines are kept.
pub(crate) fn code_only(text: &str) -> String {
    let b = text.as_bytes();
    let mut out = b.to_vec();
    let mut i = 0;
    let blank = |out: &mut Vec<u8>, from: usize, to: usize| {
        for c in &mut out[from..to] {
            if *c != b'\n' {
                *c = b' ';
            }
        }
    };
    while i < b.len() {
        match b[i] {
            b'/' if b.get(i + 1) == Some(&b'/') => {
                let end = b[i..].iter().position(|&c| c == b'\n').map_or(b.len(), |p| i + p);
                blank(&mut out, i, end);
                i = end;
            }
            b'/' if b.get(i + 1) == Some(&b'*') => {
                let end =
                    b[i + 2..].windows(2).position(|w| w == b"*/").map_or(b.len(), |p| i + p + 4);
                blank(&mut out, i, end);
                i = end;
            }
            q @ (b'"' | b'\'') => {
                let mut j = i + 1;
                while j < b.len() && b[j] != q && b[j] != b'\n' {
                    j += if b[j] == b'\\' { 2 } else { 1 };
                }
                let end = (j + 1).min(b.len());
                blank(&mut out, i, end);
                i = end;
            }
            _ => i += 1,
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// The most bytes read of one call's argument list, and the most member
/// calls looked at in one file: the scan is linear in the file whatever
/// its contents.
const MAX_ARG_BYTES: usize = 2048;
const MAX_CALLS: usize = 4096;

/// The number of arguments of the call whose `(` is at `open`, or `None`
/// when the list is not closed before a `;`, a `{` outside any bracket
/// (a named-argument call, which is missed) or `MAX_ARG_BYTES`. `work`
/// counts the bytes read.
fn arg_count(code: &[u8], open: usize, work: &mut usize) -> Option<usize> {
    let (mut depth, mut commas, mut any) = (0usize, 0usize, false);
    let end = code.len().min(open + 1 + MAX_ARG_BYTES);
    for &c in &code[open + 1..end] {
        *work += 1;
        match c {
            b';' => return None,
            b'{' if depth == 0 => return None,
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' if depth > 0 => depth -= 1,
            b')' => return Some(if any { commas + 1 } else { 0 }),
            b',' if depth == 0 => commas += 1,
            _ => {}
        }
        any |= !c.is_ascii_whitespace();
    }
    None
}

/// Whether a Solidity source makes an external ERC-20 call: a member call,
/// on something other than `this` or `super`, to an ERC-20 function (or a
/// safe-transfer wrapper) with that function's positional argument count.
/// `payable(to).transfer(amount)` moves ether, not a token, and has one
/// argument; a token's calls to its own functions are not member calls.
/// Named-argument calls (`f({to: a, amount: b})`) are missed, and only the
/// first `MAX_CALLS` candidate calls of a file are looked at.
pub fn calls_external_erc20(text: &str) -> bool {
    erc20_scan(text).0
}

/// `calls_external_erc20`, with the number of candidate calls looked at and
/// argument bytes read.
fn erc20_scan(text: &str) -> (bool, usize) {
    let code = code_only(text);
    let mut work = 0;
    let found = MEMBER_CALL.captures_iter(&code).take(MAX_CALLS).any(|c| {
        work += 1;
        let receiver = &c[1];
        let arity = ERC20_CALLS.iter().find(|e| e.0 == &c[2]).map_or(&[][..], |e| e.1);
        let open = c.get(0).map_or(0, |m| m.end() - 1);
        receiver != "this"
            && receiver != "super"
            && arg_count(code.as_bytes(), open, &mut work).is_some_and(|n| arity.contains(&n))
    });
    (found, work)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capability_probes() {
        let caps = |t: &str| rust_capabilities(t);
        assert_eq!(caps("fn main() {}"), Vec::<&str>::new());
        assert_eq!(caps("let x = unsafe { *p };"), ["has-unsafe"]);
        assert_eq!(caps("unsafe impl Send for W {}"), ["has-unsafe", "has-concurrency"]);
        assert_eq!(caps("extern \"C\" { fn f(); }"), ["has-ffi"]);
        assert_eq!(caps("use std::sync::Mutex;"), ["has-concurrency"]);
        assert_eq!(caps("async fn f() { g().await }"), ["has-async"]);
        assert_eq!(caps("#[repr(C, packed)]\nstruct S;"), ["has-ffi", "has-packed-repr"]);
        assert_eq!(caps("fn f(p: &Path) {}"), ["has-fs-io"]);
        assert_eq!(caps("let s = fs::read_to_string(p);"), ["has-fs-io"]);
        assert_eq!(caps("// unsafe { in a comment still counts, as in C6's grep"), ["has-unsafe"]);
        assert!(caps("let unsafely = 1; let pathway = 2;").is_empty());
    }

    #[test]
    fn external_erc20_calls() {
        for (src, want) in [
            ("payToken.transferFrom(msg.sender, address(this), amount);", true),
            ("IERC20(token).transfer(to, amount);", true),
            ("token.safeTransfer(to, amount);", true),
            ("TransferLib.safeTransferFrom(token, from, to, amount);", true),
            ("uint256 b = asset.balanceOf(address(this));", true),
            ("tokens[i].approve(spender, type(uint256).max);", true),
            ("payToken.transfer{gas: 50000}(to, amount);", true),
            ("payable(to).transfer(amount);", false),
            ("recipient.transfer(msg.value);", false),
            ("super.transfer(to, amount);", false),
            ("this.transfer(to, amount);", false),
            (
                "function transfer(address to, uint256 v) public returns (bool) { _transfer(msg.sender, to, v); }",
                false,
            ),
            ("// payToken.transfer(to, amount);", false),
            ("/* payToken.transfer(to,\n amount); */", false),
            ("string s = \"payToken.transfer(to, amount)\";", false),
            ("payToken.transfer(to, f(a, b));", true),
            ("payToken.transfer(to, amount", false),
            ("x.transferFrom(a, b);", false),
            ("payToken.transfer({to: a, amount: b});", false),
            ("payToken.transfer(to; amount)", false),
        ] {
            assert_eq!(calls_external_erc20(src), want, "{src}");
        }
    }

    #[test]
    fn hostile_text_does_not_panic() {
        for src in ["\"", "/*", "a.transfer(", "'\\", "x.approve(\"", "\u{e9}.transfer(a,b)"] {
            let _ = calls_external_erc20(src);
        }
    }

    #[test]
    fn hostile_text_is_scanned_in_linear_work() {
        // Every call is unclosed, so an unbounded scan reads to the end of
        // the file for each one: quadratic.
        let src = "a.transfer((".repeat(100_000);
        let start = std::time::Instant::now();
        let (found, work) = erc20_scan(&src);
        assert!(!found);
        assert!(work <= MAX_CALLS * (MAX_ARG_BYTES + 1), "{work}");
        assert!(start.elapsed() < std::time::Duration::from_secs(20));
        for unit in ["a.transfer(x,", "a.transfer{gas: 1", "a.approve(f(", "a.transfer({to: b"] {
            let src = unit.repeat(1_000_000 / unit.len());
            let (_, work) = erc20_scan(&src);
            assert!(work <= MAX_CALLS * (MAX_ARG_BYTES + 1), "{unit}: {work}");
        }
    }
}
