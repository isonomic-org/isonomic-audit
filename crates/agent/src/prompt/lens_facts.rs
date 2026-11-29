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
//! - `external-erc20-call`: a Solidity file that calls an ERC-20 it does
//!   not define (spec 5.10, the token-integration lens).
//!
//! The pipeline works the facts out for each file; these functions only
//! read text.

use std::sync::LazyLock;

use regex::Regex;

pub const RUST_CHAIN_CRATE: &str = "rust-chain-crate";
pub const HAS_ASYNC: &str = "has-async";
pub const EXTERNAL_ERC20_CALL: &str = "external-erc20-call";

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
    [RUST_CHAIN_CRATE, EXTERNAL_ERC20_CALL].into_iter().chain(CAPABILITIES.iter().map(|c| c.0))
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
        r"([A-Za-z_$][A-Za-z0-9_$]*|[)\]])\s*\.\s*({})\s*(\{{[^{{}}]*\}}\s*)?\(",
        names.join("|")
    ))
    .expect("static pattern")
});

/// Solidity source with comments and string literals blanked out, so a
/// call in either does not count. Lengths and newlines are kept.
fn code_only(text: &str) -> String {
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

/// The number of arguments of the call whose `(` is at `open`, or `None`
/// when it is not closed.
fn arg_count(code: &[u8], open: usize) -> Option<usize> {
    let (mut depth, mut commas, mut any) = (0usize, 0usize, false);
    for &c in &code[open + 1..] {
        match c {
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

/// Whether a Solidity source calls an ERC-20 it does not define: a member
/// call, on something other than `this` or `super`, to an ERC-20 function
/// (or a safe-transfer wrapper) with that function's argument count.
/// `payable(to).transfer(amount)` moves ether, not a token, and has one
/// argument; a token's calls to its own functions are not member calls.
pub fn calls_external_erc20(text: &str) -> bool {
    let code = code_only(text);
    MEMBER_CALL.captures_iter(&code).any(|c| {
        let receiver = &c[1];
        let arity = ERC20_CALLS.iter().find(|e| e.0 == &c[2]).map_or(&[][..], |e| e.1);
        let open = c.get(0).map_or(0, |m| m.end() - 1);
        receiver != "this"
            && receiver != "super"
            && arg_count(code.as_bytes(), open).is_some_and(|n| arity.contains(&n))
    })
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
}
