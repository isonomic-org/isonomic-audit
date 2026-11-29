// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Detecting C5's protocol types from the names a project's Solidity
//! declares (spec 5.10, "Threat profiles"): one contract per type, the
//! ranking of a hybrid, what is not read, and the bounds.

use std::fs;
use std::path::Path;

use isonomic_audit_core::profiles::known_profiles;
use isonomic_audit_sol::declared::{
    MAX_FILE_BYTES, MAX_FILES, MAX_TOTAL_BYTES, Names, detect_profiles, in_scope, names,
    read_sources,
};

/// One small contract per type, in C5's order.
const TYPES: &[(&str, &str)] = &[
    (
        "lending",
        "contract Pool {\n  uint256 public totalBorrows;\n  function borrow(uint256 a) external {}\n  \
         function repay(uint256 a) external {}\n  function healthFactor(address u) public view \
         returns (uint256) { return 1; }\n}\n",
    ),
    (
        "dex",
        "contract Pair {\n  uint160 sqrtPriceX96;\n  function swap(uint256 a) external {}\n  \
         function addLiquidity() external {}\n  function getReserves() external view {}\n}\n",
    ),
    (
        "vault",
        "abstract contract ERC4626 {}\ncontract Vault is ERC4626 {\n  function deposit(uint256 a) \
         external {}\n  function totalAssets() public view returns (uint256) { return 0; }\n  \
         function harvest() external {}\n}\n",
    ),
    (
        "stablecoin",
        "contract Engine {\n  uint256 public debtCeiling;\n  uint256 public stabilityFee;\n  \
         uint256 collateralRatio;\n}\n",
    ),
    (
        "derivatives",
        "contract Perps {\n  struct Position { uint256 size; uint256 margin; }\n  int256 \
         fundingRate;\n  function openPosition() external {}\n  function closePosition() external \
         {}\n}\n",
    ),
    (
        "liquid-staking",
        "contract Staked {\n  uint256[] withdrawalQueue;\n  function stake() external payable \
         {}\n  function requestWithdrawal(uint256 a) external {}\n}\n",
    ),
    (
        "bridge",
        "contract TokenBridge {\n  address relayer;\n  mapping(uint256 => bool) destinationChains;\n  \
         function lock(uint256 a) external {}\n  function unlock(uint256 a) external {}\n}\n",
    ),
    (
        "governance",
        "contract Gov {\n  uint256 proposalThreshold;\n  function propose() external {}\n  \
         function castVote(uint256 id) external {}\n  function quorum() public view {}\n}\n",
    ),
];

fn write(root: &Path, rel: &str, text: &str) {
    let path = root.join(rel);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, text).unwrap();
}

/// The profiles detected for these files, written under a fresh root.
fn detect(files: &[(&str, &str)]) -> Vec<String> {
    let d = tempfile::tempdir().unwrap();
    for (rel, text) in files {
        write(d.path(), rel, text);
    }
    let rels: Vec<&str> = files.iter().map(|(r, _)| *r).collect();
    detect_profiles(d.path(), &rels, None).unwrap()
}

#[test]
fn each_type_from_its_contract() {
    assert_eq!(TYPES.len(), known_profiles().len());
    for ((name, text), p) in TYPES.iter().zip(known_profiles()) {
        assert_eq!(*name, p.name);
        assert_eq!(detect(&[("src/A.sol", text)]), [*name], "{name}");
    }
}

#[test]
fn a_hybrid_ranks_by_signals() {
    let (_, lending) = TYPES[0];
    let dex = "contract Amm {\n  function swap() external {}\n  function addLiquidity() external \
               {}\n  function removeLiquidity() external {}\n  function getAmountOut() external \
               {}\n  int24 tick;\n}\n";
    let got = detect(&[("src/A.sol", lending), ("src/B.sol", dex)]);
    assert_eq!(got, ["dex", "lending"], "five signals before four");
}

#[test]
fn generic_names_alone_detect_nothing() {
    let token = "contract Token {\n  function mint(address to) external {}\n  function burn(uint a) \
                 external {}\n  function deposit() external {}\n  function withdraw() external \
                 {}\n  function stake() external {}\n  function unstake() external {}\n  function \
                 execute() external {}\n  function queue() external {}\n}\n";
    assert!(detect(&[("src/Token.sol", token)]).is_empty(), "no strong signal");
    let one = "contract L {\n  function borrow() external {}\n}\n";
    assert!(detect(&[("src/L.sol", one)]).is_empty(), "one signal is not enough");
}

#[test]
fn interfaces_tests_mocks_and_libraries_are_not_read() {
    let (_, lending) = TYPES[0];
    let iface = lending.replace("contract Pool", "interface IPool");
    assert!(detect(&[("src/IPool.sol", &iface)]).is_empty(), "an interface");
    for rel in [
        "test/Pool.sol",
        "src/Pool.t.sol",
        "script/Pool.s.sol",
        "src/mocks/Pool.sol",
        "src/mock/Pool.sol",
        "src/interfaces/Pool.sol",
    ] {
        assert!(!in_scope(rel), "{rel}");
        assert!(detect(&[(rel, lending)]).is_empty(), "{rel}");
    }
    assert!(in_scope("src/Pool.sol") && in_scope("Pool.sol") && !in_scope("src/Pool.vy"));
    let d = tempfile::tempdir().unwrap();
    write(d.path(), "foundry.toml", "");
    write(d.path(), "lib/dep/src/Pool.sol", lending);
    assert!(
        detect_profiles(d.path(), &["lib/dep/src/Pool.sol"], None).unwrap().is_empty(),
        "a library"
    );
}

#[test]
fn a_file_that_does_not_parse_gives_no_names() {
    let (_, lending) = TYPES[0];
    let broken = format!("{lending}\ncontract {{");
    assert!(names(&broken).is_err());
    assert!(detect(&[("src/A.sol", &broken)]).is_empty());
}

#[test]
fn names_are_declarations() {
    let text = "contract C is IERC4626, Base.Inner {\n  modifier onlyKeeper() { _; }\n  event \
                Harvested();\n  error Late();\n  enum Mode { A }\n  type Price is uint256;\n  \
                struct S { uint256 entryPrice; }\n  uint256 stateVar;\n  function f(uint256 \
                param) external { uint256 local; }\n}\nfunction free() {}\ninterface J { \
                function hidden() external; }\n";
    let n = names(text).unwrap();
    assert_eq!(n.functions, ["f", "free"]);
    let want = [
        "C",
        "ERC4626",
        "Harvested",
        "IERC4626",
        "Inner",
        "Late",
        "Mode",
        "Price",
        "S",
        "entryPrice",
        "onlyKeeper",
        "stateVar",
    ];
    assert_eq!(n.others, want);
    assert_eq!(Names::default(), names("").unwrap());
}

#[cfg(unix)]
#[test]
fn a_link_out_of_the_root_is_not_read() {
    let d = tempfile::tempdir().unwrap();
    let (repo, outside) = (d.path().join("repo"), d.path().join("outside"));
    write(&outside, "Pool.sol", TYPES[0].1);
    fs::create_dir_all(repo.join("src")).unwrap();
    std::os::unix::fs::symlink(outside.join("Pool.sol"), repo.join("src/Pool.sol")).unwrap();
    assert!(read_sources(&repo, &["src/Pool.sol"]).is_empty());
    assert!(detect_profiles(&repo, &["src/Pool.sol"], None).unwrap().is_empty());
}

#[test]
fn reads_are_capped() {
    let d = tempfile::tempdir().unwrap();
    let big = format!("{}// {}\n", TYPES[0].1, "x".repeat(MAX_FILE_BYTES as usize));
    write(d.path(), "src/Big.sol", &big);
    assert!(read_sources(d.path(), &["src/Big.sol"]).is_empty(), "over the file cap");
    // Files past the count cap, in path order, are not read.
    let mut files: Vec<String> = (0..MAX_FILES).map(|i| format!("src/a{i:04}.sol")).collect();
    for f in &files {
        write(d.path(), f, "");
    }
    files.push("src/z.sol".into());
    write(d.path(), "src/z.sol", TYPES[0].1);
    assert_eq!(read_sources(d.path(), &files).len(), MAX_FILES);
    assert!(detect_profiles(d.path(), &files, None).unwrap().is_empty());
    files.remove(0);
    assert_eq!(detect_profiles(d.path(), &files, None).unwrap(), ["lending"]);
}

#[test]
fn library_files_do_not_use_up_the_file_cap() {
    // Sorted, `lib/...` comes before `src/...`; files never read must not
    // count towards the cap.
    let d = tempfile::tempdir().unwrap();
    write(d.path(), "foundry.toml", "");
    let mut files: Vec<String> =
        (0..=MAX_FILES).map(|i| format!("lib/dep/src/D{i:04}.sol")).collect();
    for f in &files {
        write(d.path(), f, "contract D {}\n");
    }
    files.push("src/Gov.sol".into());
    write(d.path(), "src/Gov.sol", TYPES[7].1);
    let read = read_sources(d.path(), &files);
    assert_eq!(read.iter().map(|s| s.path.as_str()).collect::<Vec<_>>(), ["src/Gov.sol"]);
    assert_eq!(detect_profiles(d.path(), &files, None).unwrap(), ["governance"]);
    // Out-of-scope files ahead of it do not count either.
    let tests: Vec<String> = (0..=MAX_FILES).map(|i| format!("src/a{i:04}.t.sol")).collect();
    let mut both = tests.clone();
    both.push("src/Gov.sol".into());
    assert_eq!(read_sources(d.path(), &both).len(), 1);
}

#[test]
fn the_byte_cap_stops_reading() {
    let d = tempfile::tempdir().unwrap();
    let pad = |n: usize| format!("// {}\n", "x".repeat(n));
    let each = MAX_FILE_BYTES as usize - 1024;
    let mut files = Vec::new();
    for i in 0..MAX_TOTAL_BYTES / each {
        let rel = format!("src/a{i:02}.sol");
        write(d.path(), &rel, &pad(each));
        files.push(rel);
    }
    let room = MAX_TOTAL_BYTES - (MAX_TOTAL_BYTES / each) * (each + 4);
    write(d.path(), "src/z.sol", &format!("{}{}", TYPES[0].1, pad(room)));
    files.push("src/z.sol".into());
    assert_eq!(read_sources(d.path(), &files).len(), files.len() - 1, "past the byte cap");
    assert!(detect_profiles(d.path(), &files, None).unwrap().is_empty());
    files.remove(0);
    assert_eq!(detect_profiles(d.path(), &files, None).unwrap(), ["lending"]);
}

#[test]
fn a_parser_that_cannot_run_is_an_error() {
    let d = tempfile::tempdir().unwrap();
    write(d.path(), "src/Pool.sol", TYPES[0].1);
    let missing = d.path().join("no-such-executable");
    let got = detect_profiles(d.path(), &["src/Pool.sol"], Some(&missing));
    assert!(got.is_err(), "{got:?}");
}

/// The near misses `docs/solidity.md` names, as it names them.
#[test]
fn documented_near_misses() {
    let cases = [
        (
            "contract Staking {\n  uint256[] withdrawalQueue;\n  function stake() external {}\n}\n",
            vec!["liquid-staking"],
        ),
        (
            "contract Staking {\n  uint256[] unbondingQueue;\n  function stake() external {}\n}\n",
            vec![],
        ),
        (
            "contract Tax {\n  function swapBack() internal {}\n  function addLiquidityEth() \
             internal {}\n  function transfer(address to, uint256 a) external {}\n}\n",
            vec!["dex"],
        ),
        (
            "abstract contract ERC4626 {}\ncontract V is ERC4626 {\n  function deposit() external \
             {}\n}\n",
            vec!["vault"],
        ),
        ("abstract contract ERC4626 {}\ncontract V is ERC4626 {}\n", vec![]),
        (
            "contract Safe {\n  function propose(bytes calldata d) external {}\n  function \
             execute(uint256 id) external {}\n}\n",
            vec!["governance"],
        ),
    ];
    for (text, want) in cases {
        assert_eq!(detect(&[("src/C.sol", text)]), want, "{text}");
    }
}
