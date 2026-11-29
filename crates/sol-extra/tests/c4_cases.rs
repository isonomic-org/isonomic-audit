// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: AGPL-3.0-only

//! A vulnerable and a remediated case for each port, with the edges of
//! C4's rules that its own test contracts do not reach. Each case is one
//! file, linted as a scan lints it; the lines are where C4's rule reports.

mod common;

/// (file name, source, lint ID, lines reported).
type Case<'a> = (&'a str, &'a str, &'a str, &'a [u64]);

const ERC20: &str = "
    function totalSupply() external view returns (uint256) { return 0; }
    function balanceOf(address) external view returns (uint256) { return 0; }
    function transfer(address, uint256) external returns (bool) { return true; }
    function transferFrom(address, address, uint256) external returns (bool) { return true; }
    function approve(address, uint256) external returns (bool) { return true; }
    function allowance(address, address) external view returns (uint256) { return 0; }
    function name() external view returns (string memory) { return \"\"; }
    function symbol() external view returns (string memory) { return \"\"; }
    function decimals() external view returns (uint8) { return 18; }
";

fn token(extra: &str) -> String {
    format!("pragma solidity ^0.8.0;\ncontract T {{\n{extra}\n{ERC20}}}\n")
}

const INITIALIZABLE: &str = "pragma solidity ^0.8.0;
contract Initializable {
    modifier initializer() { _; }
    modifier onlyProxy() { _; }
    function _disableInitializers() internal {}
}
";

fn upgradeable(body: &str) -> String {
    format!(
        "{INITIALIZABLE}contract U is Initializable {{
    address payable owner;
    function initialize() external initializer {{ owner = payable(msg.sender); }}
{body}
}}
"
    )
}

#[test]
fn ports_on_vulnerable_and_remediated_cases() {
    let kill = "    function kill() external { selfdestruct(owner); }";
    let exec = "    function exec(address t, bytes calldata d) external { (bool ok, ) = t.delegatecall(d); require(ok); }";
    let upgrade_kill = upgradeable(kill);
    let upgrade_exec = upgradeable(exec);
    let upgrade_disabled =
        upgradeable(&format!("    constructor() {{ _disableInitializers(); }}\n{kill}"));
    let upgrade_ctor_initializer =
        upgradeable(&format!("    constructor() initializer {{}}\n{kill}"));
    let upgrade_ctor_writes =
        upgradeable(&format!("    constructor() {{ owner = payable(msg.sender); }}\n{kill}"));
    let upgrade_no_destroy = upgradeable("    function f() external {}");
    // The delegatecall is two calls away, in a library.
    let upgrade_library = upgradeable(
        "    function exec(address t, bytes memory d) external { _exec(t, d); }
    function _exec(address t, bytes memory d) internal { L.run(t, d); }",
    ) + "library L {
    function run(address t, bytes memory d) public { (bool ok, ) = t.delegatecall(d); require(ok); }
}
";
    let upgrade_only_proxy = format!(
        "{INITIALIZABLE}contract U is Initializable {{
    address payable owner;
    function initialize() external initializer onlyProxy {{ owner = payable(msg.sender); }}
{kill}
}}
"
    );
    let by_name = "pragma solidity ^0.8.0;
contract BaseUpgradeable { modifier initializer() { _; } }
contract T is BaseUpgradeable {
    address payable owner;
    function init() external initializer { owner = payable(msg.sender); }
    function kill() external { selfdestruct(owner); }
}
";
    let collision = token("    function fopwCDKKK() external {}");
    let wrong_return =
        token("    function DOMAIN_SEPARATOR() external view returns (uint256) { return 0; }");
    let right_return =
        token("    function DOMAIN_SEPARATOR() external view returns (bytes32) { return 0; }");
    let not_a_token =
        "pragma solidity ^0.8.0;\ncontract C {\n    function fopwCDKKK() external {}\n}\n";

    let cases: &[Case<'_>] = &[
        // backdoor
        (
            "Backdoor.sol",
            "pragma solidity ^0.8.0;\ncontract C {\n    function open_backdoor() public {}\n}\n",
            "backdoor",
            &[3],
        ),
        (
            "BackdoorInherited.sol",
            "pragma solidity ^0.8.0;\ncontract B {\n    function backdoor() public {}\n}\ncontract C is B {}\ncontract D is B {}\n",
            "backdoor",
            &[3],
        ),
        (
            "NoBackdoor.sol",
            "pragma solidity ^0.8.0;\ncontract C {\n    function withdraw() public {}\n    function Backdoor() public {}\n}\n",
            "backdoor",
            &[],
        ),
        // unprotected-upgrade
        ("UpgradeKill.sol", &upgrade_kill, "unprotected-upgrade", &[7]),
        ("UpgradeExec.sol", &upgrade_exec, "unprotected-upgrade", &[7]),
        ("UpgradeByName.sol", by_name, "unprotected-upgrade", &[3]),
        ("UpgradeDisabled.sol", &upgrade_disabled, "unprotected-upgrade", &[]),
        ("UpgradeCtorInitializer.sol", &upgrade_ctor_initializer, "unprotected-upgrade", &[]),
        ("UpgradeCtorWrites.sol", &upgrade_ctor_writes, "unprotected-upgrade", &[]),
        ("UpgradeLibrary.sol", &upgrade_library, "unprotected-upgrade", &[7]),
        ("UpgradeNoDestroy.sol", &upgrade_no_destroy, "unprotected-upgrade", &[]),
        ("UpgradeOnlyProxy.sol", &upgrade_only_proxy, "unprotected-upgrade", &[]),
        // domain-separator-collision
        ("Collision.sol", &collision, "domain-separator-collision", &[3]),
        ("WrongReturn.sol", &wrong_return, "domain-separator-collision", &[3]),
        ("RightReturn.sol", &right_return, "domain-separator-collision", &[]),
        ("NotAToken.sol", not_a_token, "domain-separator-collision", &[]),
        // msg-value-in-nonpayable
        (
            "MsgValue.sol",
            "pragma solidity ^0.8.0;
contract C {
    uint256 total;
    function _add() internal { total += msg.value; }
    function deposit() external { _add(); }
}
",
            "msg-value-in-nonpayable",
            &[4],
        ),
        (
            "MsgValueModifier.sol",
            "pragma solidity ^0.8.0;
contract C {
    modifier paid() { require(msg.value > 0); _; }
    function _take() internal paid {}
    function take() external { _take(); }
}
",
            "msg-value-in-nonpayable",
            &[4],
        ),
        (
            "MsgValueModifierArgument.sol",
            "pragma solidity ^0.8.0;
contract C {
    modifier atLeast(uint256 v) { require(v > 0); _; }
    function buy() external atLeast(msg.value) {}
}
",
            "msg-value-in-nonpayable",
            &[4],
        ),
        (
            "MsgValueModifierArgumentPayable.sol",
            "pragma solidity ^0.8.0;
contract C {
    modifier atLeast(uint256 v) { require(v > 0); _; }
    function buy() external payable atLeast(msg.value) {}
}
",
            "msg-value-in-nonpayable",
            &[],
        ),
        (
            "MsgValuePayable.sol",
            "pragma solidity ^0.8.0;
contract C {
    uint256 total;
    function _add() internal { total += msg.value; }
    function deposit() external payable { _add(); }
    function other() external { _add(); }
}
",
            "msg-value-in-nonpayable",
            &[],
        ),
        (
            "MsgValueVirtual.sol",
            "pragma solidity ^0.8.0;
contract B {
    uint256 total;
    function _hook() internal virtual {}
    function deposit() external payable { _hook(); }
}
contract C is B {
    function _hook() internal override { total += msg.value; }
}
",
            "msg-value-in-nonpayable",
            &[],
        ),
        // incorrect-return
        (
            "IncorrectReturn.sol",
            "pragma solidity ^0.8.0;
contract C {
    function _stop() internal { assembly { return(0, 32) } }
    function f() external returns (bool) {
        _stop();
        return true;
    }
    function g(bool b) external {
        if (b) { _stop(); }
    }
}
",
            "incorrect-return",
            &[4, 8],
        ),
        (
            "IncorrectReturnLibrary.sol",
            "pragma solidity ^0.8.0;
library L { function stop() internal { assembly { return(0, 32) } } }
contract C {
    function _b() internal { L.stop(); }
    function _a() internal { _b(); }
    function f() external returns (bool) { _a(); return true; }
}
",
            "incorrect-return",
            &[6],
        ),
        (
            "CorrectReturnLibrary.sol",
            "pragma solidity ^0.8.0;
library L { function stop() internal { assembly { mstore(0, 1) } } }
contract C {
    function _b() internal { L.stop(); }
    function _a() internal { _b(); }
    function f() external returns (bool) { _a(); return true; }
}
",
            "incorrect-return",
            &[],
        ),
        (
            "CorrectReturn.sol",
            "pragma solidity ^0.8.0;
contract C {
    function _stop() internal { assembly { return(0, 32) } }
    function _value() internal pure returns (uint256) { return 1; }
    function f() external { _stop(); }
    function g() external pure returns (uint256) { return _value() + 1; }
    function h() external { { _stop(); } }
}
",
            "incorrect-return",
            &[],
        ),
        // shadowing-abstract
        (
            "ShadowPrivate.sol",
            "pragma solidity ^0.8.0;
abstract contract B {
    uint256 private x;
    function f() external virtual;
}
contract C is B {
    uint256 x;
    function f() external override {}
}
",
            "shadowing-abstract",
            &[7],
        ),
        (
            "ShadowVisible.sol",
            "contract B {\n    uint256 x;\n}\ncontract C is B {\n    uint256 x;\n}\n",
            "shadowing-abstract",
            &[5],
        ),
        (
            "ShadowImplemented.sol",
            "pragma solidity ^0.8.0;
contract B {
    uint256 private x;
    function f() external {}
}
contract C is B {
    uint256 x;
}
",
            "shadowing-abstract",
            &[],
        ),
        (
            "ShadowGap.sol",
            "pragma solidity ^0.8.0;
contract B {
    uint256[50] private __gap;
}
contract C is B {
    uint256 y;
    uint256[50] private __gap;
}
",
            "shadowing-abstract",
            &[],
        ),
    ];

    let dir = std::env::temp_dir().join(format!("c4-cases-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let root = dir.canonicalize().unwrap();
    let mut failures = Vec::new();
    for (name, source, id, want) in cases {
        let file = root.join(name);
        std::fs::write(&file, source).unwrap();
        let run = common::run(&root, std::slice::from_ref(&file));
        // C1 rejects a redeclared visible state variable.
        if let Some(problem) = common::run_problem(&run, *name == "ShadowVisible.sol") {
            failures.push(format!("{id} on {name}: {problem}"));
            continue;
        }
        let got: Vec<u64> =
            common::instances(&run.output.json, &root, id).into_iter().map(|(_, l)| l).collect();
        if got != *want {
            failures.push(format!("{id} on {name}: want {want:?}, got {got:?}"));
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// A collision in a file outside the linted ones, which C4 finds first,
/// does not hide one in a linted file.
#[test]
fn domain_separator_collision_outside_the_project_does_not_hide_one_inside() {
    let dir = std::env::temp_dir().join(format!("c4-collision-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let root = dir.canonicalize().unwrap();
    let token = |name: &str| {
        format!("contract {name} {{\n    function fopwCDKKK() external {{}}\n{ERC20}}}\n")
    };
    std::fs::write(root.join("A.sol"), format!("pragma solidity ^0.8.0;\n{}", token("A"))).unwrap();
    let file = root.join("Token.sol");
    let linted = format!("pragma solidity ^0.8.0;\nimport \"./A.sol\";\n{}", token("T"));
    std::fs::write(&file, linted).unwrap();
    let run = common::run(&root, std::slice::from_ref(&file));
    let problem = common::run_problem(&run, false);
    let got = common::instances(&run.output.json, &root, "domain-separator-collision");
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(problem, None);
    assert_eq!(got, vec![("Token.sol".to_owned(), 4)]);
}
