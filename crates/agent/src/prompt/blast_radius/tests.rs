// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;

const SALE: &str = "\
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

interface IFeed { function latest() external view returns (uint256); }

contract Sale is Base(1) {
    uint256 public price; // function fake() {}
    struct Order { uint256 a; }
    function (uint256) external returns (uint256) hook;

    constructor(uint256 p) { price = p; }

    function buy(uint256 amount) external onlyOpen({x: 1}) returns (uint256) {
        string memory s = \"function nope() {\";
        if (amount > 0) { return quote(amount); }
        return 0;
    }

    function quote(uint256 a) public view returns (uint256) {
        return a * price;
    }

    receive() external payable {}
}

function free(uint256 x) pure returns (uint256) { return x; }
";

fn names(o: &Outline) -> Vec<(String, usize, usize)> {
    o.functions.iter().map(|f| (f.qualified(), f.start, f.end)).collect()
}

#[test]
fn outline_finds_bodies_not_declarations() {
    let o = outline(SALE);
    assert_eq!(o.contracts, ["IFeed", "Sale"]);
    let want = [
        ("Sale.constructor", 11, 11),
        ("Sale.buy", 13, 17),
        ("Sale.quote", 19, 21),
        ("Sale.receive", 23, 23),
        ("free", 26, 26),
    ];
    let want: Vec<(String, usize, usize)> =
        want.iter().map(|(n, a, b)| ((*n).to_owned(), *a, *b)).collect();
    assert_eq!(names(&o), want);
    let old = outline("contract Old { function () external { x(); } }");
    assert_eq!(old.functions[0].qualified(), "Old.fallback");
}

#[test]
fn hostile_text_is_outlined_in_linear_time() {
    for unit in
        ["function f(", "{{{{", "}}}}", "contract C {", "function f() {", "/*", "\"", "a.b("]
    {
        let src = unit.repeat(400_000 / unit.len());
        let start = std::time::Instant::now();
        let _ = outline(&src);
        if let Some(ix) = NameIndex::new(["f".to_owned(), "b".to_owned()]) {
            let _ = ix.calls(&src);
            let _ = ix.mentions(&src);
        }
        assert!(start.elapsed() < std::time::Duration::from_secs(10), "{unit}");
    }
}

#[test]
fn diff_hunks_become_line_ranges() {
    let diff = "\
diff --git a/src/Sale.sol b/src/Sale.sol
index 1..2 100644
--- a/src/Sale.sol
+++ b/src/Sale.sol
@@ -14,0 +15,2 @@ contract Sale
+        require(amount > 0);
++++ b/src/Fake.sol
@@ -20 +22 @@
-        return a * price;
+        return a * price / 1e12;
@@ -30,2 +31,0 @@
-x
-y
diff --git a/new.sol b/new.sol
new file mode 100644
--- /dev/null
+++ b/new.sol
@@ -0,0 +1,3 @@
+a
";
    let got = changed_lines(diff);
    assert_eq!(got.len(), 2, "an added line starting with ++ is not a header: {got:?}");
    assert_eq!(got["src/Sale.sol"], [(15, 16), (22, 22), (31, 32)]);
    assert_eq!(got["new.sol"], [(1, 3)]);
    assert!(changed_lines("@@ -1 +1 @@\n").is_empty());
}

#[test]
fn changed_functions_and_outside_lines() {
    let f = ChangedFile {
        path: "src/Sale.sol".into(),
        ranges: Some(vec![(7, 7), (15, 15), (20, 20)]),
        outline: outline(SALE),
    };
    let got: Vec<String> = f.changed_functions().iter().map(|f| f.qualified()).collect();
    assert_eq!(got, ["Sale.buy", "Sale.quote"]);
    assert_eq!(f.outside(), [(7, 7)]);
    let new = ChangedFile { ranges: None, ..f.clone() };
    assert_eq!(new.changed_functions().len(), 5);
    assert!(new.outside().is_empty());
}

#[test]
fn calls_skip_declarations_comments_and_strings() {
    let ix =
        NameIndex::new(["quote".to_owned(), "Sale".to_owned(), "bad name".to_owned()]).unwrap();
    assert_eq!(ix.names(), ["Sale", "quote"]);
    let calls = ix.calls(SALE);
    assert_eq!(calls, [("quote".to_owned(), 15)]);
    let router =
        "contract R { function go() { s.quote(1); // quote(2)\n requote(3); quote (4); } }";
    assert_eq!(ix.calls(router), [("quote".to_owned(), 1), ("quote".to_owned(), 2)]);
    let test = "contract SaleTest { Sale s; function test_quote() public { s.quote(1); } }";
    let m: Vec<String> = ix.mentions(test).into_iter().map(|(n, _)| n).collect();
    assert_eq!(m, ["Sale", "quote"]);
    assert!(NameIndex::new(Vec::<String>::new()).is_none());
}

#[test]
fn test_paths() {
    for (p, want) in [
        ("test/Sale.t.sol", true),
        ("contracts/test/Helper.sol", true),
        ("src/Sale.t.sol", true),
        ("test.sol", false),
        ("src/Sale.sol", false),
        ("tests/sale.ts", true),
        ("scripts/sale.spec.js", true),
        ("src/Attest.sol", false),
    ] {
        assert_eq!(is_test_path(p), want, "{p}");
    }
}

#[test]
fn renders_counts_classes_and_tests() {
    let f = ChangedFile {
        path: "src/Sale.sol".into(),
        ranges: Some(vec![(7, 7), (20, 20)]),
        outline: outline(SALE),
    };
    let mut r = Radius::default();
    for i in 0..12 {
        r.calls.entry("quote".into()).or_default().add("src/Router.sol", i + 1);
    }
    r.tests.entry("quote".into()).or_default().insert("test/Sale.t.sol".into(), 3);
    r.notes.push("Searched 3 files.".into());
    let out = render("`origin/main`", &[&f], &r);
    assert!(out.starts_with("The change set was taken against `origin/main`."), "{out}");
    assert!(out.contains("#### `src/Sale.sol`\n\nChanged lines: 7, 20.\n"), "{out}");
    assert!(
        out.contains("- `Sale.quote` (L19-L21): 12 call site(s), blast radius MEDIUM"),
        "{out}"
    );
    assert!(out.contains("src/Router.sol:10, ...); tests naming it: test/Sale.t.sol (3 line(s))."));
    assert!(out.contains("lines 7.\n"), "{out}");
    assert!(out.contains("Contract `Sale`: no test file names it."), "{out}");
    assert!(out.ends_with("\nSearched 3 files.\n"));
    assert_eq!(
        (blast_class(0), blast_class(5), blast_class(50), blast_class(51)),
        ("none found", "LOW", "HIGH", "CRITICAL")
    );
}

#[test]
fn the_rendered_radius_is_bounded_on_hostile_input() {
    // 1 MiB of one-line functions, every one changed, a long name and
    // many contracts.
    let mut src = "function a(){}\n".repeat(1024 * 1024 / 15);
    src.push_str(&format!("function {}(){{}}\n", "n".repeat(100_000)));
    src.push_str(&"contract C{}\n".repeat(5000));
    let f = ChangedFile { path: "src/Big.sol".into(), ranges: None, outline: outline(&src) };
    assert!(f.changed_functions().len() > 69_000);
    let mut r = Radius::default();
    for i in 0..20 {
        r.calls.entry("a".into()).or_default().add(&format!("src/{}.sol", "p".repeat(4000)), i);
    }
    let one = render_file(&f, &r);
    assert!(one.len() <= 12 * 1024, "{}", one.len());
    assert!(one.contains("more changed functions, not listed."));
    let files: Vec<&ChangedFile> = std::iter::repeat_n(&f, 500).collect();
    let all = render("`HEAD`", &files, &r);
    assert!(all.len() <= MAX_BLAST_BYTES, "{}", all.len());
    assert!(all.contains("more changed file(s) not shown"), "{}", &all[all.len() - 300..]);
    let small = ChangedFile { path: "a.sol".into(), ranges: None, outline: outline(SALE) };
    let few = render("`HEAD`", &[&small, &small], &r);
    assert!(!few.contains("not shown") && !few.contains("not listed"));
    assert!(!few.contains("And 5 more contracts"));
    let contracts = ChangedFile {
        path: "c.sol".into(),
        ranges: None,
        outline: outline(&"contract C{}\n".repeat(25)),
    };
    assert!(render_file(&contracts, &r).contains("And 5 more contracts, not listed."));
}

#[test]
fn matches_are_capped_per_file() {
    let ix = NameIndex::new(["f".to_owned()]).unwrap();
    let text = "f();\n".repeat(MAX_MATCHES_PER_FILE + 100);
    assert_eq!(ix.calls(&text).len(), MAX_MATCHES_PER_FILE);
    assert_eq!(ix.mentions(&text).len(), MAX_MATCHES_PER_FILE);
}

#[test]
fn outline_guards() {
    // A member named like a keyword is not a declaration.
    let o = outline("contract C { x = y.receive() {} function g() public {} }");
    assert_eq!(names(&o), [("C.g".to_owned(), 1, 1)]);
    // A `;` inside the parameter list does not end the header.
    let o = outline("contract C { function f(uint a; uint b) public { } }");
    assert_eq!(names(&o), [("C.f".to_owned(), 1, 1)]);
    // A `;` after the parameters ends a body-less declaration.
    let o = outline("interface I { function f(uint a) external; }\ncontract C { }");
    assert!(o.functions.is_empty());
}

#[test]
fn diff_headers_with_spaces_renames_and_quotes() {
    let diff = "\
diff --git a/src/My Sale.sol b/src/My Sale.sol
--- a/src/My Sale.sol\t
+++ b/src/My Sale.sol\t
@@ -3 +3 @@
-x
+y
diff --git a/src/Old.sol b/src/New.sol
similarity index 100%
rename from src/Old.sol
rename to src/New.sol
diff --git a/src/A.sol b/src/B.sol
similarity index 90%
copy from src/A.sol
copy to src/B.sol
--- a/src/A.sol
+++ b/src/B.sol
@@ -1 +1 @@
-a
+b
diff --git \"a/src/\\tq.sol\" \"b/src/\\tq.sol\"
--- \"a/src/\\tq.sol\"
+++ \"b/src/\\tq.sol\"
@@ -1 +1 @@
-a
+b
";
    let got = changed_lines(diff);
    assert_eq!(got["src/My Sale.sol"], [(3, 3)], "{got:?}");
    assert_eq!(got["src/New.sol"], []);
    assert_eq!(got["src/B.sol"], [(1, 1)]);
    assert_eq!(got.len(), 3, "a quoted path is not read: {got:?}");
}
