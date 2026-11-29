// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The rules behind the source detectors, one small function each.

use isonomic_audit_rs::source::check;

/// `detector:line` for each hit in a file made of `body`.
fn found(body: &str) -> Vec<String> {
    let mut all: Vec<String> =
        check(body).unwrap().hits.iter().map(|h| format!("{}:{}", h.detector, h.line)).collect();
    all.sort();
    all
}

#[test]
fn unwrap_is_reported_unless_the_receiver_is_known_to_hold_a_value() {
    let cases = [
        ("fn f(x: Option<u8>) -> u8 { x.unwrap() }", true),
        ("fn f() -> u8 { g().unwrap() }", true),
        // Tested in the `if` around it.
        ("fn f(x: Option<u8>) -> u8 { if x.is_some() { return x.unwrap(); } 0 }", false),
        ("fn f(x: Option<u8>) -> u8 { if !x.is_none() { return x.unwrap(); } 0 }", false),
        ("fn f(x: Result<u8, ()>) -> u8 { if x.is_ok() { return x.unwrap(); } 0 }", false),
        // The test does not outlive its branch.
        ("fn f(x: Option<u8>) -> u8 { if x.is_some() { } x.unwrap() }", true),
        // The other kind of test proves nothing inside its branch.
        ("fn f(x: Option<u8>) -> u8 { if x.is_none() { x.unwrap(); } 0 }", true),
        // An early exit on no value.
        ("fn f(x: Option<u8>) -> u8 { if x.is_none() { return 0; } x.unwrap() }", false),
        ("fn f(x: Option<u8>) -> u8 { if x.is_none() { panic!(\"none\"); } x.unwrap() }", false),
        (
            "fn f(x: Result<u8, ()>, y: Option<u8>) -> u8 { if x.is_err() || y.is_none() { return 0; } x.unwrap() + y.unwrap() }",
            false,
        ),
        ("fn f(x: Option<u8>) -> u8 { if x.is_none() { log(); } x.unwrap() }", true),
        ("fn f(x: Option<u8>) -> u8 { if !(x.is_none()) { return x.unwrap(); } 0 }", false),
        // As in C8, any `?` in the branch counts as leaving it.
        (
            "fn f(x: Option<u8>) -> Result<u8, ()> { if x.is_none() { log()?; } Ok(x.unwrap()) }",
            false,
        ),
        // `?` in the branch returns.
        (
            "fn f(x: Option<u8>) -> Result<u8, ()> { if x.is_none() { Err(())?; } Ok(x.unwrap()) }",
            false,
        ),
        // `?` earlier.
        ("fn f(x: Option<u8>) -> Option<u8> { x?; Some(x.unwrap()) }", false),
        // A local set from a constant.
        ("fn f() -> u8 { let x = Some(5); x.unwrap() }", false),
        ("fn f(n: u8) -> u8 { let x = Some(n); x.unwrap() }", true),
        // Division by a number that is not zero.
        ("fn f(n: u8) -> u8 { n.checked_div(2).unwrap() }", false),
        ("fn f(n: u8) -> u8 { n.checked_div(0).unwrap() }", true),
        ("fn f(n: u8, d: u8) -> u8 { n.checked_div(d).unwrap() }", true),
        ("fn f(n: u8, d: u8) -> u8 { if d != 0 { return n.checked_div(d).unwrap(); } 0 }", false),
        // Subtraction that stays at or above zero.
        ("fn f(a: u8) -> u8 { if a >= 3 { return a.checked_sub(3).unwrap(); } 0 }", false),
        // As in C8, a comparison of two variables is not enough.
        ("fn f(a: u8, b: u8) -> u8 { if a >= b { return a.checked_sub(b).unwrap(); } 0 }", true),
        ("fn f(a: u8, b: u8) -> u8 { a.checked_sub(b).unwrap() }", true),
        ("fn f() -> u8 { let a = 5; let b = 3; a.checked_sub(b).unwrap() }", false),
    ];
    for (source, reported) in cases {
        let hits = found(source);
        assert_eq!(hits.contains(&"unsafe-unwrap:1".to_owned()), reported, "{source}: {hits:?}");
    }
}

#[test]
fn many_exits_under_many_tests_cost_little() {
    // Each `?` under the `if` proves every name it tests; the names are
    // taken once, not again at each `?`.
    let (n, exits) = (500, 100_000);
    let names: Vec<String> = (0..n).map(|i| format!("x{i}")).collect();
    let condition: Vec<String> = names.iter().map(|x| format!("{x}.is_none()")).collect();
    let params: Vec<String> = names.iter().map(|x| format!("{x}: Option<u8>")).collect();
    let source = format!(
        "fn f({}) -> Option<u8> {{\n    if {} {{\n{}    }}\n    Some(x0.unwrap() + x{}.unwrap())\n}}\n",
        params.join(", "),
        condition.join(" || "),
        "        g()?;\n".repeat(exits),
        n - 1,
    );
    let started = std::time::Instant::now();
    assert!(found(&source).is_empty());
    assert!(started.elapsed() < std::time::Duration::from_secs(5), "{:?}", started.elapsed());
}

#[test]
fn expect_is_reported_where_the_function_can_return_an_error() {
    assert_eq!(
        found("fn f(x: Option<u8>) -> Result<u8, ()> { Ok(x.expect(\"x\")) }"),
        ["unsafe-expect:1"]
    );
    assert_eq!(
        found("fn f(x: Option<u8>) -> Option<u8> { Some(x.expect(\"x\")) }"),
        ["unsafe-expect:1"]
    );
    assert!(found("fn f(x: Option<u8>) -> u8 { x.expect(\"x\") }").is_empty());
    assert_eq!(found("fn f(x: Option<u8>) -> u8 { x.expect(\"\") }"), ["empty-expect:1"]);
}

#[test]
fn a_closure_is_a_body_of_its_own() {
    // What the function knows about `x` does not reach the closure.
    let source =
        "fn f(x: Option<u8>) -> u8 { if x.is_some() { let g = || { x.unwrap() }; return g(); } 0 }";
    assert_eq!(found(source), ["unsafe-unwrap:1"]);
    // Reported once, not once per body around it.
    assert_eq!(
        found("fn f() { let g = || { let h = || { a().unwrap() }; h() }; g(); }"),
        ["unsafe-unwrap:1"]
    );
    // C8 walks a body from its expression's children: when the closure is
    // the expression itself, that expression is not looked at.
    for skipped in [
        "fn f(v: Vec<Option<u8>>) { v.into_iter().map(|x| x.unwrap()); }",
        "fn f(a: u8, b: u8) { let g = || a ^ b; }",
        "fn f(x: Option<u8>) { let g = || (x.expect(\"\")); }",
        "fn f(q: u8, c: u8) { let g = |q: u8| q.checked_mul(c); }",
    ] {
        assert!(found(skipped).is_empty(), "{skipped}");
    }
    // What is inside it is.
    assert_eq!(found("fn f() { let g = || a().unwrap().b(); }"), ["unsafe-unwrap:1"]);
    assert_eq!(
        found("fn f(a: u8, b: u8, c: u8) { let g = || { let q = a / b; q.checked_mul(c) }; }"),
        ["divide-before-multiply:1"]
    );
}

#[test]
fn test_code_is_left_to_the_detectors_that_read_it() {
    let source = "\
#[cfg(test)]
mod tests {
    #[test]
    fn t() {
        assert!(a().unwrap() ^ 1 == 0);
        unsafe { b() };
        let _ = (1 / 2) * 3;
    }
}
#[test]
fn u() { assert_eq!(1, 1); }
fn v() { assert_eq!(1, 1); debug_assert!(true); }
";
    // C8 reads unsafe blocks before tests are compiled out.
    assert_eq!(found(source), ["assert-violation:12", "avoid-unsafe-block:6"]);
}

#[test]
fn panic_is_reported_inside_a_function_that_returns_result() {
    let source = "\
fn a() -> Result<(), ()> { panic!(\"x\"); }
fn b() { panic!(\"x\"); }
fn c() -> Result<u8, ()> { let g = || panic!(\"x\"); match 1 { 1 => panic!(), _ => Ok(1) } }
impl S { fn d(&self) -> std::io::Result<()> { panic!() } }
trait T { fn e() -> Result<(), ()> { panic!() } fn f() -> Result<(), ()>; }
#[cfg(test)]
fn g() -> Result<(), ()> { panic!() }
";
    assert_eq!(
        found(source),
        [
            "avoid-panic-error:1",
            "avoid-panic-error:3",
            "avoid-panic-error:4",
            "avoid-panic-error:5"
        ]
    );
}

#[test]
fn xor_is_reported_inside_function_bodies() {
    let source = "\
const MASK: u8 = 1 ^ 2;
fn f(a: u8, mut b: u8) -> u8 { b ^= a; a ^ b }
";
    assert_eq!(found(source), ["incorrect-exponentiation:2"]);
}

#[test]
fn a_division_inside_a_multiplication_is_reported() {
    assert_eq!(
        found("fn f(a: u8, b: u8, c: u8) -> u8 { a / b * c }"),
        ["divide-before-multiply:1"]
    );
    assert_eq!(
        found("fn f(a: u8, b: u8, c: u8) -> u8 { c * g(a / b) }"),
        ["divide-before-multiply:1"]
    );
    assert_eq!(found("const X: u8 = (4 / 2) * 3;"), ["divide-before-multiply:1"]);
    assert!(found("fn f(a: u8, b: u8, c: u8) -> u8 { a * b / c }").is_empty());
    assert!(found("fn f(a: u8, b: u8, c: u8) -> u8 { a * (b / c) }").len() == 1);
}

#[test]
fn a_divided_value_is_followed_to_its_multiplication() {
    let through_a_local = "\
fn f(a: u64, b: u64, c: u64) -> Option<u64> {
    let share = a.checked_div(b)?;
    let copy = share;
    copy.checked_mul(c)
}
";
    assert_eq!(found(through_a_local), ["divide-before-multiply:4"]);
    let assigned = "\
fn f(a: u64, b: u64, c: u64) -> u64 {
    let mut share = 0;
    share = a / b;
    share.saturating_mul(c)
}
";
    assert_eq!(found(assigned), ["divide-before-multiply:4"]);
    // C8 follows the value only in a function that uses checked or
    // saturating arithmetic.
    let plain = "\
fn f(a: u64, b: u64, c: u64) -> u64 {
    let share = a / b;
    share * c
}
";
    assert!(found(plain).is_empty());
    let multiplied_first = "\
fn f(a: u64, b: u64, c: u64) -> Option<u64> {
    let product = a.checked_mul(c)?;
    product.checked_div(b)
}
";
    assert!(found(multiplied_first).is_empty());
}

#[test]
fn a_file_that_does_not_parse_is_an_error() {
    assert!(check("fn f( {").is_err());
}

#[test]
fn a_divided_value_is_followed_through_patterns_and_compound_assignment() {
    for source in [
        "fn f(a: u8, b: u8, c: u8) -> Option<u8> { if let Some(q) = a.checked_div(b) { return q.checked_mul(c); } None }",
        "fn f(a: u8, b: u8, c: u8) -> Option<u8> { match a.checked_div(b) { Some(q) => q.checked_mul(c), None => None } }",
        "fn f(mut x: u8, b: u8, c: u8) -> Option<u8> { x /= b; x.checked_mul(c) }",
    ] {
        assert_eq!(found(source), ["divide-before-multiply:1"], "{source}");
    }
    // A pattern that binds nothing marks nothing.
    let source = "fn f(a: u8, b: u8, r: Option<u8>, k: u8) -> Option<u8> { match a.checked_div(b) { Some(_) => {} None => {} } let None = r else { return r.unwrap_or(0).checked_mul(k) }; None }";
    assert!(found(source).is_empty());
    // At the top of a closure the first rule still applies.
    assert_eq!(
        found("fn f(a: u8, b: u8) { let g = |x: u8| x / a * b; }"),
        ["divide-before-multiply:1"]
    );
    // A long chain is read once, not once per operator.
    let chain = format!("fn f(a: u8) -> Option<u8> {{ a.checked_mul(1{}) }}", "*1".repeat(1_000));
    assert!(found(&chain).is_empty());
}

#[test]
fn only_what_a_plain_build_leaves_out_is_skipped() {
    // An attribute that merely mentions `test` does not remove the item
    // from the build; `cfg(not(test))` keeps it.
    let source = "\
#[cfg_attr(test, automock)]
impl S { fn a(x: Option<u8>) -> u8 { x.unwrap() } }
#[cfg(not(test))]
fn b(x: Option<u8>) -> u8 { x.unwrap() }
#[tokio::test]
async fn c() { a().unwrap(); }
impl S { #[cfg(test)] fn d(x: Option<u8>) -> u8 { x.unwrap() } }
";
    assert_eq!(found(source), ["unsafe-unwrap:2", "unsafe-unwrap:4"]);
    // A `cfg` leaves an item out when it is off whenever `test` is.
    let unwrap = "fn f(x: Option<u8>) -> u8 { x.unwrap() }";
    for (cfg, compiled) in [
        ("cfg(test)", false),
        ("cfg(all(test, unix))", false),
        ("cfg(all(test, not(feature = \"x\")))", false),
        ("cfg(any(test, feature = \"x\"))", true),
        ("cfg(any(test, all(test, unix)))", false),
        ("cfg(not(test))", true),
        ("cfg(not(any(test, unix)))", true),
        ("cfg(feature = \"test\")", true),
        ("cfg(unix)", true),
        ("my::own::test", true),
        ("test", false),
    ] {
        let hits = found(&format!("#[{cfg}]\n{unwrap}"));
        assert_eq!(!hits.is_empty(), compiled, "{cfg}");
    }
    // A predicate nested out of reach is not known, so it is compiled.
    let deep = format!("#[cfg({}test{})]\n{unwrap}", "not(".repeat(4_000), ")".repeat(4_000));
    assert_eq!(found(&deep), ["unsafe-unwrap:2"]);
    // A file that is a test module as a whole.
    assert!(found("#![cfg(test)]\nfn f(x: Option<u8>) -> u8 { x.unwrap() }").is_empty());
    // An item nested in a body is not part of that body.
    assert!(found("fn f() { const M: u8 = 1 ^ 2; }").is_empty());
    assert_eq!(found("fn f(a: u8, b: u8, c: u8) { g(|| a / b) * c; }"), [] as [&str; 0]);
}

#[test]
fn hits_of_one_detector_in_one_file_are_capped() {
    use isonomic_audit_rs::source::MAX_HITS;
    let source =
        format!("fn f() {{\n{}}}\nfn g() {{ unsafe {{}} }}", "    1 ^ 1;\n".repeat(MAX_HITS + 50));
    let checked = check(&source).unwrap();
    assert!(checked.capped);
    assert_eq!(checked.hits.len(), MAX_HITS + 1);
    // A hit spans its expression's lines.
    let lines = |source: &str| {
        check(source).unwrap().hits.iter().map(|h| (h.line, h.end_line)).collect::<Vec<_>>()
    };
    assert_eq!(
        lines(
            "fn f(a: u8, b: u8) {\n    (a\n        + 1)\n        ^ g(\n            b,\n        );\n}"
        ),
        [(2, 6)]
    );
    assert_eq!(lines("fn f() {\n    unsafe {\n        g()\n    };\n}"), [(2, 4)]);
    // An attribute is part of what it is on.
    let attributed = "fn f(x: Option<u8>) -> u8 {\n    #[allow(x)]\n    x\n        .unwrap()\n}";
    assert_eq!(lines(attributed), [(2, 4)]);
    let nested = "fn f(x: Option<u8>) -> u8 {\n    g(1)[0]\n        .h?\n        .unwrap()\n}";
    assert_eq!(lines(nested), [(2, 4)]);
    assert_eq!(lines("fn f() {\n    assert!(\n        true\n    );\n}"), [(2, 4)]);
    assert_eq!(
        lines(
            "fn f(a: u8) {\n    let _ = 1 ^ {\n        a\n    };\n    let _ = 1 ^ if a > 0 { 1 } else {\n        2\n    };\n}"
        ),
        [(2, 4), (5, 7)]
    );
    assert!(!check("fn f() { 1 ^ 1; }").unwrap().capped);
}
