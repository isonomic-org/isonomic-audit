// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Parity of the JSON repair with the original (R1-D1 at R1's pin), and a
//! fuzz run: hand cases compare verbatim; 20,000 seeded mutations of the
//! bases compare by chunk hash. Rebuild with `cargo xtask repair-vectors`.
//! Set `ISONOMIC_AUDIT_REPAIR_DUMP=<chunk>` to print one chunk's cases.

use std::fs;
use std::path::Path;

use isonomic_audit_agent::parse::repair::json_repair;
use serde::Deserialize;
use sha2::{Digest, Sha256};

#[derive(Deserialize)]
struct Inputs {
    bases: Vec<String>,
}

#[derive(Deserialize)]
struct Vectors {
    hand: Vec<Hand>,
    fuzz: Fuzz,
}

#[derive(Deserialize)]
struct Hand {
    input: String,
    result: String,
}

#[derive(Deserialize)]
struct Fuzz {
    cases: usize,
    chunk: usize,
    hashes: Vec<String>,
}

fn run(s: &str) -> String {
    match json_repair(s) {
        Ok(o) => format!("OK:{o}"),
        Err(e) => format!("ERR:{e}"),
    }
}

/// The generator's PRNG (mulberry32, integer output).
fn rng(seed: u32) -> impl FnMut() -> usize {
    let mut a = seed;
    move || {
        a = a.wrapping_add(0x6d2b_79f5);
        let mut t = (a ^ (a >> 15)).wrapping_mul(1 | a);
        t = t.wrapping_add((t ^ (t >> 7)).wrapping_mul(61 | t)) ^ t;
        (t ^ (t >> 14)) as usize
    }
}

const ALPHABET: &[u8] = b"\"'{}[],:\n /*\\abc123`.-+eE";

fn mutate(bases: &[String], seed: u32) -> String {
    let mut next = rng(seed);
    let mut s = bases[next() % bases.len()].clone();
    let ops = 1 + next() % 3;
    for _ in 0..ops {
        let op = next() % 8;
        let p = next() % (s.len() + 1);
        match op {
            0 => s.truncate(p),
            1 => {
                if p < s.len() {
                    s.remove(p);
                }
            }
            2 => s.insert(p, ALPHABET[next() % ALPHABET.len()] as char),
            3 => s = s.replace('"', "'"),
            4 => s = format!("Confirmed:\n```json\n{s}"),
            5 => s = format!("{s}\n```\nDone."),
            6 => {
                let q = next() % (s.len() + 1);
                let piece = s[p.min(s.len())..(p + 10).min(s.len())].to_owned();
                s.insert_str(q, &piece);
            }
            _ => {
                if let Some(c) = s[p..].find(',') {
                    s.remove(p + c);
                }
            }
        }
    }
    s
}

#[test]
fn repair_matches_the_original() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/vectors");
    let inputs: Inputs =
        serde_json::from_str(&fs::read_to_string(dir.join("repair-inputs.json")).unwrap()).unwrap();
    let v: Vectors =
        serde_json::from_str(&fs::read_to_string(dir.join("repair.json")).unwrap()).unwrap();
    for h in &v.hand {
        assert_eq!(run(&h.input), h.result, "hand case {:?}", h.input);
    }
    let dump: Option<usize> =
        std::env::var("ISONOMIC_AUDIT_REPAIR_DUMP").ok().and_then(|s| s.parse().ok());
    let mut bad = Vec::new();
    let mut hasher = Sha256::new();
    for i in 0..v.fuzz.cases {
        let input = mutate(&inputs.bases, i as u32);
        let out = run(&input);
        if dump == Some(i / v.fuzz.chunk) {
            println!(
                "case {i}\nIN  {}\nOUT {}",
                serde_json::to_string(&input).unwrap(),
                serde_json::to_string(&out).unwrap()
            );
        }
        hasher.update(format!("case {i}\n{out}\n").as_bytes());
        if (i + 1) % v.fuzz.chunk == 0 {
            let digest = std::mem::take(&mut hasher).finalize();
            let hex: String = digest.iter().take(8).map(|b| format!("{b:02x}")).collect();
            if hex != v.fuzz.hashes[i / v.fuzz.chunk] {
                bad.push(i / v.fuzz.chunk);
            }
        }
    }
    assert!(bad.is_empty(), "generated chunks differ: {bad:?}");
}
