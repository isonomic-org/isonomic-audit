// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

#![no_std]

pub struct EmptyExpect;

impl EmptyExpect {
    pub fn half(n: u64) -> u64 {
        let result = n.checked_div(2);
        result.expect("dividing by two cannot fail")
    }
}
