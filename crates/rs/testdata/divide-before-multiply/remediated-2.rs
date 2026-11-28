// Copied from C8 (THIRD_PARTY_NOTICES.md) at f99a7982e2fd: test-cases/soroban/divide-before-multiply/remediated/remediated-2/src/lib.rs
// SPDX-License-Identifier: MIT

#![no_std]
use soroban_sdk::{contract, contractimpl};

#[contract]
pub struct DivideBeforeMultiply;

#[contractimpl]
impl DivideBeforeMultiply {
    pub fn checked_split_profit(percentage: u64, total_profit: u64) -> Option<u64> {
        percentage.checked_mul(100)?.checked_div(total_profit)
    }
}

#[cfg(test)]
mod tests {
    use crate::DivideBeforeMultiply;

    #[test]
    fn checked_split_profit_works() {
        let result = DivideBeforeMultiply::checked_split_profit(33, 100);
        assert_eq!(result.unwrap(), 33);
    }
}
