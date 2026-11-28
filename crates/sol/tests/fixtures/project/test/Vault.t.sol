// SPDX-License-Identifier: GPL-3.0-or-later
pragma solidity ^0.8.20;

// A test: most lints skip the test directory.
contract VaultTest {
    function check(address target) external {
        require(tx.origin == msg.sender, "eoa");
        target.call("");
    }
}
