// SPDX-License-Identifier: GPL-3.0-or-later
pragma solidity ^0.8.20;

import {Vault} from "../src/Vault.sol";
import {IERC20} from "tokens/IERC20.sol";

contract VaultTest {
    Vault internal vault;

    function setUp() public {
        vault = new Vault(IERC20(address(0)), address(this));
    }

    function test_deposit() public {
        vault.deposit{value: 1 ether}();
        require(vault.balances(address(this)) == 1 ether, "balance");
        require(block.timestamp > 0);
        address(vault).call("");
    }
}
