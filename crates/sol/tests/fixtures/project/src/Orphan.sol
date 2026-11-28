// SPDX-License-Identifier: GPL-3.0-or-later
pragma solidity ^0.8.20;

import {Gone} from "missing/Gone.sol";

contract Orphan is Gone {
    function ping(address target) external {
        target.call("");
    }

    function power(uint256 a) external pure returns (uint256) {
        return 2 ^ a;
    }
}
