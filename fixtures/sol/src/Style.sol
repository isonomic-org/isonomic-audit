// SPDX-License-Identifier: GPL-3.0-or-later
pragma solidity >=0.8.0;

import "tokens/IERC20.sol";
import {Owned} from "tokens/Owned.sol";

interface Counter {
    function count() external view returns (uint256);
}

/// Hygiene, naming and arithmetic patterns in one place. Fixture.
contract Style is Counter {
    struct point {
        uint256 x;
        uint256 y;
    }

    uint256 public constant maxItems = 10;
    uint256 public immutable startedAt;
    uint256 public Total;
    uint256 internal unused;
    uint256 public mask = 0xff;
    bool public flag;
    uint256[] public items;
    point public origin;

    error Unused();

    event Changed(uint256 value);

    modifier twice() {
        _;
        _;
    }

    constructor() {
        startedAt = block.timestamp;
    }

    function count() external view override returns (uint256) {
        return items.length;
    }

    function Set_Total(uint256 value) external twice {
        Total = value;
    }

    function flags(bool a) external view returns (bool) {
        if (a == true) {
            return flag && false;
        }
        return a || true;
    }

    function powers(uint256 a) external pure returns (uint256, uint256) {
        uint256 wrong = 2 ^ 8;
        uint256 shifted = a >> 8;
        return (wrong, shifted);
    }

    function negate(int256 a) external pure returns (int256 b) {
        b =- a;
    }

    function compare(uint256 a) external pure returns (bool) {
        return a >= 0;
    }

    function narrow(uint256 a) external pure returns (uint8) {
        return uint8(a);
    }

    function statements(uint256 a) external pure returns (uint256) {
        a;
        uint256 b;
        // TODO: remove this branch.
        if (a > 10) {}
        return b;
    }

    function shadow(uint256 Total) external pure returns (uint256) {
        uint256 mask = Total;
        return mask;
    }

    function unusedHelper(uint256 a) internal pure returns (uint256) {
        return a + 1;
    }

    function hash(string calldata a, string calldata b) external pure returns (bytes32) {
        return keccak256(abi.encodePacked(a, b));
    }

    function yulReturn() external pure returns (uint256) {
        assembly {
            mstore(0, 1)
            return(0, 32)
        }
    }

    function selfCall() external view returns (uint256) {
        return this.count();
    }

    function addItem(uint256 value) public {
        items.push(value);
        emit Changed(value);
    }

    function clear() external {
        delete items;
    }
}

contract Helper {
    function ping() external pure returns (uint256) {
        return 1;
    }
}
