// SPDX-License-Identifier: GPL-3.0-or-later
pragma solidity ^0.8.20;

// A dependency: read when imported, never linted.
contract Owned {
    address public owner = msg.sender;

    function isOwner() public view returns (bool) {
        return tx.origin == owner;
    }
}
