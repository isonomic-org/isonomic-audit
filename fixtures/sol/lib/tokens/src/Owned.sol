// SPDX-License-Identifier: GPL-3.0-or-later
pragma solidity ^0.8.20;

abstract contract Owned {
    address public owner;

    event OwnerChanged(address indexed previous, address indexed next);

    error NotOwner();

    constructor(address initial) {
        owner = initial;
    }

    modifier onlyOwner() {
        if (msg.sender != owner) revert NotOwner();
        _;
    }

    function transferOwnership(address next) external onlyOwner {
        emit OwnerChanged(owner, next);
        owner = next;
    }
}
