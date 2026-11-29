// SPDX-License-Identifier: GPL-3.0-or-later
pragma solidity 0.8.24;

interface IInbox {
    function createRetryableTicket(
        address to,
        uint256 l2CallValue,
        uint256 maxSubmissionCost,
        address excessFeeRefundAddress,
        address callValueRefundAddress,
        uint256 gasLimit,
        uint256 maxFeePerGas,
        bytes calldata data
    ) external payable returns (uint256);
}

/// Sends two messages to another chain that must arrive in order. Fixture.
contract Bridge {
    IInbox public inbox;
    address public remote;
    uint256 public nonce;

    constructor(IInbox inbox_, address remote_) {
        inbox = inbox_;
        remote = remote_;
    }

    function sendBoth(bytes calldata first, bytes calldata second) external payable {
        nonce += 1;
        inbox.createRetryableTicket{value: msg.value / 2}(
            remote, 0, 0, msg.sender, msg.sender, 100000, 1 gwei, first
        );
        inbox.createRetryableTicket{value: msg.value / 2}(
            remote, 0, 0, msg.sender, msg.sender, 100000, 1 gwei, second
        );
    }

    function rescue(address payable to) external {
        to.transfer(address(this).balance);
    }
}
