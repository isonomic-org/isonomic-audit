// SPDX-License-Identifier: GPL-3.0-or-later
pragma solidity ^0.8.20;

import {IERC20} from "tokens/IERC20.sol";
import {Owned} from "tokens/Owned.sol";

/// Holds ether and one token per depositor. Fixture.
contract Vault is Owned {
    IERC20 public immutable asset;
    uint256 public fee = 30;
    uint256 public lastDraw;
    address public treasury;
    address public strategy;

    mapping(address => uint256) public balances;
    mapping(address => uint256) public shares;

    event Deposited(address indexed who, uint256 amount);

    constructor(IERC20 token, address initialOwner) Owned(initialOwner) {
        asset = token;
    }

    function deposit() external payable {
        balances[msg.sender] += msg.value;
        emit Deposited(msg.sender, msg.value);
    }

    function withdraw(uint256 amount) external {
        require(balances[msg.sender] >= amount, "balance");
        (bool ok,) = msg.sender.call{value: amount}("");
        require(ok, "send");
        balances[msg.sender] -= amount;
    }

    function withdrawAll() external {
        uint256 amount = balances[msg.sender];
        payable(msg.sender).send(amount);
        balances[msg.sender] = 0;
    }

    function depositToken(uint256 amount) external {
        asset.transferFrom(msg.sender, address(this), amount);
        shares[msg.sender] += amount;
    }

    function pull(address from, uint256 amount) external onlyOwner {
        asset.transferFrom(from, treasury, amount);
    }

    function redeem(uint256 amount) external {
        shares[msg.sender] -= amount;
        asset.transfer(msg.sender, amount - amount / 10000 * fee);
    }

    function sweep(address payable to) external {
        require(tx.origin == owner, "owner");
        to.transfer(address(this).balance);
    }

    function setTreasury(address next) external onlyOwner {
        treasury = next;
    }

    function setFee(uint256 next) external onlyOwner {
        fee = next;
    }

    function setStrategy(address next) external onlyOwner {
        strategy = next;
    }

    function harvest(bytes calldata data) external {
        (bool ok,) = strategy.delegatecall(data);
        require(ok);
    }

    function execute(address target, bytes calldata data) external onlyOwner {
        // forge-lint: disable-next-line(unchecked-call)
        target.call(data);
    }

    function draw() external returns (uint256) {
        require(block.timestamp > lastDraw + 1 days, "early");
        lastDraw = block.timestamp;
        return uint256(keccak256(abi.encodePacked(block.timestamp, block.prevrandao))) % 100;
    }

    function isEmpty() external view returns (bool) {
        return address(this).balance == 0;
    }

    function close() external onlyOwner {
        selfdestruct(payable(owner));
    }
}
