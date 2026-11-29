// SPDX-License-Identifier: GPL-3.0-or-later
pragma solidity ^0.8.20;

import {IERC20} from "tokens/IERC20.sol";
import {Owned} from "tokens/Owned.sol";

/// A capped token with an owner who mints. Fixture: nothing here is meant
/// to be deployed.
contract Token is IERC20, Owned {
    string public name = "Fixture Token";
    string public symbol = "FIX";
    uint8 public decimals = 18;
    uint256 public totalSupply;
    uint256 public cap = 1000000000000000000000000000;
    address public minter;
    bool public paused;

    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;

    constructor(address initialOwner) Owned(initialOwner) {}

    function transfer(address to, uint256 value) external returns (bool) {
        require(paused == false, "paused");
        balanceOf[msg.sender] -= value;
        balanceOf[to] += value;
        emit Transfer(msg.sender, to, value);
        return true;
    }

    function approve(address spender, uint256 value) external returns (bool) {
        allowance[msg.sender][spender] = value;
        emit Approval(msg.sender, spender, value);
        return true;
    }

    function transferFrom(address from, address to, uint256 value) external returns (bool) {
        uint256 allowed = allowance[from][msg.sender];
        if (allowed != type(uint256).max) {
            allowance[from][msg.sender] = allowed - value;
        }
        balanceOf[from] -= value;
        balanceOf[to] += value;
        emit Transfer(from, to, value);
        return true;
    }

    function setMinter(address next) external onlyOwner {
        minter = next;
    }

    function setCap(uint256 next) external onlyOwner {
        cap = next;
    }

    function pause(bool value) external onlyOwner {
        paused = value;
    }

    function mint(address to, uint256 value) external {
        require(msg.sender == minter || msg.sender == owner);
        require(totalSupply + value <= cap, "cap");
        totalSupply += value;
        balanceOf[to] += value;
        emit Transfer(address(0), to, value);
    }

    function burnFrom(address from) external onlyOwner {
        totalSupply -= balanceOf[from];
        delete balanceOf[from];
    }

    function share(address account) public view returns (uint256) {
        return balanceOf[account] / totalSupply * 100;
    }
}
