// SPDX-License-Identifier: GPL-3.0-or-later
pragma solidity ^0.8.20;

/// Members, their roles and their votes. Fixture.
contract Registry {
    struct Member {
        address account;
        uint256 weight;
        mapping(bytes32 => bool) roles;
    }

    struct Proposal {
        uint256 votes;
        uint256 deadline;
    }

    address public admin;
    uint256 public total;
    address[] public accounts;
    int256[] public adjustments;
    Proposal[] public proposals;

    mapping(address => Member) internal members;

    constructor() {
        admin = msg.sender;
    }

    modifier onlyAdmin() {
        require(msg.sender == admin, "admin");
        _;
    }

    function add(address account, uint256 weight) external onlyAdmin {
        Member storage m = members[account];
        m.account = account;
        m.weight = weight;
        accounts.push(account);
        total += weight;
    }

    function remove(uint256 index) external onlyAdmin {
        address account = accounts[index];
        total -= members[account].weight;
        delete members[account];
        accounts[index] = accounts[accounts.length - 1];
        accounts.pop();
    }

    function grant(address account, bytes32 role) external onlyAdmin {
        members[account].roles[role] = true;
    }

    function weights() external view returns (uint256 sum) {
        for (uint256 i = 0; i < accounts.length; i++) {
            sum += members[accounts[i]].weight;
        }
    }

    function recount() external {
        total = 0;
        for (uint256 i = 0; i < accounts.length; i++) {
            total += members[accounts[i]].weight;
        }
    }

    function payAll() external payable {
        for (uint256 i = 0; i < accounts.length; i++) {
            require(msg.value > 0, "value");
            payable(accounts[i]).transfer(msg.value / accounts.length);
        }
    }

    function notifyAll(bytes calldata data) external onlyAdmin {
        for (uint256 i = 0; i < accounts.length; i++) {
            (bool ok,) = accounts[i].call(data);
            if (!ok) revert("notify");
        }
    }

    function propose(uint256 duration) external returns (uint256) {
        proposals.push(Proposal({votes: 0, deadline: block.timestamp + duration}));
        return proposals.length - 1;
    }

    function vote(uint256 id) external {
        Proposal memory p = proposals[id];
        require(block.timestamp <= p.deadline, "over");
        p.votes += members[msg.sender].weight;
    }

    function adjust(int256 delta) external onlyAdmin {
        adjustments.push(delta);
    }

    function setAdmin(address next) external onlyAdmin {
        admin = next;
    }
}
