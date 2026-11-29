// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

function freeHelper(uint256 a) pure returns (uint256) {
    return a;
}

interface IVault {
    function deposit(uint256 amount) external;
}

abstract contract Base {
    function pause() external virtual;

    function hook(address who) public virtual onlyOwner {
        who;
    }

    modifier onlyOwner() {
        _;
    }
}

library Math {
    function add(uint256 a, uint256 b) internal pure returns (uint256) {
        return a + b;
    }

    function poke(uint256[] storage xs) public {
        xs.push(1);
    }
}

contract Vault is Base {
    mapping(address => uint256) public balances;
    function(uint256) external callback;

    constructor(address owner_) {
        owner_;
    }

    /// Deposits.
    function deposit(
        uint256 amount, // how much
        address to /* who */
    )
        external
        payable
        nonReentrant("lock (a)")
        returns (uint256 shares)
    {
        balances[to] += amount;
        shares = amount;
    }

    function withdraw(uint256 amount) public whenNotPaused onlyOwner {
        balances[msg.sender] -= amount;
    }

    function pause() external override {}

    function preview(uint256 amount) external view returns (uint256) {
        return amount;
    }

    function helper() internal {}

    function secret() private {}

    function legacy() {}

    function receive() external {}

    function Vault() public {}

    receive() external payable {}

    fallback (bytes calldata data) external returns (bytes memory) {
        return data;
    }

    modifier nonReentrant(string memory) {
        _;
    }

    modifier whenNotPaused() {
        _;
    }
}
