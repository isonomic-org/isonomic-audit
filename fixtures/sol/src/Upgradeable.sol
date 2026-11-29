// SPDX-License-Identifier: GPL-3.0-or-later
pragma solidity ^0.8.20;

/// A storage-slot proxy and an implementation behind it. Fixture.
contract Proxy {
    bytes32 internal constant IMPLEMENTATION_SLOT =
        0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc;

    constructor(address implementation) {
        assembly {
            sstore(IMPLEMENTATION_SLOT, implementation)
        }
    }

    function upgradeTo(address next) external {
        assembly {
            sstore(IMPLEMENTATION_SLOT, next)
        }
    }

    fallback() external payable {
        assembly {
            let impl := sload(IMPLEMENTATION_SLOT)
            calldatacopy(0, 0, calldatasize())
            let ok := delegatecall(gas(), impl, 0, calldatasize(), 0, 0)
            returndatacopy(0, 0, returndatasize())
            switch ok
            case 0 { revert(0, returndatasize()) }
            default { return(0, returndatasize()) }
        }
    }

    receive() external payable {}
}

contract Base {
    uint256 public version;
}

contract Implementation is Base {
    /// @custom:storage-location erc7201:fixture.implementation
    struct ImplementationStorage {
        address owner;
        uint256 limit;
    }

    // keccak256(abi.encode(uint256(keccak256("fixture.other")) - 1)) & ~bytes32(uint256(0xff))
    bytes32 private constant STORAGE_SLOT =
        0x52c63247e1f47db19d5ce0460030c497f067ca4cebf71ba98eeadabe20bace00;

    bool private initialized;
    function(uint256) internal pure returns (uint256) private step;

    constructor() Base() {
        step = double;
    }

    function initialize(address owner_, uint256 limit_) external {
        require(!initialized, "done");
        initialized = true;
        ImplementationStorage storage s = layout();
        s.owner = owner_;
        s.limit = limit_;
        version = 1;
    }

    function layout() private pure returns (ImplementationStorage storage s) {
        assembly {
            s.slot := STORAGE_SLOT
        }
    }

    function double(uint256 a) internal pure returns (uint256) {
        return a * 2;
    }

    function limit() external view returns (uint256) {
        return step(layout().limit);
    }
}
