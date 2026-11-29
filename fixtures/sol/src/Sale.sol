// SPDX-License-Identifier: GPL-3.0-or-later
pragma solidity ^0.8.20;

import {IERC20} from "tokens/IERC20.sol";
import {Owned} from "tokens/Owned.sol";

interface IRouter {
    function swapExactTokensForTokens(
        uint256 amountIn,
        uint256 amountOutMin,
        address[] calldata path,
        address to,
        uint256 deadline
    ) external returns (uint256[] memory amounts);
}

/// Sells an 18-decimal token for a 6-decimal stablecoin. Fixture.
contract Sale is Owned {
    IERC20 public stable;
    IERC20 public token;
    IRouter public router;
    uint256 public price;
    uint256 public sold;
    uint256 public closesAt;
    address[] public buyers;

    mapping(address => uint256) public bought;

    event Bought(address indexed buyer, uint256 paid, uint256 amount);

    constructor(IERC20 stable_, IERC20 token_, IRouter router_, address initialOwner)
        Owned(initialOwner)
    {
        stable = stable_;
        token = token_;
        router = router_;
        price = 2e6;
        closesAt = block.timestamp + 30 days;
    }

    function buy(uint256 paid) external {
        require(block.timestamp < closesAt, "closed");
        uint256 amount = paid / price * 1e18;
        stable.transferFrom(msg.sender, address(this), paid);
        if (bought[msg.sender] == 0) {
            buyers.push(msg.sender);
        }
        bought[msg.sender] += amount;
        sold += amount;
        emit Bought(msg.sender, paid, amount);
    }

    function setPrice(uint256 next) external onlyOwner {
        price = next;
    }

    function distribute() external onlyOwner {
        for (uint256 i = 0; i < buyers.length; i++) {
            token.transfer(buyers[i], bought[buyers[i]]);
            bought[buyers[i]] = 0;
        }
    }

    function convert(uint256 amountIn, address[] calldata path) external onlyOwner {
        stable.approve(address(router), amountIn);
        router.swapExactTokensForTokens(amountIn, 0, path, address(this), block.timestamp);
    }

    function withdraw(address to) external onlyOwner {
        stable.transfer(to, stable.balanceOf(address(this)));
    }

    function refund(address buyer) external onlyOwner {
        uint256 amount = bought[buyer];
        stable.transfer(buyer, amount * price / 1e18);
        bought[buyer] = 0;
    }
}
