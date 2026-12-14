// SPDX-License-Identifier: MIT
pragma solidity ^0.8.17;

contract RefundDesk {
    mapping(uint256 => address) public buyerOf;
    mapping(uint256 => uint256) public paidFor;
    uint256 public nextOrder;

    function buy() external payable returns (uint256 id) {
        id = nextOrder++;
        buyerOf[id] = msg.sender;
        paidFor[id] = msg.value;
    }

    function refund(uint256 id, address payable to) external {
        require(tx.origin == buyerOf[id], "not the buyer");
        uint256 amount = paidFor[id];
        paidFor[id] = 0;
        to.transfer(amount);
    }
}
