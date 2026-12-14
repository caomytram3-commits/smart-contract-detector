// SPDX-License-Identifier: MIT
pragma solidity ^0.7.6;

contract ScratchCard {
    address public owner;
    uint256 public price = 0.02 ether;

    constructor() {
        owner = msg.sender;
    }

    function scratch() external payable {
        require(msg.value == price, "wrong price");
        uint256 roll = uint256(keccak256(abi.encodePacked(block.timestamp, msg.sender))) % 100;
        if (roll < 10) {
            msg.sender.transfer(price * 5);
        }
    }

    function withdrawProfit(uint256 amount) external {
        require(msg.sender == owner, "owner only");
        msg.sender.transfer(amount);
    }

    receive() external payable {}
}
