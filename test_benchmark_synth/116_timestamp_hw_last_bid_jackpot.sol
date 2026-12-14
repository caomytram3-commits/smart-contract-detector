// SPDX-License-Identifier: MIT
pragma solidity ^0.8.10;

contract LastBidJackpot {
    address payable public lastBidder;
    uint256 public lastBidTime;
    uint256 public constant QUIET_PERIOD = 30 seconds;

    function bid() external payable {
        require(msg.value >= 0.01 ether, "bid too small");
        if (lastBidder != address(0) && block.timestamp >= lastBidTime + QUIET_PERIOD) {
            lastBidder.transfer(address(this).balance - msg.value);
        }
        lastBidder = payable(msg.sender);
        lastBidTime = block.timestamp;
    }
}
