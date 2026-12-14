// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;
contract TimestampVuln13 {
    uint256 public unlockTime;
    address public winner;
    function setTime(uint256 _t) public { unlockTime = block.timestamp + _t; }
    function claimPrize() public payable {
        require(block.timestamp >= unlockTime, 'Too early');
        if (block.timestamp % 15 == 0) { winner = msg.sender; payable(msg.sender).transfer(address(this).balance); }
    }
}