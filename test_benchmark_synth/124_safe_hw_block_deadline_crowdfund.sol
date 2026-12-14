// SPDX-License-Identifier: MIT
pragma solidity ^0.8.17;

contract BlockDeadlineCrowdfund {
    address public beneficiary;
    uint256 public goal;
    uint256 public deadlineBlock;
    uint256 public raised;
    bool public paidOut;
    mapping(address => uint256) public contributed;

    constructor(uint256 goalWei, uint256 blocksToRun) {
        beneficiary = msg.sender;
        goal = goalWei;
        deadlineBlock = block.number + blocksToRun;
    }

    function contribute() external payable {
        require(block.number < deadlineBlock, "campaign closed");
        contributed[msg.sender] += msg.value;
        raised += msg.value;
    }

    function payOut() external {
        require(block.number >= deadlineBlock, "still open");
        require(raised >= goal, "goal not met");
        require(!paidOut, "already paid");
        paidOut = true;
        payable(beneficiary).transfer(raised);
    }

    function refund() external {
        require(block.number >= deadlineBlock, "still open");
        require(raised < goal, "goal was met");
        uint256 amount = contributed[msg.sender];
        require(amount > 0, "nothing to refund");
        contributed[msg.sender] = 0;
        payable(msg.sender).transfer(amount);
    }
}
