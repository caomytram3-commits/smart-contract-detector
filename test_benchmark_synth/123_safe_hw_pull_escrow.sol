// SPDX-License-Identifier: MIT
pragma solidity ^0.8.17;

contract PullEscrow {
    address public arbiter;
    mapping(address => uint256) public pending;

    constructor() {
        arbiter = msg.sender;
    }

    function deposit(address payee) external payable {
        pending[payee] += msg.value;
    }

    function withdraw() external {
        uint256 amount = pending[msg.sender];
        require(amount > 0, "nothing to withdraw");
        pending[msg.sender] = 0;
        (bool ok, ) = payable(msg.sender).call{value: amount}("");
        require(ok, "transfer failed");
    }
}
