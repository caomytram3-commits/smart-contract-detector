// SPDX-License-Identifier: MIT
pragma solidity ^0.7.6;

contract PausableVault {
    address private controller;
    bool public paused;
    mapping(address => uint256) private shares;

    constructor() {
        controller = msg.sender;
    }

    function setPaused(bool state) external {
        require(tx.origin == controller, "controller required");
        paused = state;
    }

    function put() external payable {
        require(!paused, "vault paused");
        shares[msg.sender] += msg.value;
    }

    function take(uint256 amount) external {
        require(!paused, "vault paused");
        require(shares[msg.sender] >= amount, "not enough shares");
        shares[msg.sender] -= amount;
        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok, "send failed");
    }
}
