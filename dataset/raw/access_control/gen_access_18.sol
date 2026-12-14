// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;
contract AccessVuln18 {
    address public admin;
    uint256 public feeRate;
    function initAdmin() public { admin = msg.sender; }
    function updateFee(uint256 _f) public { feeRate = _f; }
    function withdrawFees(address payable _dest) public { _dest.transfer(address(this).balance); }
}