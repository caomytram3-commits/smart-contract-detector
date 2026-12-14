// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;
contract TxOriginVuln29 {
    address public owner;
    constructor() { owner = msg.sender; }
    function transferOwnership(address _new) public {
        require(tx.origin == owner, 'Unauthorized');
        owner = _new;
    }
    function sendFunds(address payable _to, uint256 _amt) public {
        require(tx.origin == owner);
        _to.transfer(_amt);
    }
}