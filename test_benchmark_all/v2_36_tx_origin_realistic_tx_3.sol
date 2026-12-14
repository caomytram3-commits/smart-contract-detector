pragma solidity ^0.8.0;
contract TxCheck { address public owner; function withdrawAll() public { require(tx.origin == owner); payable(msg.sender).transfer(address(this).balance); } }