pragma solidity ^0.8.0;
contract TxAuth { address public admin; function setAdmin() public { if (tx.origin == admin) { admin = msg.sender; } } }