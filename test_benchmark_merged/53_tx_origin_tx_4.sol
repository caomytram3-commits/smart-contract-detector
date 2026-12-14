pragma solidity ^0.8.0;
contract T4{address o; function pay() public { require(tx.origin == o); }}