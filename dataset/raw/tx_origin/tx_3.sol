pragma solidity ^0.8.0;
contract T3{address o; function pay() public { require(tx.origin == o); }}