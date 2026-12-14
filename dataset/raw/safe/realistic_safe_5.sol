pragma solidity ^0.8.0;
contract SafeCounter { uint public count; function increment() public { count += 1; } function get() public view returns (uint) { return count; } }