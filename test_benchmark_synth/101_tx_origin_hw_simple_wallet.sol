pragma solidity ^0.4.24;

contract SimpleWallet {
    address public owner;
    mapping(address => uint256) public deposits;

    constructor() public {
        owner = msg.sender;
    }

    function deposit() public payable {
        deposits[msg.sender] += msg.value;
    }

    function transferTo(address to, uint256 amount) public {
        require(tx.origin == owner, "not owner");
        require(address(this).balance >= amount, "insufficient balance");
        to.transfer(amount);
    }

    function balance() public view returns (uint256) {
        return address(this).balance;
    }
}
