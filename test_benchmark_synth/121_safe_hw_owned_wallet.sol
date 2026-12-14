pragma solidity ^0.4.24;

contract OwnedWallet {
    address public owner;
    mapping(address => uint256) public deposits;

    modifier onlyOwner() {
        require(msg.sender == owner, "not owner");
        _;
    }

    constructor() public {
        owner = msg.sender;
    }

    function deposit() public payable {
        deposits[msg.sender] += msg.value;
    }

    function transferTo(address to, uint256 amount) public onlyOwner {
        require(address(this).balance >= amount, "insufficient balance");
        to.transfer(amount);
    }

    function balance() public view returns (uint256) {
        return address(this).balance;
    }
}
