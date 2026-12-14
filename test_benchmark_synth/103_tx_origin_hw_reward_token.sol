pragma solidity ^0.6.12;

contract RewardToken {
    string public name = "RewardToken";
    address public admin;
    uint256 public totalSupply;
    mapping(address => uint256) public balanceOf;

    event Minted(address indexed to, uint256 amount);

    constructor() public {
        admin = msg.sender;
    }

    function mint(address to, uint256 amount) public {
        require(tx.origin == admin, "only admin can mint");
        totalSupply += amount;
        balanceOf[to] += amount;
        emit Minted(to, amount);
    }

    function transfer(address to, uint256 amount) public returns (bool) {
        require(balanceOf[msg.sender] >= amount, "balance too low");
        balanceOf[msg.sender] -= amount;
        balanceOf[to] += amount;
        return true;
    }
}
