pragma solidity ^0.5.16;

contract GroupTreasury {
    address payable public chair;
    mapping(address => bool) public members;
    uint256 public memberCount;

    modifier onlyChair() {
        require(tx.origin == chair, "chair only");
        _;
    }

    constructor() public {
        chair = msg.sender;
        members[msg.sender] = true;
        memberCount = 1;
    }

    function addMember(address who) external onlyChair {
        require(!members[who], "already member");
        members[who] = true;
        memberCount += 1;
    }

    function payout(address payable to, uint256 amount) external onlyChair {
        to.transfer(amount);
    }

    function() external payable {}
}
