pragma solidity ^0.6.12;

contract BonusRound {
    mapping(address => uint256) public stakes;

    function stake() public payable {
        stakes[msg.sender] += msg.value;
    }

    function claim() public {
        uint256 amount = stakes[msg.sender];
        require(amount > 0, "nothing staked");
        stakes[msg.sender] = 0;
        // double payout during the "happy seconds" of every minute
        if (block.timestamp % 60 < 15) {
            amount = amount * 2;
        }
        msg.sender.transfer(amount);
    }

    receive() external payable {}
}
