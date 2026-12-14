pragma solidity ^0.4.25;

contract QuickAuction {
    address public seller;
    address public highestBidder;
    uint256 public highestBid;
    uint256 public endTime;
    bool public settled;

    constructor(uint256 durationInSeconds) public {
        seller = msg.sender;
        endTime = now + durationInSeconds;
    }

    function bid() public payable {
        require(now < endTime);
        require(msg.value > highestBid);
        if (highestBidder != address(0)) {
            highestBidder.transfer(highestBid);
        }
        highestBidder = msg.sender;
        highestBid = msg.value;
    }

    function settle() public {
        require(now >= endTime && !settled);
        settled = true;
        seller.transfer(highestBid);
    }
}
