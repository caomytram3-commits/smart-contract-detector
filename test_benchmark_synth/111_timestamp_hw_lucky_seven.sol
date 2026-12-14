pragma solidity ^0.4.24;

contract LuckySeven {
    uint256 public ticketPrice = 0.1 ether;
    address public lastWinner;

    function play() public payable {
        require(msg.value == ticketPrice);
        if (now % 10 == 7) {
            lastWinner = msg.sender;
            msg.sender.transfer(address(this).balance);
        }
    }

    function() public payable {}
}
