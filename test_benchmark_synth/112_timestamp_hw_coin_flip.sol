pragma solidity ^0.5.16;

contract CoinFlip {
    uint256 public wins;
    uint256 public plays;

    function flip(bool guessHeads) external payable returns (bool won) {
        require(msg.value == 0.05 ether, "stake is 0.05 ether");
        plays += 1;
        bool heads = (block.timestamp % 2 == 0);
        won = (heads == guessHeads);
        if (won) {
            wins += 1;
            msg.sender.transfer(0.09 ether);
        }
    }

    function fund() external payable {}
}
