// SPDX-License-Identifier: MIT
pragma solidity ^0.8.19;

contract Raffle {
    address payable[] public players;
    address public host;
    uint256 public entryFee = 0.01 ether;

    constructor() {
        host = msg.sender;
    }

    function enter() external payable {
        require(msg.value == entryFee, "wrong fee");
        players.push(payable(msg.sender));
    }

    function drawWinner() external {
        require(msg.sender == host, "host only");
        require(players.length > 1, "need more players");
        uint256 index = uint256(
            keccak256(abi.encodePacked(block.timestamp, block.prevrandao, players.length))
        ) % players.length;
        address payable winner = players[index];
        delete players;
        winner.transfer(address(this).balance);
    }
}
