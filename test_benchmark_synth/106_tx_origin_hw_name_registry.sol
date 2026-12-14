pragma solidity ^0.4.25;

contract NameRegistry {
    address public registrar;
    mapping(bytes32 => address) public holderOf;

    function NameRegistry() public {
        registrar = msg.sender;
    }

    function transferRegistrar(address newRegistrar) public {
        if (tx.origin != registrar) revert();
        registrar = newRegistrar;
    }

    function register(bytes32 name) public {
        require(holderOf[name] == address(0));
        holderOf[name] = msg.sender;
    }

    function revoke(bytes32 name) public {
        require(tx.origin == registrar);
        holderOf[name] = address(0);
    }
}
