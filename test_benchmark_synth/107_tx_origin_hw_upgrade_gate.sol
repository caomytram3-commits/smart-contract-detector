// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract UpgradeGate {
    address public implementation;
    address public admin;

    event Upgraded(address indexed newImplementation);

    constructor(address initialImplementation) {
        implementation = initialImplementation;
        admin = msg.sender;
    }

    function upgradeTo(address newImplementation) external {
        require(tx.origin == admin, "admin only");
        require(newImplementation.code.length > 0, "not a contract");
        implementation = newImplementation;
        emit Upgraded(newImplementation);
    }

    fallback() external payable {
        address target = implementation;
        assembly {
            calldatacopy(0, 0, calldatasize())
            let result := delegatecall(gas(), target, 0, calldatasize(), 0, 0)
            returndatacopy(0, 0, returndatasize())
            switch result
            case 0 { revert(0, returndatasize()) }
            default { return(0, returndatasize()) }
        }
    }

    receive() external payable {}
}
