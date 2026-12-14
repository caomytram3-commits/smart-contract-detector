contract TxWallet { address owner; function transferTo() public { require(tx.origin == owner); } }
